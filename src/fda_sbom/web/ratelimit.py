"""In-process token buckets keyed by client IP and email.

Known v1 limit: state lives in this process. A multi-process or multi-host deployment
needs a shared limiter (for example at the reverse proxy), or the limits multiply."""
import ipaddress
import threading
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime

from .config import WebConfig


class TokenBuckets:
    """capacity tokens refilled evenly over window_s. A key's state is dropped once fully
    refilled, and the table is an LRU capped at max_keys (an attacker flooding keys can evict
    other keys' state: the cost of a hard memory bound)."""

    def __init__(self, capacity: int, window_s: float, now: Callable[[], datetime], max_keys: int = 100_000):
        self._cap = capacity
        self._rate = capacity / window_s
        self._now = now
        self._max = max_keys
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()  # key -> (tokens, at)
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._buckets)

    def _tokens(self, key: str, at: float) -> float:
        tokens, last = self._buckets.get(key, (float(self._cap), at))
        return min(float(self._cap), tokens + (at - last) * self._rate)

    def _sweep(self, at: float) -> None:
        while self._buckets:
            key = next(iter(self._buckets))
            if self._tokens(key, at) < self._cap:
                break
            del self._buckets[key]

    def retry_after(self, key: str) -> float | None:
        """None when an attempt is allowed, else the seconds until a token is available."""
        with self._lock:
            tokens = self._tokens(key, self._now().timestamp())
        return None if tokens >= 1 else (1 - tokens) / self._rate

    def consume(self, key: str) -> None:
        with self._lock:
            at = self._now().timestamp()
            self._sweep(at)
            self._buckets[key] = (max(0.0, self._tokens(key, at) - 1), at)
            self._buckets.move_to_end(key)
            while len(self._buckets) > self._max:
                self._buckets.popitem(last=False)

    def reset(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)


class RateLimiter:
    def __init__(self, config: WebConfig, now: Callable[[], datetime]):
        keys = config.rate_limit_max_keys
        self.login_pair = TokenBuckets(config.login_pair_failures, config.login_pair_window_s, now, keys)
        self.login_ip = TokenBuckets(config.login_ip_failures, config.login_ip_window_s, now, keys)
        self.register_ip = TokenBuckets(config.register_attempts, config.register_window_s, now, keys)
        self.register_email = TokenBuckets(config.register_attempts, config.register_window_s, now, keys)


def client_ip(scope, config: WebConfig) -> str:
    """The socket peer, unless behind_proxy: then the entry the outermost trusted proxy appended
    to X-Forwarded-For (trusted_proxy_count from the right). Anything unparseable falls back to
    the peer, so a client can never choose its own bucket by spoofing the header."""
    client = scope.get("client")
    peer = client[0] if client else "unknown"
    if not config.behind_proxy:
        return peer
    values = [v for k, v in scope.get("headers", ()) if k == b"x-forwarded-for"]
    if len(values) != 1:
        return peer
    entries = [e.strip() for e in values[0].decode("latin-1").split(",")]
    if len(entries) < config.trusted_proxy_count:
        return peer
    try:
        return str(ipaddress.ip_address(entries[-config.trusted_proxy_count]))
    except ValueError:
        return peer
