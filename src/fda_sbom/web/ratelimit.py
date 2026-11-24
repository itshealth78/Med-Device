"""In-process token buckets keyed by client IP and email.

Known v1 limit: state lives in this process. A multi-process or multi-host deployment
needs a shared limiter (for example at the reverse proxy), or the limits multiply."""
import ipaddress
import secrets
import threading
from collections import OrderedDict
from collections.abc import Callable
from datetime import datetime

from .config import WebConfig


class TokenBuckets:
    """capacity tokens refilled evenly over window_s. A key's state is dropped once fully
    refilled, and the table is an LRU capped at max_keys (an attacker flooding keys can evict
    other keys' state: the cost of a hard memory bound). Buckets that must be reserved together
    share one lock (see RateLimiter.reserve)."""

    def __init__(self, capacity: int, window_s: float, now: Callable[[], datetime], max_keys: int = 100_000,
                 lock: threading.RLock | None = None):
        self._cap = capacity
        self._rate = capacity / window_s
        self._now = now
        self._max = max_keys
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()  # key -> (tokens, at)
        self._lock = lock or threading.RLock()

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

    def consume(self, key: str, amount: float = 1) -> None:
        """Take `amount` tokens (negative: give tokens back, up to capacity)."""
        with self._lock:
            at = self._now().timestamp()
            self._sweep(at)
            self._buckets[key] = (min(float(self._cap), max(0.0, self._tokens(key, at) - amount)), at)
            self._buckets.move_to_end(key)
            while len(self._buckets) > self._max:
                self._buckets.popitem(last=False)

    def refund(self, key: str) -> None:
        self.consume(key, -1)

    def reset(self, key: str) -> None:
        with self._lock:
            self._buckets.pop(key, None)


class RateLimiter:
    def __init__(self, config: WebConfig, now: Callable[[], datetime]):
        keys = config.rate_limit_max_keys
        self._lock = threading.RLock()  # one lock: a reservation spans several buckets
        mk = lambda n, w: TokenBuckets(n, w, now, keys, self._lock)  # noqa: E731
        self.login_pair = mk(config.login_pair_failures, config.login_pair_window_s)
        self.login_ip = mk(config.login_ip_failures, config.login_ip_window_s)
        self.register_ip = mk(config.register_attempts, config.register_window_s)
        self.register_email = mk(config.register_attempts, config.register_window_s)

    def reserve(self, *items: tuple[TokenBuckets, str]) -> float | None:
        """Atomically take one token from every (bucket, key), or none: returns None on success,
        else the longest wait. Reserving BEFORE the slow work closes the check-then-consume race
        (concurrent attempts cannot all pass the check)."""
        with self._lock:
            waits = [w for bucket, key in items if (w := bucket.retry_after(key)) is not None]
            if waits:
                return max(waits)
            for bucket, key in items:
                bucket.consume(key)
        return None


def _entry_ip(entry: str) -> str | None:
    """One X-Forwarded-For entry as a canonical address: handles brackets, ports and whitespace."""
    entry = entry.strip()
    if entry.startswith("["):
        host, _, _rest = entry[1:].partition("]")
    elif entry.count(":") == 1:
        host = entry.partition(":")[0]
    else:
        host = entry
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return None


def client_ip(scope, config: WebConfig) -> str:
    """The socket peer, unless behind_proxy: then the entry the outermost trusted proxy appended
    to X-Forwarded-For (trusted_proxy_count from the right; header lines are joined in order,
    RFC 7230). If that entry is missing or unparseable the request gets a one-off
    `unknown:<random>` key: it shares no bucket with other users (a deliberate choice over
    collapsing everyone onto the proxy's address, which would let one client lock out all)."""
    client = scope.get("client")
    peer = client[0] if client else "unknown"
    if not config.behind_proxy:
        return peer
    joined = ",".join(v.decode("latin-1") for k, v in scope.get("headers", ()) if k == b"x-forwarded-for")
    entries = joined.split(",") if joined else []
    ip = _entry_ip(entries[-config.trusted_proxy_count]) if len(entries) >= config.trusted_proxy_count else None
    return ip or f"unknown:{secrets.token_hex(8)}"
