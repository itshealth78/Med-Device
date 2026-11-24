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


UNKNOWN_IP = "unknown"  # one shared key for requests whose client address cannot be determined


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_COMPAT = ipaddress.ip_network("::/96")


def _bucket_key(host: str) -> str | None:
    """A rate-limit key for an address. IPv4 as is; IPv6 that embeds an IPv4 address (mapped,
    compatible, NAT64, 6to4, Teredo client) by that IPv4 address, so unrelated clients behind
    one translator do not share a /64 and one IPv4 host cannot spread over many /64s; any other
    IPv6 by its /64 (a host controls a whole /64, so per-address buckets would be free to rotate)."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if ip.version == 4:
        return str(ip)
    if ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    if ip in _COMPAT and int(ip) > 1:  # ::a.b.c.d (but not :: and ::1)
        return str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip in _NAT64:
        return str(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip.sixtofour:
        return str(ip.sixtofour)
    if ip.teredo:
        return str(ip.teredo[1])
    return str(ipaddress.ip_network(f"{ip}/64", strict=False))


def _entry_ip(entry: str) -> str | None:
    """One X-Forwarded-For entry as a bucket key: handles brackets (which must close), ports and
    whitespace; anything malformed is None."""
    entry = entry.strip()
    if entry.startswith("["):
        host, close, rest = entry[1:].partition("]")
        if not close or (rest and not (rest.startswith(":") and rest[1:].isascii() and rest[1:].isdigit())):
            return None
    elif entry.count(":") == 1:
        host, _, port = entry.partition(":")
        if not (port.isascii() and port.isdigit()):
            return None
    else:
        host = entry
    return _bucket_key(host)


def client_ip(scope, config: WebConfig) -> str:
    """The rate-limit key of the client: the socket peer, unless behind_proxy: then the entry the
    outermost trusted proxy appended to X-Forwarded-For (trusted_proxy_count from the right; header
    lines are joined in order, RFC 7230). If that entry is missing or malformed the key is the
    shared UNKNOWN_IP: unknown clients share one limit (the login route also keys the per-account
    bucket on the email alone), so omitting the header can never switch the limits off. A random
    per-request key would do exactly that. The app port must be reachable only through the proxy."""
    client = scope.get("client")
    peer = client[0] if client else UNKNOWN_IP
    if not config.behind_proxy:
        return _bucket_key(peer) or peer
    joined = ",".join(v.decode("latin-1") for k, v in scope.get("headers", ()) if k == b"x-forwarded-for")
    entries = joined.split(",") if joined else []
    ip = _entry_ip(entries[-config.trusted_proxy_count]) if len(entries) >= config.trusted_proxy_count else None
    return ip or UNKNOWN_IP
