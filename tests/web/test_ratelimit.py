import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from fda_sbom.web.ratelimit import UNKNOWN_IP, RateLimiter, TokenBuckets, client_ip
from web_helpers import add_user, Clock, login, new_client, page_csrf, register

EMAIL = "alice@example.com"


class Scope(dict):
    pass


def _scope(peer, xff=None):
    headers = [(b"x-forwarded-for", xff.encode())] if xff is not None else []
    return {"client": (peer, 1234), "headers": headers}


def _fail(client, email=EMAIL, headers=None):
    token = page_csrf(client, "/login")
    return client.post("/login", data={"csrf": token, "email": email, "password": "wrong password!"},
                       headers=headers or {})


def test_bucket_blocks_after_capacity_and_refills_with_the_clock():
    clock = Clock()
    b = TokenBuckets(capacity=3, window_s=300, now=clock)
    for _ in range(3):
        assert b.retry_after("k") is None
        b.consume("k")
    wait = b.retry_after("k")
    assert wait == pytest.approx(100, abs=1)
    clock.advance(seconds=101)
    assert b.retry_after("k") is None


def test_bucket_reset_forgets_only_that_key():
    b = TokenBuckets(capacity=1, window_s=60, now=Clock())
    b.consume("a")
    b.consume("b")
    b.reset("a")
    assert b.retry_after("a") is None and b.retry_after("b") is not None


def test_bucket_memory_is_bounded_with_lru_eviction():
    b = TokenBuckets(capacity=1, window_s=60, now=Clock(), max_keys=100)
    for n in range(1000):
        b.consume(f"k{n}")
    assert len(b) == 100
    assert b.retry_after("k999") is not None and b.retry_after("k0") is None


def test_fully_refilled_buckets_are_dropped():
    clock = Clock()
    b = TokenBuckets(capacity=2, window_s=60, now=clock, max_keys=100)
    for n in range(50):
        b.consume(f"k{n}")
    clock.advance(seconds=61)
    b.consume("new")
    assert len(b) == 1


def _scope_lines(peer, *lines):
    return {"client": (peer, 1234), "headers": [(b"x-forwarded-for", v.encode()) for v in lines]}


PROXIED = WebConfig(data_dir="x", behind_proxy=True, trusted_proxy_count=1)
PROXIED2 = WebConfig(data_dir="x", behind_proxy=True, trusted_proxy_count=2)


def test_client_ip_is_the_socket_peer_unless_behind_a_proxy():
    cfg = WebConfig(data_dir="x")
    assert client_ip(_scope("10.0.0.9", "6.6.6.6"), cfg) == "10.0.0.9"
    assert client_ip(_scope("10.0.0.9", "6.6.6.6, 1.2.3.4"), PROXIED) == "1.2.3.4"
    assert client_ip(_scope("10.0.0.9", "9.9.9.9, 8.8.8.8, 1.2.3.4"), PROXIED) == "1.2.3.4"
    assert client_ip(_scope("10.0.0.9", "6.6.6.6, 1.2.3.4, 10.1.1.1"), PROXIED2) == "1.2.3.4"


def test_multiple_forwarded_for_lines_are_joined_in_order():
    assert client_ip(_scope_lines("10.0.0.9", "6.6.6.6", "1.2.3.4"), PROXIED) == "1.2.3.4"
    assert client_ip(_scope_lines("10.0.0.9", "6.6.6.6, 1.2.3.4", "10.1.1.1"), PROXIED2) == "1.2.3.4"
    assert client_ip(_scope_lines("10.0.0.9", "7.7.7.7", "6.6.6.6", "1.2.3.4"), PROXIED) == "1.2.3.4"


@pytest.mark.parametrize("value,expected", [
    ("1.2.3.4:5678", "1.2.3.4"),
    ("  1.2.3.4  ", "1.2.3.4"),
    ("[2001:db8::1]:443", "2001:db8::/64"),
    ("[2001:DB8::1]", "2001:db8::/64"),
    ("2001:db8::1", "2001:db8::/64"),
    ("2001:db8:0:0:ffff:ffff:ffff:ffff", "2001:db8::/64"),  # the whole /64 shares one bucket
    ("2001:db8:0:1::1", "2001:db8:0:1::/64"),
])
def test_forwarded_for_entry_forms_are_normalized(value, expected):
    assert client_ip(_scope("10.0.0.9", f"6.6.6.6, {value}"), PROXIED) == expected


def test_forwarded_for_with_a_thousand_entries_uses_the_rightmost_trusted_one():
    header = ",".join(f"6.6.{n // 256}.{n % 256}" for n in range(1000)) + ",1.2.3.4"
    assert client_ip(_scope("10.0.0.9", header), PROXIED) == "1.2.3.4"


@pytest.mark.parametrize("scope", [
    _scope("10.0.0.9"),  # header absent
    _scope("10.0.0.9", "not-an-ip"),
    _scope("10.0.0.9", "1.2.3.4,"),  # empty entry where the proxy's must be
    _scope("10.0.0.9", ""),
    _scope("10.0.0.9", "1.2.3.4, [::1"),  # unclosed bracket
    _scope("10.0.0.9", "1.2.3.4, [::1]junk"),
    _scope("10.0.0.9", "1.2.3.4, 1.2.3.4:port"),
])
def test_missing_or_unparseable_forwarded_for_gets_the_shared_unknown_key(scope):
    assert client_ip(scope, PROXIED) == UNKNOWN_IP


def test_too_few_entries_for_the_proxy_count_is_the_unknown_key():
    assert client_ip(_scope("10.0.0.9", "1.2.3.4"), PROXIED2) == UNKNOWN_IP


@pytest.mark.parametrize("address,key", [
    ("::ffff:1.2.3.4", "1.2.3.4"),  # IPv4-mapped
    ("::ffff:5.6.7.8", "5.6.7.8"),
    ("::1.2.3.4", "1.2.3.4"),  # IPv4-compatible
    ("64:ff9b::1.2.3.4", "1.2.3.4"),  # NAT64
    ("64:ff9b::5.6.7.8", "5.6.7.8"),
    ("2002:0102:0304::1", "1.2.3.4"),  # 6to4: the embedded IPv4 host
    ("2002:0102:0304:ffff::9", "1.2.3.4"),  # ...whatever /64 it uses
    ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "192.0.2.45"),  # Teredo client (obfuscated, de-obfuscated)
    ("::1", "::/64"),  # loopback is an ordinary address, not IPv4-compatible
    ("::", "::/64"),
])
def test_ipv6_addresses_embedding_ipv4_are_keyed_by_that_ipv4_address(address, key):
    assert client_ip(_scope(address), WebConfig(data_dir="x")) == key
    assert client_ip(_scope("10.0.0.9", f"6.6.6.6, [{address}]:80"), PROXIED) == key


def test_distinct_mapped_addresses_do_not_share_a_bucket_and_match_plain_ipv4():
    cfg = WebConfig(data_dir="x")
    a, b = client_ip(_scope("::ffff:1.2.3.4"), cfg), client_ip(_scope("::ffff:5.6.7.8"), cfg)
    assert a != b and a == client_ip(_scope("1.2.3.4"), cfg)


def test_ipv6_peers_share_a_bucket_per_64():
    cfg = WebConfig(data_dir="x")
    assert client_ip(_scope("2001:db8::1"), cfg) == client_ip(_scope("2001:db8::ffff"), cfg) == "2001:db8::/64"
    assert client_ip(_scope("2001:db8:0:1::1"), cfg) == "2001:db8:0:1::/64"


@pytest.mark.parametrize("headers", [
    {}, {"X-Forwarded-For": "garbage"}, {"X-Forwarded-For": ""}, {"X-Forwarded-For": "1.2.3.4,"},
    {"X-Forwarded-For": "[::1"}])
def test_unknown_client_address_behind_a_proxy_still_hits_the_limit(tmp_path, clock, headers):
    app = create_app(WebConfig(data_dir=tmp_path / "d", behind_proxy=True, login_pair_failures=2), now=clock)
    add_user(app, EMAIL)
    codes = [_fail(new_client(app), headers=headers).status_code for _ in range(4)]
    assert codes == [401, 401, 429, 429]


@pytest.mark.slow
def test_unknown_addresses_share_the_ip_limit_across_emails(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", behind_proxy=True, login_ip_failures=3), now=clock)
    codes = [_fail(new_client(app), f"user{n}@example.com").status_code for n in range(5)]
    assert codes == [401] * 3 + [429] * 2


def test_the_missing_forwarded_for_warning_is_logged_at_most_once_a_minute(tmp_path, clock, caplog):
    import logging
    app = create_app(WebConfig(data_dir=tmp_path / "d", behind_proxy=True), now=clock)
    client = new_client(app)

    def warnings():
        return [r for r in caplog.records if "X-Forwarded-For" in r.getMessage()]

    with caplog.at_level(logging.WARNING, logger="fda_sbom.web"):
        for _ in range(3):
            client.get("/login")
            client.post("/login", data={"csrf": page_csrf(client, "/login"), "email": EMAIL, "password": "x"})
        assert len(warnings()) == 1
        clock.advance(seconds=61)
        client.post("/login", data={"csrf": page_csrf(client, "/login"), "email": EMAIL, "password": "x"})
        assert len(warnings()) == 2


def test_reserve_takes_every_token_or_none():
    clock = Clock()
    cfg = WebConfig(data_dir="x", login_pair_failures=5, login_ip_failures=1)
    limiter = RateLimiter(cfg, clock)
    assert limiter.reserve((limiter.login_pair, "p1"), (limiter.login_ip, "ip")) is None
    wait = limiter.reserve((limiter.login_pair, "p2"), (limiter.login_ip, "ip"))
    assert wait is not None and wait > 0
    for _ in range(5):  # p2's pair bucket was left untouched by the refused reservation
        assert limiter.login_pair.retry_after("p2") is None
        limiter.login_pair.consume("p2")
    assert limiter.login_pair.retry_after("p2") is not None


def test_concurrent_wrong_logins_cannot_all_pass_the_check(app, monkeypatch):
    from fda_sbom.web.users import UserStore
    add_user(app, EMAIL)
    verifications = []
    real = UserStore.authenticate
    monkeypatch.setattr(UserStore, "authenticate", lambda self, e, p: verifications.append(e) or real(self, e, p))
    clients = [new_client(app) for _ in range(20)]
    tokens = [page_csrf(c, "/login") for c in clients]
    barrier = threading.Barrier(len(clients))

    def attempt(i):
        barrier.wait()
        return clients[i].post("/login", data={"csrf": tokens[i], "email": EMAIL, "password": "wrong password!"})

    with ThreadPoolExecutor(len(clients)) as pool:
        results = list(pool.map(attempt, range(len(clients))))
    codes = sorted(r.status_code for r in results)
    assert codes == [401] * 5 + [429] * 15
    assert len(verifications) == 5
    assert all(int(r.headers["retry-after"]) > 0 for r in results if r.status_code == 429)


@pytest.mark.slow
def test_a_successful_login_gives_the_ip_token_back(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", login_ip_failures=2), now=clock)
    add_user(app, EMAIL)
    client = new_client(app)
    for _ in range(3):  # each success is refunded, so the IP allowance is never used up
        assert login(client, EMAIL).status_code == 303
    assert _fail(client).status_code == 401


@pytest.mark.slow
def test_five_failed_logins_block_the_sixth_attempt(app, client):
    add_user(app, EMAIL)
    assert [_fail(client).status_code for _ in range(5)] == [401] * 5
    r = _fail(client)
    assert r.status_code == 429 and int(r.headers["retry-after"]) > 0
    assert login(client, EMAIL).status_code == 429  # the right password is blocked too


@pytest.fixture
def tight(tmp_path, clock):
    """Pair limit 2 and IP limit 3 keep these tests to a few password hashes."""
    return create_app(WebConfig(data_dir=tmp_path / "d", login_pair_failures=2, login_ip_failures=50), now=clock)


@pytest.mark.slow
def test_unknown_emails_are_limited_exactly_like_known_ones(tight):
    add_user(tight, EMAIL)
    known = [_fail(new_client(tight)).status_code for _ in range(3)]
    unknown = [_fail(new_client(tight), "ghost@example.com").status_code for _ in range(3)]
    assert known == unknown == [401, 401, 429]


@pytest.mark.slow
def test_success_resets_only_that_pair(tight):
    add_user(tight, EMAIL)
    client = new_client(tight)
    _fail(client)
    assert [_fail(client, "bob@example.com").status_code for _ in range(2)] == [401, 401]
    assert login(client, EMAIL).status_code == 303
    assert [_fail(client).status_code for _ in range(3)] == [401, 401, 429]  # a fresh allowance
    assert _fail(client, "bob@example.com").status_code == 429  # bob's pair was not reset


@pytest.mark.slow
def test_per_ip_limit_applies_across_emails(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", login_ip_failures=3), now=clock)
    client = new_client(app)
    codes = [_fail(client, f"user{n}@example.com").status_code for n in range(4)]
    assert codes == [401] * 3 + [429]


def test_registration_attempts_are_limited_per_ip(app, client):
    codes = [register(client, f"user{n}@example.com").status_code for n in range(6)]
    assert codes == [200] * 5 + [429]


@pytest.mark.slow
def test_spoofed_forwarded_for_cannot_bypass_the_limit_by_default(tight):
    client = new_client(tight)
    codes = [_fail(client, headers={"X-Forwarded-For": f"1.1.1.{n}"}).status_code for n in range(3)]
    assert codes == [401, 401, 429]


@pytest.mark.slow
def test_behind_a_proxy_the_proxy_appended_address_keys_the_limit(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", behind_proxy=True, trusted_proxy_count=1,
                                login_pair_failures=2),
                     now=clock)
    client = new_client(app)
    same = [_fail(client, headers={"X-Forwarded-For": f"9.9.9.{n}, 1.2.3.4"}).status_code
            for n in range(3)]
    assert same == [401, 401, 429]  # the spoofed left part is ignored
    other = _fail(client, headers={"X-Forwarded-For": "9.9.9.9, 5.6.7.8"})
    assert other.status_code == 401  # a different real client has its own bucket


def test_logged_email_identifier_is_keyed_stable_and_not_a_plain_hash(app, client, caplog):
    import hashlib
    import logging
    add_user(app, EMAIL)

    def logged(email):
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="fda_sbom.web"):
            _fail(client, email)
        (line,) = [r.getMessage() for r in caplog.records if "login_failed" in r.getMessage()]
        return line.split("email_hash=")[1]

    first, again, other = logged(EMAIL), logged(EMAIL.upper()), logged("someone@example.com")
    assert first == again and first != other and len(first) == 16
    assert first != hashlib.sha256(EMAIL.encode()).hexdigest()[:len(first)]
    assert logged("correct horse battery") not in (hashlib.sha256(b"correct horse battery").hexdigest()[:16],)


def test_the_email_identifier_depends_on_the_server_secret(tmp_path, clock, caplog):
    import logging
    seen = []
    for name in ("a", "b"):
        app = create_app(WebConfig(data_dir=tmp_path / name), now=clock)
        with caplog.at_level(logging.INFO, logger="fda_sbom.web"):
            caplog.clear()
            _fail(new_client(app))
        seen.append([r.getMessage() for r in caplog.records if "login_failed" in r.getMessage()][0])
    assert seen[0] != seen[1]
