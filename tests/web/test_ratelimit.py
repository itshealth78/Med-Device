import pytest

from fda_sbom.web.app import create_app
from fda_sbom.web.config import WebConfig
from fda_sbom.web.ratelimit import TokenBuckets, client_ip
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


def test_client_ip_is_the_socket_peer_unless_behind_a_proxy():
    cfg = WebConfig(data_dir="x")
    assert client_ip(_scope("10.0.0.9", "6.6.6.6"), cfg) == "10.0.0.9"
    proxied = WebConfig(data_dir="x", behind_proxy=True, trusted_proxy_count=1)
    assert client_ip(_scope("10.0.0.9", "6.6.6.6, 1.2.3.4"), proxied) == "1.2.3.4"
    assert client_ip(_scope("10.0.0.9", "9.9.9.9, 8.8.8.8, 1.2.3.4"), proxied) == "1.2.3.4"
    two = WebConfig(data_dir="x", behind_proxy=True, trusted_proxy_count=2)
    assert client_ip(_scope("10.0.0.9", "6.6.6.6, 1.2.3.4, 10.1.1.1"), two) == "1.2.3.4"
    assert client_ip(_scope("10.0.0.9", "not-an-ip"), proxied) == "10.0.0.9"
    assert client_ip(_scope("10.0.0.9"), proxied) == "10.0.0.9"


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


def test_unknown_emails_are_limited_exactly_like_known_ones(tight):
    add_user(tight, EMAIL)
    known = [_fail(new_client(tight)).status_code for _ in range(3)]
    unknown = [_fail(new_client(tight), "ghost@example.com").status_code for _ in range(3)]
    assert known == unknown == [401, 401, 429]


def test_success_resets_only_that_pair(tight):
    add_user(tight, EMAIL)
    client = new_client(tight)
    _fail(client)
    assert [_fail(client, "bob@example.com").status_code for _ in range(2)] == [401, 401]
    assert login(client, EMAIL).status_code == 303
    assert [_fail(client).status_code for _ in range(3)] == [401, 401, 429]  # a fresh allowance
    assert _fail(client, "bob@example.com").status_code == 429  # bob's pair was not reset


def test_per_ip_limit_applies_across_emails(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", login_ip_failures=3), now=clock)
    client = new_client(app)
    codes = [_fail(client, f"user{n}@example.com").status_code for n in range(4)]
    assert codes == [401] * 3 + [429]


def test_registration_attempts_are_limited_per_ip(app, client):
    codes = [register(client, f"user{n}@example.com").status_code for n in range(6)]
    assert codes == [200] * 5 + [429]


def test_spoofed_forwarded_for_cannot_bypass_the_limit_by_default(app, client):
    codes = [_fail(client, headers={"X-Forwarded-For": f"1.1.1.{n}"}).status_code for n in range(6)]
    assert codes == [401] * 5 + [429]


def test_behind_a_proxy_the_proxy_appended_address_keys_the_limit(tmp_path, clock):
    app = create_app(WebConfig(data_dir=tmp_path / "d", behind_proxy=True, trusted_proxy_count=1),
                     now=clock)
    client = new_client(app)
    same = [_fail(client, headers={"X-Forwarded-For": f"9.9.9.{n}, 1.2.3.4"}).status_code
            for n in range(6)]
    assert same == [401] * 5 + [429]  # the spoofed left part is ignored
    other = _fail(client, headers={"X-Forwarded-For": "9.9.9.9, 5.6.7.8"})
    assert other.status_code == 401  # a different real client has its own bucket
