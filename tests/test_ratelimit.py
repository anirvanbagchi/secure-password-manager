from __future__ import annotations

import threading

import pytest
from fastapi.testclient import TestClient

from spm import web
from spm.ratelimit import ConcurrencyGate, RateLimiter, client_key


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_bucket_allows_capacity_then_blocks() -> None:
    clock = FakeClock()
    limiter = RateLimiter(capacity=3, period=60, clock=clock)
    assert [limiter.hit("a") for _ in range(3)] == [0.0, 0.0, 0.0]
    wait = limiter.hit("a")
    assert wait == pytest.approx(20.0)


def test_bucket_refills_over_time() -> None:
    clock = FakeClock()
    limiter = RateLimiter(capacity=2, period=10, clock=clock)
    limiter.hit("a")
    limiter.hit("a")
    assert limiter.hit("a") > 0
    clock.now += 5
    assert limiter.hit("a") == 0.0
    assert limiter.hit("a") > 0
    clock.now += 1000
    assert [limiter.hit("a") for _ in range(2)] == [0.0, 0.0]
    assert limiter.hit("a") > 0


def test_blocked_hits_do_not_extend_the_wait_unboundedly() -> None:
    clock = FakeClock()
    limiter = RateLimiter(capacity=1, period=10, clock=clock)
    limiter.hit("a")
    first = limiter.hit("a")
    second = limiter.hit("a")
    assert first == pytest.approx(second)


def test_keys_are_independent() -> None:
    limiter = RateLimiter(capacity=1, period=60, clock=FakeClock())
    assert limiter.hit("a") == 0.0
    assert limiter.hit("a") > 0
    assert limiter.hit("b") == 0.0


def test_key_table_is_bounded() -> None:
    limiter = RateLimiter(capacity=1, period=60, max_keys=3, clock=FakeClock())
    for key in "abcdef":
        limiter.hit(key)
    assert len(limiter) == 3
    assert limiter.hit("a") == 0.0


def test_reset_clears_state() -> None:
    limiter = RateLimiter(capacity=1, period=60, clock=FakeClock())
    limiter.hit("a")
    limiter.reset()
    assert limiter.hit("a") == 0.0


@pytest.mark.parametrize("args", [(0, 60), (1, 0), (1, -1)])
def test_invalid_limiter_arguments(args: tuple[int, float]) -> None:
    with pytest.raises(ValueError):
        RateLimiter(*args)


def test_limiter_is_thread_safe() -> None:
    limiter = RateLimiter(capacity=100, period=3600)
    allowed: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        for _ in range(50):
            ok = limiter.hit("shared") == 0.0
            with lock:
                allowed.append(ok)

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(allowed) == 100


def test_gate_limits_concurrency() -> None:
    gate = ConcurrencyGate(slots=1, timeout=0.05)
    with gate.slot() as first:
        assert first is True
        with gate.slot() as second:
            assert second is False
    with gate.slot() as again:
        assert again is True


@pytest.mark.parametrize(
    ("peer", "headers", "header_name", "expected"),
    [
        ("203.0.113.7", {}, "", "203.0.113.7"),
        ("10.0.0.1", {"CF-Connecting-IP": "198.51.100.9"}, "CF-Connecting-IP", "198.51.100.9"),
        ("10.0.0.1", {"CF-Connecting-IP": "198.51.100.9"}, "", "10.0.0.1"),
        ("10.0.0.1", {"CF-Connecting-IP": "not-an-ip"}, "CF-Connecting-IP", "10.0.0.1"),
        ("10.0.0.1", {}, "CF-Connecting-IP", "10.0.0.1"),
        ("2001:db8:1:2:3:4:5:6", {}, "", "2001:db8:1:2::/64"),
        ("::ffff:192.0.2.5", {}, "", "192.0.2.5"),
        ("testclient", {}, "", "unknown"),
        (None, {}, "", "unknown"),
    ],
)
def test_client_key(peer, headers, header_name, expected) -> None:
    assert client_key(peer, headers, header_name) == expected


def test_ipv6_neighbours_share_a_bucket() -> None:
    first = client_key("2001:db8:1:2::1", {}, "")
    second = client_key("2001:db8:1:2:ffff::9", {}, "")
    other = client_key("2001:db8:1:3::1", {}, "")
    assert first == second != other


def test_kdf_endpoints_are_rate_limited(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("SPM_DEMO_DIR", str(tmp_path / "demo"))
    monkeypatch.setattr(web, "kdf_limiter", RateLimiter(capacity=2, period=60))
    client = TestClient(web.app)
    client.get("/api/state")
    for _ in range(2):
        assert client.post("/api/unlock", json={"master_password": "whatever1"}).status_code == 404
    response = client.post("/api/unlock", json={"master_password": "whatever1"})
    assert response.status_code == 429
    body = response.json()
    assert body["error"] == "rate_limited"
    assert body["retry_after"] >= 1
    assert response.headers["retry-after"] == str(body["retry_after"])
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["cache-control"] == "no-store"
    assert client.get("/api/state").status_code == 200
    assert client.get("/healthz").status_code == 200


def test_new_sessions_are_rate_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web, "session_limiter", RateLimiter(capacity=3, period=600))
    codes = [TestClient(web.app).get("/api/state").status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_existing_session_is_not_charged_as_new(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web, "session_limiter", RateLimiter(capacity=1, period=600))
    client = TestClient(web.app)
    for _ in range(10):
        assert client.get("/api/state").status_code == 200
    assert TestClient(web.app).get("/api/state").status_code == 429


def test_general_api_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(web, "api_limiter", RateLimiter(capacity=5, period=60))
    client = TestClient(web.app)
    codes = [client.post("/api/generate", json={}).status_code for _ in range(7)]
    assert codes == [200] * 5 + [429] * 2
    assert client.get("/").status_code == 200


def test_client_ip_header_separates_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SPM_CLIENT_IP_HEADER", "CF-Connecting-IP")
    monkeypatch.setattr(web, "api_limiter", RateLimiter(capacity=1, period=60))
    client = TestClient(web.app)
    first = {"CF-Connecting-IP": "198.51.100.1"}
    second = {"CF-Connecting-IP": "198.51.100.2"}
    assert client.post("/api/generate", json={}, headers=first).status_code == 200
    assert client.post("/api/generate", json={}, headers=first).status_code == 429
    assert client.post("/api/generate", json={}, headers=second).status_code == 200


def test_client_ip_header_ignored_unless_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SPM_CLIENT_IP_HEADER", raising=False)
    monkeypatch.setattr(web, "api_limiter", RateLimiter(capacity=1, period=60))
    client = TestClient(web.app)
    assert client.post("/api/generate", json={}, headers={"CF-Connecting-IP": "198.51.100.1"}).status_code == 200
    assert client.post("/api/generate", json={}, headers={"CF-Connecting-IP": "198.51.100.2"}).status_code == 429


def test_busy_gate_returns_503(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.setenv("SPM_DEMO_DIR", str(tmp_path / "demo"))
    gate = ConcurrencyGate(slots=1, timeout=0.01)
    monkeypatch.setattr(web, "kdf_gate", gate)
    client = TestClient(web.app)
    with gate.slot():
        response = client.post("/api/vault", json={"master_password": "long enough pw"})
    assert response.status_code == 503
    assert response.json()["error"] == "busy"
    assert client.get("/api/state").json()["has_vault"] is False
