from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from spm import web

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def demo_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    demo = tmp_path / "demo"
    monkeypatch.setenv("SPM_DEMO_DIR", str(demo))
    monkeypatch.delenv("SPM_COOKIE_SECURE", raising=False)
    monkeypatch.delenv("SPM_DEMO_TTL_SECONDS", raising=False)
    web._sessions.clear()
    yield demo
    web._sessions.clear()


@pytest.fixture
def client() -> TestClient:
    return TestClient(web.app)


def vault_files(demo: Path) -> list[Path]:
    if not demo.exists():
        return []
    return sorted(demo.iterdir())


def create_vault(client: TestClient, password: str = PASSWORD) -> None:
    response = client.post("/api/vault", json={"master_password": password})
    assert response.status_code == 201


def add(client: TestClient, site: str, **fields: object) -> dict:
    body = {"site": site, "username": "user", "password": "hunter2-secret", "notes": "private note"}
    body.update(fields)
    response = client.post("/api/entries", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def assert_error(response, status: int, code: str) -> dict:
    assert response.status_code == status, response.text
    body = response.json()
    assert body["error"] == code
    assert isinstance(body["message"], str) and body["message"]
    return body


def test_healthz_has_no_session(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert "set-cookie" not in response.headers


def test_index_serves_html(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "<html" in response.text.lower()


def test_static_assets_served(client: TestClient) -> None:
    css = client.get("/static/style.css")
    assert css.status_code == 200
    assert css.headers["content-type"].startswith("text/css")
    script = client.get("/static/app.js")
    assert script.status_code == 200
    assert "javascript" in script.headers["content-type"]


def test_cookie_flags(client: TestClient) -> None:
    response = client.get("/api/state")
    cookie = response.headers["set-cookie"]
    assert cookie.startswith("spm_demo=")
    assert "HttpOnly" in cookie
    assert "SameSite=strict" in cookie
    assert "Path=/" in cookie
    assert "Secure" not in cookie
    assert "set-cookie" not in client.get("/api/state").headers


def test_cookie_secure_flag(monkeypatch: pytest.MonkeyPatch, client: TestClient) -> None:
    monkeypatch.setenv("SPM_COOKIE_SECURE", "1")
    assert "Secure" in client.get("/api/state").headers["set-cookie"]


def test_initial_state(client: TestClient) -> None:
    body = client.get("/api/state").json()
    assert body["has_vault"] is False
    assert body["unlocked"] is False
    assert 0 < body["expires_in"] <= 1800


def test_full_flow(client: TestClient, demo_env: Path) -> None:
    create_vault(client)
    assert client.get("/api/state").json()["unlocked"] is True
    assert len(vault_files(demo_env)) == 1

    masked = add(client, "github.com", username="octocat", notes="work")
    assert masked["password"] == "********"
    assert masked["site"] == "github.com"

    generated = client.post(
        "/api/entries",
        json={"site": "example.org", "username": "me", "generate": True, "length": 24, "use_symbols": False},
    )
    assert generated.status_code == 201
    assert generated.json()["password"] == "********"
    fetched = client.get("/api/entries/example.org").json()
    assert len(fetched["password"]) == 24
    assert fetched["password"].isalnum()

    assert client.get("/api/entries").json() == {"sites": ["example.org", "github.com"]}
    assert client.get("/api/entries", params={"q": "GIT"}).json() == {"sites": ["github.com"]}
    assert client.get("/api/entries", params={"q": "zzz"}).json() == {"sites": []}

    entry = client.get("/api/entries/github.com").json()
    assert entry["username"] == "octocat"
    assert entry["password"] == "hunter2-secret"
    assert entry["notes"] == "work"
    assert set(entry) == {"site", "username", "password", "notes", "created_at", "updated_at"}

    updated = client.put(
        "/api/entries/github.com",
        json={"new_site": "gitlab.com", "notes": "changed", "password": "new-secret-1"},
    )
    assert updated.status_code == 200
    assert updated.json()["site"] == "gitlab.com"
    assert updated.json()["password"] == "********"
    assert client.get("/api/entries/gitlab.com").json()["password"] == "new-secret-1"

    regenerated = client.put("/api/entries/gitlab.com", json={"generate": True, "length": 30})
    assert regenerated.status_code == 200
    assert len(client.get("/api/entries/gitlab.com").json()["password"]) == 30

    assert client.delete("/api/entries/gitlab.com").status_code == 204
    assert client.get("/api/entries").json() == {"sites": ["example.org"]}


def test_lock_and_unlock(client: TestClient) -> None:
    create_vault(client)
    add(client, "github.com")
    assert client.post("/api/lock").json() == {"unlocked": False}
    assert_error(client.get("/api/entries"), 401, "locked")
    assert client.post("/api/unlock", json={"master_password": PASSWORD}).json() == {"unlocked": True}
    assert client.get("/api/entries").json() == {"sites": ["github.com"]}


def test_delete_vault(client: TestClient, demo_env: Path) -> None:
    create_vault(client)
    assert client.delete("/api/vault").status_code == 204
    assert vault_files(demo_env) == []
    state = client.get("/api/state").json()
    assert state["has_vault"] is False
    assert state["unlocked"] is False
    assert_error(client.get("/api/entries"), 401, "locked")


def test_site_with_slash(client: TestClient) -> None:
    create_vault(client)
    add(client, "a/b.example")
    assert client.get("/api/entries/a%2Fb.example").json()["site"] == "a/b.example"
    assert client.delete("/api/entries/a%2Fb.example").status_code == 204


def test_error_invalid(client: TestClient) -> None:
    assert_error(client.post("/api/vault", json={"master_password": "short"}), 400, "invalid")
    create_vault(client)
    assert_error(client.post("/api/entries", json={"site": "x", "username": "u"}), 400, "invalid")
    assert_error(
        client.post("/api/entries", json={"site": "x", "password": "p", "generate": True}),
        400,
        "invalid",
    )
    assert_error(client.post("/api/entries", json={"site": "  ", "password": "p"}), 400, "invalid")
    assert_error(client.post("/api/entries", json={"site": "x", "password": ""}), 400, "invalid")
    assert_error(client.post("/api/entries", json={"site": "x", "generate": True, "length": 2}), 400, "invalid")
    assert_error(client.post("/api/entries", json={"site": "s" * 101, "password": "p"}), 400, "invalid")
    assert_error(client.post("/api/entries", json={"site": "x", "password": "p" * 257}), 400, "invalid")
    assert_error(client.post("/api/entries", json={"site": "x", "password": "p", "notes": "n" * 2001}), 400, "invalid")
    assert_error(client.post("/api/generate", json={"length": 3}), 400, "invalid")


def test_validation_errors_use_error_shape(client: TestClient) -> None:
    assert_error(client.post("/api/unlock", json={}), 400, "invalid")
    assert_error(client.post("/api/unlock", content=b"not json", headers={"content-type": "application/json"}), 400, "invalid")
    assert_error(client.post("/api/vault/tamper", json={"target": "nope", "master_password": "x"}), 400, "invalid")


def test_unknown_route_uses_error_shape(client: TestClient) -> None:
    assert_error(client.get("/api/nope"), 404, "not_found")


def test_max_entries(monkeypatch: pytest.MonkeyPatch, client: TestClient) -> None:
    monkeypatch.setattr(web, "MAX_ENTRIES", 2)
    create_vault(client)
    add(client, "one")
    add(client, "two")
    response = client.post("/api/entries", json={"site": "three", "password": "p"})
    assert_error(response, 400, "invalid")


def test_error_locked(client: TestClient) -> None:
    assert_error(client.get("/api/entries"), 401, "locked")
    assert_error(client.post("/api/entries", json={"site": "x", "password": "p"}), 401, "locked")
    assert_error(client.get("/api/entries/x"), 401, "locked")
    assert_error(client.put("/api/entries/x", json={"notes": "n"}), 401, "locked")
    assert_error(client.delete("/api/entries/x"), 401, "locked")


def test_error_wrong_password(client: TestClient) -> None:
    create_vault(client)
    assert_error(client.post("/api/unlock", json={"master_password": "wrong password"}), 401, "wrong_password")
    state = client.get("/api/state").json()
    assert state["unlocked"] is True


def test_error_no_vault(client: TestClient) -> None:
    assert_error(client.post("/api/unlock", json={"master_password": PASSWORD}), 404, "no_vault")
    assert_error(client.get("/api/vault/raw"), 404, "no_vault")
    assert_error(client.post("/api/vault/tamper", json={"target": "mac", "master_password": PASSWORD}), 404, "no_vault")


def test_error_not_found(client: TestClient) -> None:
    create_vault(client)
    assert_error(client.get("/api/entries/missing"), 404, "not_found")
    assert_error(client.put("/api/entries/missing", json={"notes": "n"}), 404, "not_found")
    assert_error(client.delete("/api/entries/missing"), 404, "not_found")


def test_error_exists(client: TestClient) -> None:
    create_vault(client)
    assert_error(client.post("/api/vault", json={"master_password": PASSWORD}), 409, "exists")
    add(client, "github.com")
    assert_error(client.post("/api/entries", json={"site": "GitHub.com", "password": "p"}), 409, "exists")
    add(client, "other.com")
    assert_error(client.put("/api/entries/other.com", json={"new_site": "github.com"}), 409, "exists")


def test_error_tampered_on_disk(client: TestClient, demo_env: Path) -> None:
    create_vault(client)
    add(client, "github.com")
    (path,) = vault_files(demo_env)
    document = json.loads(path.read_text())
    document["entries"][0]["site"] = "evil.com"
    path.write_text(json.dumps(document))
    client.post("/api/lock")
    body = assert_error(client.post("/api/unlock", json={"master_password": PASSWORD}), 422, "tampered")
    assert PASSWORD not in body["message"]


def test_error_locked_out(monkeypatch: pytest.MonkeyPatch, client: TestClient) -> None:
    monkeypatch.setattr("spm.vault.MAX_FAILED_ATTEMPTS", 2)
    create_vault(client)
    for _ in range(2):
        assert_error(client.post("/api/unlock", json={"master_password": "wrong password"}), 401, "wrong_password")
    body = assert_error(client.post("/api/unlock", json={"master_password": PASSWORD}), 423, "locked_out")
    assert isinstance(body["retry_after"], int)
    assert 1 <= body["retry_after"] <= 30


def test_generate_needs_no_session(client: TestClient) -> None:
    response = client.post("/api/generate", json={"length": 18, "use_symbols": False})
    assert response.status_code == 200
    password = response.json()["password"]
    assert len(password) == 18 and password.isalnum()
    assert "set-cookie" not in response.headers
    assert len(client.post("/api/generate", json={}).json()["password"]) == 20


def test_raw_vault_shows_structure_not_secrets(client: TestClient, demo_env: Path) -> None:
    create_vault(client)
    add(client, "github.com", username="octocat-user", password="hunter2-secret", notes="private note")
    client.post("/api/lock")
    response = client.get("/api/vault/raw")
    assert response.status_code == 200
    body = response.json()
    assert body["path"] == "vault.json"
    content = body["content"]
    assert "github.com" in content
    for secret in ("octocat-user", "hunter2-secret", "private note", PASSWORD):
        assert secret not in content
    assert str(demo_env) not in json.dumps(body)
    (path,) = vault_files(demo_env)
    assert content == path.read_text()
    document = json.loads(content)
    assert document["format"] == "spm-vault"
    assert document["kdf"]["iterations"] == 600000


def test_tamper_each_target_detected_and_real_file_untouched(client: TestClient, demo_env: Path) -> None:
    create_vault(client)
    add(client, "github.com")
    add(client, "gitlab.com")
    (path,) = vault_files(demo_env)
    before = path.read_bytes()
    listing_before = vault_files(demo_env)
    for target in ("site_name", "ciphertext", "iterations", "swap_passwords", "mac"):
        response = client.post("/api/vault/tamper", json={"target": target, "master_password": PASSWORD})
        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body) == {"target", "detected", "error", "message", "diff"}
        assert body["target"] == target
        assert body["detected"] is True, body
        assert body["error"] == "TamperedVaultError"
        assert body["diff"]
        assert path.read_bytes() == before
        assert vault_files(demo_env) == listing_before
    assert client.get("/api/entries/github.com").json()["password"] == "hunter2-secret"


def test_tamper_with_wrong_password_is_not_detected(client: TestClient, demo_env: Path) -> None:
    create_vault(client)
    add(client, "github.com")
    (path,) = vault_files(demo_env)
    before = path.read_bytes()
    response = client.post("/api/vault/tamper", json={"target": "ciphertext", "master_password": "not the password"})
    assert response.status_code == 200
    body = response.json()
    assert body["detected"] is False
    assert body["error"] == "WrongMasterPasswordError"
    assert path.read_bytes() == before
    assert vault_files(demo_env) == [path]


def test_tamper_needs_entries(client: TestClient) -> None:
    create_vault(client)
    for target in ("site_name", "ciphertext", "swap_passwords"):
        assert_error(
            client.post("/api/vault/tamper", json={"target": target, "master_password": PASSWORD}),
            400,
            "invalid",
        )
    add(client, "only.one")
    assert_error(
        client.post("/api/vault/tamper", json={"target": "swap_passwords", "master_password": PASSWORD}),
        400,
        "invalid",
    )


def test_tamper_on_empty_vault_still_detects_mac_and_iterations(client: TestClient) -> None:
    create_vault(client)
    for target in ("iterations", "mac"):
        body = client.post("/api/vault/tamper", json={"target": target, "master_password": PASSWORD}).json()
        assert body["detected"] is True


def test_security_headers(client: TestClient) -> None:
    for response in (client.get("/"), client.get("/healthz"), client.get("/api/state"), client.get("/static/style.css")):
        headers = response.headers
        csp = headers["content-security-policy"]
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "script-src 'self' https://static.cloudflareinsights.com;" in csp
        assert "connect-src 'self' https://cloudflareinsights.com;" in csp
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
        assert "style-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["referrer-policy"] == "no-referrer"
        assert headers["x-frame-options"] == "DENY"
        assert headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"
        assert headers["cross-origin-opener-policy"] == "same-origin"
        assert headers["cross-origin-resource-policy"] == "same-origin"
        assert "strict-transport-security" not in headers
    assert client.get("/api/state").headers["cache-control"] == "no-store"
    assert client.get("/api/missing").headers["cache-control"] == "no-store"


def test_hsts_only_when_served_over_https(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "strict-transport-security" not in client.get("/").headers
    monkeypatch.setenv("SPM_COOKIE_SECURE", "1")
    for path in ("/", "/healthz", "/api/state", "/static/app.js"):
        assert client.get(path).headers["strict-transport-security"] == "max-age=63072000; includeSubDomains"


def test_head_requests_supported(client: TestClient) -> None:
    for path in ("/", "/healthz", "/static/style.css"):
        response = client.head(path)
        assert response.status_code == 200, path
        assert response.content == b""
        assert response.headers["x-frame-options"] == "DENY"
    assert client.get("/api/missing").headers["x-frame-options"] == "DENY"


def test_sessions_are_isolated(demo_env: Path) -> None:
    first = TestClient(web.app)
    second = TestClient(web.app)
    create_vault(first)
    add(first, "github.com")
    assert second.get("/api/state").json() == {**second.get("/api/state").json(), "has_vault": False, "unlocked": False}
    assert_error(second.get("/api/entries"), 401, "locked")
    assert_error(second.get("/api/entries/github.com"), 401, "locked")
    assert_error(second.get("/api/vault/raw"), 404, "no_vault")
    create_vault(second, "another master password")
    assert second.get("/api/entries").json() == {"sites": []}
    assert first.get("/api/entries").json() == {"sites": ["github.com"]}
    assert len(vault_files(demo_env)) == 2


def test_forged_cookie_gets_fresh_session(client: TestClient) -> None:
    create_vault(client)
    forger = TestClient(web.app)
    forger.cookies.set("spm_demo", "not-a-real-session")
    response = forger.get("/api/state")
    assert response.json()["unlocked"] is False
    assert "spm_demo=" in response.headers["set-cookie"]
    assert "not-a-real-session" not in response.headers["set-cookie"]


def test_ttl_expiry_deletes_everything(monkeypatch: pytest.MonkeyPatch, client: TestClient, demo_env: Path) -> None:
    monkeypatch.setenv("SPM_DEMO_TTL_SECONDS", "100")
    clock = [10_000.0]
    monkeypatch.setattr(web.time, "time", lambda: clock[0])
    create_vault(client)
    add(client, "github.com")
    assert len(vault_files(demo_env)) == 1
    assert len(web._sessions) == 1
    old_cookie = client.cookies.get("spm_demo")

    clock[0] += 60
    state = client.get("/api/state").json()
    assert state["unlocked"] is True
    assert 0 < state["expires_in"] <= 100

    clock[0] += 101
    state = client.get("/api/state").json()
    assert state["has_vault"] is False
    assert state["unlocked"] is False
    assert vault_files(demo_env) == []
    assert client.cookies.get("spm_demo") != old_cookie
    assert len(web._sessions) == 1


def test_ttl_sweep_runs_on_any_request(monkeypatch: pytest.MonkeyPatch, client: TestClient, demo_env: Path) -> None:
    monkeypatch.setenv("SPM_DEMO_TTL_SECONDS", "100")
    clock = [5_000.0]
    monkeypatch.setattr(web.time, "time", lambda: clock[0])
    create_vault(client)
    clock[0] += 500
    assert TestClient(web.app).get("/healthz").status_code == 200
    assert vault_files(demo_env) == []
    assert web._sessions == {}


def test_lru_eviction_deletes_files(monkeypatch: pytest.MonkeyPatch, demo_env: Path) -> None:
    monkeypatch.setattr(web, "MAX_SESSIONS", 2)
    victim = TestClient(web.app)
    create_vault(victim)
    assert len(vault_files(demo_env)) == 1
    TestClient(web.app).get("/api/state")
    TestClient(web.app).get("/api/state")
    assert len(web._sessions) == 2
    assert vault_files(demo_env) == []
    assert victim.get("/api/state").json()["has_vault"] is False


def test_demo_dir_is_private(client: TestClient, demo_env: Path) -> None:
    create_vault(client)
    assert (demo_env.stat().st_mode & 0o777) == 0o700
    (path,) = vault_files(demo_env)
    assert path.name.endswith(".vault.json")
    assert len(path.name) == 64 + len(".vault.json")
    assert client.cookies.get("spm_demo") not in path.name


def test_startup_removes_orphaned_vaults(demo_env: Path) -> None:
    demo_env.mkdir(parents=True)
    orphan = demo_env / ("a" * 64 + ".vault.json")
    orphan_attempts = demo_env / ("a" * 64 + ".vault.json.attempts")
    unrelated = demo_env / "notes.txt"
    for item in (orphan, orphan_attempts, unrelated):
        item.write_text("x")
    with TestClient(web.app):
        pass
    assert not orphan.exists()
    assert not orphan_attempts.exists()
    assert unrelated.exists()


def test_main_uses_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict = {}
    monkeypatch.setattr(web.uvicorn, "run", lambda application, **kwargs: captured.update(app=application, **kwargs))
    monkeypatch.setenv("SPM_HOST", "127.0.0.1")
    monkeypatch.setenv("SPM_PORT", "8123")
    web.main()
    assert captured == {"app": web.app, "host": "127.0.0.1", "port": 8123}
    monkeypatch.delenv("SPM_HOST")
    monkeypatch.delenv("SPM_PORT")
    web.main()
    assert captured["host"] == "0.0.0.0" and captured["port"] == 8000


def test_tamper_messages_are_fixed_strings(client: TestClient) -> None:
    create_vault(client)
    add(client, "one.example")
    for password in (PASSWORD, "wrong-password-here"):
        body = client.post("/api/vault/tamper", json={"target": "site_name", "master_password": password}).json()
        assert body["message"] in web.TAMPER_OUTCOMES.values()
