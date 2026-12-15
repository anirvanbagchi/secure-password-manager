from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from collections import OrderedDict
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Iterator, Literal

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from spm import generator
from spm.crypto import IV_SIZE
from spm.ratelimit import ConcurrencyGate, RateLimiter, client_key
from spm.errors import (
    DecryptionError,
    EntryExistsError,
    EntryNotFoundError,
    SPMError,
    TamperedVaultError,
    VaultExistsError,
    VaultLockedOutError,
    VaultNotFoundError,
    WrongMasterPasswordError,
)
from spm.vault import Entry, Vault

MAX_SESSIONS = 500
MAX_ENTRIES = 50
MAX_SITE = 100
MAX_USERNAME = 200
MAX_PASSWORD = 256
MAX_NOTES = 2000
MIN_MASTER_PASSWORD_LENGTH = 8

COOKIE_NAME = "spm_demo"
MASKED_PASSWORD = "********"
TAMPERED_ITERATIONS = 100000

STATIC_DIR = Path(__file__).resolve().parent / "static"
ORPHAN_NAME = re.compile(r"^[0-9a-f]{64}\.vault\.json(\.attempts)?$")

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; "
        "connect-src 'self' https://cloudflareinsights.com; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
HSTS_VALUE = "max-age=63072000; includeSubDomains"

TAMPER_OUTCOMES = {
    "TamperedVaultError": "The integrity check failed, so the vault refused to open.",
    "WrongMasterPasswordError": "The master password was wrong, so the attack could not be tested.",
    "VaultLockedOutError": "Unlocking is temporarily locked out after repeated wrong passwords.",
    "VaultNotFoundError": "There is no vault to test.",
}

KDF_ENDPOINTS = frozenset({("POST", "/api/vault"), ("POST", "/api/unlock"), ("POST", "/api/vault/tamper")})
api_limiter = RateLimiter(capacity=300, period=60)
kdf_limiter = RateLimiter(capacity=20, period=60)
session_limiter = RateLimiter(capacity=20, period=600)
kdf_gate = ConcurrencyGate(slots=2, timeout=15.0)


def reset_rate_limits() -> None:
    for limiter in (api_limiter, kdf_limiter, session_limiter):
        limiter.reset()


def _client_ip_header() -> str:
    return os.environ.get("SPM_CLIENT_IP_HEADER", "")


@dataclass
class _Session:
    sid: str
    last_seen: float
    vault: Vault | None = None
    lock: Any = field(default_factory=threading.RLock)


_registry_lock = threading.RLock()
_sessions: OrderedDict[str, _Session] = OrderedDict()


def _demo_dir() -> Path:
    raw = os.environ.get("SPM_DEMO_DIR")
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".spm" / "demo"


def _ttl() -> float:
    try:
        return float(os.environ.get("SPM_DEMO_TTL_SECONDS", "1800"))
    except ValueError:
        return 1800.0


def _cookie_secure() -> bool:
    return os.environ.get("SPM_COOKIE_SECURE", "0") == "1"


def _ensure_demo_dir() -> None:
    _demo_dir().mkdir(mode=0o700, parents=True, exist_ok=True)


def _vault_path(sid: str) -> Path:
    return _demo_dir() / (hashlib.sha256(sid.encode("utf-8")).hexdigest() + ".vault.json")


def _remove_files(sid: str) -> None:
    path = _vault_path(sid)
    for target in (path, Path(str(path) + ".attempts")):
        try:
            target.unlink()
        except OSError:
            pass


def _forget(session: _Session) -> None:
    session.vault = None
    _remove_files(session.sid)


def _purge_expired(now: float) -> None:
    ttl = _ttl()
    with _registry_lock:
        for sid in [sid for sid, s in _sessions.items() if now - s.last_seen > ttl]:
            _forget(_sessions.pop(sid))


def _acquire(cookie: str | None) -> tuple[_Session, bool]:
    now = time.time()
    with _registry_lock:
        _purge_expired(now)
        existing = _sessions.get(cookie) if cookie else None
        if existing is not None:
            existing.last_seen = now
            _sessions.move_to_end(existing.sid)
            return existing, False
        while len(_sessions) >= MAX_SESSIONS:
            _, oldest = _sessions.popitem(last=False)
            _forget(oldest)
        created = _Session(sid=secrets.token_urlsafe(32), last_seen=now)
        _sessions[created.sid] = created
        return created, True


def _sweep_orphans() -> None:
    directory = _demo_dir()
    if not directory.is_dir():
        return
    for item in directory.iterdir():
        if ORPHAN_NAME.match(item.name):
            try:
                item.unlink()
            except OSError:
                pass


@asynccontextmanager
async def _lifespan(_: FastAPI) -> AsyncIterator[None]:
    _sweep_orphans()
    yield


app = FastAPI(
    title="secure-password-manager demo",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=_lifespan,
)


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.extra = extra


def _error(status: int, code: str, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": code, "message": message, **extra}, status_code=status)


@app.exception_handler(ApiError)
async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
    return _error(exc.status, exc.code, exc.message, **exc.extra)


@app.exception_handler(RequestValidationError)
async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    first = exc.errors()[0] if exc.errors() else {}
    where = ".".join(str(part) for part in first.get("loc", ()) if part != "body")
    detail = str(first.get("msg", "Invalid request."))
    return _error(400, "invalid", f"{where}: {detail}" if where else detail)


@app.exception_handler(StarletteHTTPException)
async def _http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = "not_found" if exc.status_code == 404 else "invalid"
    return _error(exc.status_code, code, str(exc.detail))


@app.exception_handler(ValueError)
async def _value_error(_: Request, exc: ValueError) -> JSONResponse:
    return _error(400, "invalid", str(exc) or "Invalid request.")


@app.exception_handler(WrongMasterPasswordError)
async def _wrong_password(_: Request, exc: WrongMasterPasswordError) -> JSONResponse:
    return _error(401, "wrong_password", "Wrong master password.")


@app.exception_handler(EntryNotFoundError)
async def _not_found(_: Request, exc: EntryNotFoundError) -> JSONResponse:
    return _error(404, "not_found", f"No entry named '{exc.site}'.")


@app.exception_handler(VaultNotFoundError)
async def _no_vault(_: Request, exc: VaultNotFoundError) -> JSONResponse:
    return _error(404, "no_vault", "There is no sandbox vault yet. Create one first.")


@app.exception_handler(EntryExistsError)
async def _entry_exists(_: Request, exc: EntryExistsError) -> JSONResponse:
    return _error(409, "exists", f"An entry named '{exc.site}' already exists.")


@app.exception_handler(VaultExistsError)
async def _vault_exists(_: Request, exc: VaultExistsError) -> JSONResponse:
    return _error(409, "exists", "A sandbox vault already exists. Unlock it or reset it.")


@app.exception_handler(TamperedVaultError)
async def _tampered(_: Request, exc: TamperedVaultError) -> JSONResponse:
    return _error(422, "tampered", str(exc) or "The vault failed its integrity check.")


@app.exception_handler(DecryptionError)
async def _decryption(_: Request, exc: DecryptionError) -> JSONResponse:
    return _error(422, "tampered", "An encrypted field failed authentication.")


@app.exception_handler(VaultLockedOutError)
async def _locked_out(_: Request, exc: VaultLockedOutError) -> JSONResponse:
    retry_after = max(1, math.ceil(exc.retry_after))
    return _error(
        423,
        "locked_out",
        f"Too many wrong passwords. Try again in {retry_after} second{'' if retry_after == 1 else 's'}.",
        retry_after=retry_after,
    )


@app.exception_handler(SPMError)
async def _spm_error(_: Request, exc: SPMError) -> JSONResponse:
    return _error(400, "invalid", str(exc) or "Request failed.")


def _known_session(cookie: str | None) -> bool:
    with _registry_lock:
        return bool(cookie) and cookie in _sessions


def _rate_limit_wait(request: Request) -> float:
    peer = request.client.host if request.client else None
    key = client_key(peer, request.headers, _client_ip_header())
    path = request.url.path
    wait = api_limiter.hit(key)
    if not wait and (request.method, path) in KDF_ENDPOINTS:
        wait = kdf_limiter.hit(key)
    if not wait and path != "/api/generate" and not _known_session(request.cookies.get(COOKIE_NAME)):
        wait = session_limiter.hit(key)
    return wait


def _rate_limited(wait: float) -> JSONResponse:
    seconds = max(1, math.ceil(wait))
    response = _error(
        429,
        "rate_limited",
        f"Too many requests. Try again in {seconds} second{'' if seconds == 1 else 's'}.",
        retry_after=seconds,
    )
    response.headers["Retry-After"] = str(seconds)
    return response


@contextmanager
def _kdf_slot() -> Iterator[None]:
    with kdf_gate.slot() as acquired:
        if not acquired:
            raise ApiError(503, "busy", "The demo is busy right now. Try again in a few seconds.", retry_after=5)
        yield


def _apply_headers(response: Response, path: str) -> Response:
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    if _cookie_secure():
        response.headers["Strict-Transport-Security"] = HSTS_VALUE
    if path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.middleware("http")
async def _session_and_headers(request: Request, call_next: Any) -> Response:
    path = request.url.path
    issued: str | None = None
    if path.startswith("/api/"):
        wait = _rate_limit_wait(request)
        if wait > 0:
            return _apply_headers(_rate_limited(wait), path)
    if path.startswith("/api/") and path != "/api/generate":
        session, created = _acquire(request.cookies.get(COOKIE_NAME))
        request.state.session = session
        if created:
            issued = session.sid
    else:
        _purge_expired(time.time())
    response = await call_next(request)
    if issued is not None:
        response.set_cookie(
            COOKIE_NAME,
            issued,
            httponly=True,
            samesite="strict",
            path="/",
            secure=_cookie_secure(),
        )
    return _apply_headers(response, path)


class MasterBody(BaseModel):
    master_password: str = Field(max_length=MAX_PASSWORD)


class NewEntryBody(BaseModel):
    site: str = Field(max_length=MAX_SITE)
    username: str = Field("", max_length=MAX_USERNAME)
    password: str | None = Field(None, max_length=MAX_PASSWORD)
    notes: str = Field("", max_length=MAX_NOTES)
    generate: bool = False
    length: int = 20
    use_symbols: bool = True


class UpdateEntryBody(BaseModel):
    username: str | None = Field(None, max_length=MAX_USERNAME)
    password: str | None = Field(None, max_length=MAX_PASSWORD)
    notes: str | None = Field(None, max_length=MAX_NOTES)
    new_site: str | None = Field(None, max_length=MAX_SITE)
    generate: bool = False
    length: int = 20
    use_symbols: bool = True


class GenerateBody(BaseModel):
    length: int = 20
    use_symbols: bool = True


TamperTarget = Literal["site_name", "ciphertext", "iterations", "swap_passwords", "mac"]


class TamperBody(BaseModel):
    target: TamperTarget
    master_password: str = Field(max_length=MAX_PASSWORD)


def _session(request: Request) -> _Session:
    return request.state.session


def _unlocked(session: _Session) -> Vault:
    if session.vault is None:
        raise ApiError(401, "locked", "The vault is locked. Unlock it first.")
    return session.vault


def _entry_json(entry: Entry, reveal: bool) -> dict[str, str]:
    return {
        "site": entry.site,
        "username": entry.username,
        "password": entry.password if reveal else MASKED_PASSWORD,
        "notes": entry.notes,
        "created_at": entry.created_at,
        "updated_at": entry.updated_at,
    }


@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@app.api_route("/healthz", methods=["GET", "HEAD"])
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/state")
def get_state(request: Request) -> dict[str, Any]:
    session = _session(request)
    with session.lock:
        remaining = max(0, int(_ttl() - (time.time() - session.last_seen)))
        return {
            "has_vault": _vault_path(session.sid).exists(),
            "unlocked": session.vault is not None,
            "expires_in": remaining,
        }


@app.post("/api/vault", status_code=201)
def create_vault(body: MasterBody, request: Request) -> dict[str, bool]:
    session = _session(request)
    if len(body.master_password) < MIN_MASTER_PASSWORD_LENGTH:
        raise ApiError(
            400,
            "invalid",
            f"The master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters.",
        )
    with session.lock:
        _ensure_demo_dir()
        with _kdf_slot():
            session.vault = Vault.create(_vault_path(session.sid), body.master_password)
    return {"has_vault": True, "unlocked": True}


@app.delete("/api/vault", status_code=204, response_class=Response)
def delete_vault(request: Request) -> Response:
    session = _session(request)
    with session.lock:
        _forget(session)
    return Response(status_code=204)


@app.post("/api/unlock")
def unlock(body: MasterBody, request: Request) -> dict[str, bool]:
    session = _session(request)
    with session.lock:
        with _kdf_slot():
            session.vault = Vault.unlock(_vault_path(session.sid), body.master_password)
    return {"unlocked": True}


@app.post("/api/lock")
def lock(request: Request) -> dict[str, bool]:
    session = _session(request)
    with session.lock:
        session.vault = None
    return {"unlocked": False}


@app.get("/api/entries")
def list_entries(request: Request, q: str = "") -> dict[str, list[str]]:
    session = _session(request)
    with session.lock:
        vault = _unlocked(session)
        sites = vault.search(q) if q.strip() else vault.list_sites()
    return {"sites": sites}


def _password_for(
    password: str | None, generate: bool, length: int, use_symbols: bool, required: bool
) -> str | None:
    if generate and password is not None:
        raise ApiError(400, "invalid", "Provide either a password or generate=true, not both.")
    if generate:
        return generator.generate_password(length, use_symbols)
    if password is None and required:
        raise ApiError(400, "invalid", "Provide a password or set generate=true.")
    return password


@app.post("/api/entries", status_code=201)
def add_entry(body: NewEntryBody, request: Request) -> dict[str, str]:
    session = _session(request)
    password = _password_for(body.password, body.generate, body.length, body.use_symbols, True)
    assert password is not None
    with session.lock:
        vault = _unlocked(session)
        if len(vault.list_sites()) >= MAX_ENTRIES:
            raise ApiError(400, "invalid", f"The sandbox is limited to {MAX_ENTRIES} entries.")
        entry = vault.add(body.site, body.username, password, body.notes)
    return _entry_json(entry, reveal=False)


@app.get("/api/entries/{site:path}")
def get_entry(site: str, request: Request) -> dict[str, str]:
    session = _session(request)
    with session.lock:
        entry = _unlocked(session).get(site)
    return _entry_json(entry, reveal=True)


@app.put("/api/entries/{site:path}")
def update_entry(site: str, body: UpdateEntryBody, request: Request) -> dict[str, str]:
    session = _session(request)
    password = _password_for(body.password, body.generate, body.length, body.use_symbols, False)
    with session.lock:
        entry = _unlocked(session).update(
            site,
            username=body.username,
            password=password,
            notes=body.notes,
            new_site=body.new_site,
        )
    return _entry_json(entry, reveal=False)


@app.delete("/api/entries/{site:path}", status_code=204, response_class=Response)
def delete_entry(site: str, request: Request) -> Response:
    session = _session(request)
    with session.lock:
        _unlocked(session).delete(site)
    return Response(status_code=204)


@app.post("/api/generate")
def generate(body: GenerateBody) -> dict[str, str]:
    return {"password": generator.generate_password(body.length, body.use_symbols)}


@app.get("/api/vault/raw")
def raw_vault(request: Request) -> dict[str, str]:
    session = _session(request)
    with session.lock:
        try:
            content = _vault_path(session.sid).read_text(encoding="utf-8")
        except FileNotFoundError:
            raise ApiError(404, "no_vault", "There is no sandbox vault yet. Create one first.") from None
    return {"path": "vault.json", "content": content}


def _flip_ciphertext_bit(blob_b64: str) -> str:
    data = bytearray(base64.b64decode(blob_b64))
    data[min(IV_SIZE, len(data) - 1)] ^= 0x01
    return base64.b64encode(bytes(data)).decode("ascii")


def _apply_tamper(document: dict[str, Any], target: str) -> str:
    entries = document["entries"]
    if target in ("site_name", "ciphertext", "swap_passwords") and not entries:
        raise ApiError(400, "invalid", "Add at least one entry before trying this attack.")
    if target == "swap_passwords" and len(entries) < 2:
        raise ApiError(400, "invalid", "Add at least two entries before trying this attack.")
    if target == "site_name":
        old = entries[0]["site"]
        entries[0]["site"] = "tampered-" + old
        return f'Renamed the first entry from "{old}" to "tampered-{old}" in the plaintext site field.'
    if target == "ciphertext":
        entries[0]["password"] = _flip_ciphertext_bit(entries[0]["password"])
        return f'Flipped one bit in the encrypted password of "{entries[0]["site"]}".'
    if target == "iterations":
        old_iterations = document["kdf"]["iterations"]
        document["kdf"]["iterations"] = TAMPERED_ITERATIONS
        return f"Downgraded kdf.iterations from {old_iterations} to {TAMPERED_ITERATIONS}."
    if target == "swap_passwords":
        first, second = entries[0], entries[1]
        first["password"], second["password"] = second["password"], first["password"]
        return f'Swapped the encrypted password blobs of "{first["site"]}" and "{second["site"]}".'
    original = base64.b64decode(document["mac"])
    document["mac"] = base64.b64encode(hashlib.sha256(original).digest()).decode("ascii")
    return "Replaced the file's HMAC with a different, validly encoded value."


@app.post("/api/vault/tamper")
def tamper(body: TamperBody, request: Request) -> dict[str, Any]:
    session = _session(request)
    with session.lock:
        try:
            document = json.loads(_vault_path(session.sid).read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ApiError(404, "no_vault", "There is no sandbox vault yet. Create one first.") from None
    diff = _apply_tamper(document, body.target)
    workdir = Path(tempfile.mkdtemp(prefix="spm-tamper-"))
    try:
        copy = workdir / "vault.json"
        copy.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        error: str | None = None
        message = "vault unlocked normally"
        try:
            with _kdf_slot():
                Vault.unlock(copy, body.master_password)
        except SPMError as exc:
            error = type(exc).__name__
            message = TAMPER_OUTCOMES.get(error, "The vault could not be unlocked.")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    detected = error is not None and error != "WrongMasterPasswordError"
    return {
        "target": body.target,
        "detected": detected,
        "error": error,
        "message": message,
        "diff": diff,
    }


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def main() -> None:
    uvicorn.run(
        app,
        host=os.environ.get("SPM_HOST", "0.0.0.0"),
        port=int(os.environ.get("SPM_PORT", "8000")),
    )
