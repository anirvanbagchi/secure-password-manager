# secure-password-manager: Interface Contract

This document is the single source of truth for the interfaces between modules.
If something here is ambiguous, ask the orchestrator (session `password-project-1`).
Do not change an interface on your own.

Project root: the repository root
Package: `src/spm/` (import name `spm`). Python 3.11+.
Virtualenv: `.venv/` already has `cryptography` and `pytest` installed. Run tests with `.venv/bin/python -m pytest`.

---

## 0. Ground rules (all workers)

1. **File ownership is strict.** Edit only the files assigned to you below. Do not create, edit, rename, or delete any other file. If you think a file you don't own needs a change, message the orchestrator.
2. **No git.** Do not run `git add`, `commit`, `stash`, `checkout`, `reset`, `rebase`, or anything else that changes the repository. The orchestrator commits.
3. **No comments in code.** No `#` comments and no docstrings, in source or tests. Use clear names instead.
4. **Dependencies:** standard library plus `cryptography` only. The one exception is `src/spm/web.py`, which may also use `fastapi` and `uvicorn`. Tests use `pytest`, and `tests/test_web.py` may also use `fastapi.testclient` (backed by `httpx`).
5. Use type hints on every public function. `from __future__ import annotations` is allowed.
6. Use `secrets` or `os.urandom` for all randomness. **Never** use `random`.
7. Never print, log, or put secrets (master password, keys, entry passwords) into exception messages.
8. Your tests must pass with `.venv/bin/python -m pytest tests/<your test file>`. Keep them fast: each PBKDF2 derivation at 600,000 iterations costs about 0.2 to 0.5 s, so share derived keys and unlocked vaults through module- or session-scoped fixtures where you can.
9. **When you finish**, run your tests one last time, then send a message to session `password-project-1` that starts with `DONE`, lists your files, and gives your test count. If you're blocked, send a message starting with `BLOCKED` instead.
10. `tests/conftest.py` (orchestrator-owned) gives every test an isolated `HOME`, clears `SPM_VAULT`, and provides a `vault_path` fixture (a not-yet-existing path in a not-yet-existing directory under `tmp_path`).

### File ownership

| File | Owner |
|---|---|
| `src/spm/crypto.py` | **Worker 1** |
| `tests/test_crypto.py` | **Worker 1** |
| `src/spm/vault.py` | **Worker 2** |
| `tests/test_vault.py` | **Worker 2** |
| `src/spm/cli.py` | **Worker 3** |
| `src/spm/generator.py` | **Worker 3** |
| `tests/test_cli.py` | **Worker 3** |
| `tests/test_generator.py` | **Worker 3** |
| `src/spm/web.py`, `src/spm/static/*` | **Worker 1** (second assignment, after crypto) |
| `tests/test_web.py` | **Worker 1** (second assignment, after crypto) |
| `src/spm/__init__.py`, `src/spm/__main__.py`, `src/spm/errors.py` | Orchestrator |
| `tests/conftest.py`, `tests/test_integration.py` | Orchestrator |
| `pyproject.toml`, `requirements.txt`, `.gitignore`, `CONTRACT.md`, `README.md`, `LICENSE` | Orchestrator |
| `Dockerfile`, `.dockerignore`, `docker-compose.yml` | Orchestrator |

Dependency direction (no cycles): `errors` ← `crypto` ← `vault` ← `cli` → `generator`, and `vault` ← `web` → `generator`.
`crypto` must not import `vault` or `cli`. `vault` must not import `cli`.

---

## 1. Shared exceptions: `src/spm/errors.py` (already written, read-only for workers)

```python
class SPMError(Exception): ...
class DecryptionError(SPMError): ...
class WrongMasterPasswordError(SPMError): ...
class TamperedVaultError(SPMError): ...
class EntryNotFoundError(SPMError):
    site: str
    def __init__(self, site: str) -> None: ...
class EntryExistsError(SPMError):
    site: str
    def __init__(self, site: str) -> None: ...
class VaultNotFoundError(SPMError):
    path: str
    def __init__(self, path: str) -> None: ...
class VaultExistsError(SPMError):
    path: str
    def __init__(self, path: str) -> None: ...
class VaultLockedOutError(SPMError):
    retry_after: float
    def __init__(self, retry_after: float) -> None: ...
```

| Exception | Raised by | Meaning |
|---|---|---|
| `DecryptionError` | crypto | AES-GCM authentication failed, or the blob is malformed (too short). Low-level, so `vault` must catch it and re-raise as one of the two below. It must never reach the CLI. |
| `WrongMasterPasswordError` | vault | The verification token did not decrypt under the derived key. |
| `TamperedVaultError` | vault | Invalid structure, unsupported version, bad field, HMAC mismatch, or an entry field that fails to decrypt after a successful unlock. |
| `EntryNotFoundError` | vault | No entry matches the site. |
| `EntryExistsError` | vault | An entry with that site already exists (add, or update with `new_site`). |
| `VaultNotFoundError` | vault | `unlock` on a path with no file. |
| `VaultExistsError` | vault | `create` on a path that already exists. |
| `VaultLockedOutError` | vault | `unlock` called during a lockout window. |

Plain `ValueError` is used for invalid arguments (empty site, empty master password, bad lengths, wrong key or salt size). `TypeError` is not part of the contract.

---

## 2. `src/spm/crypto.py` (Worker 1)

Use `cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC`, `cryptography.hazmat.primitives.kdf.hkdf.HKDF`, `cryptography.hazmat.primitives.ciphers.aead.AESGCM`, and `hmac`/`hashlib` from the standard library (or `cryptography.hazmat.primitives.hmac`).

### Constants (exact names and values)

```python
SALT_SIZE: int = 16
IV_SIZE: int = 12
KEY_SIZE: int = 32
TAG_SIZE: int = 16
MAC_SIZE: int = 32
MIN_ITERATIONS: int = 600_000
DEFAULT_ITERATIONS: int = 600_000
```

### Functions

```python
def generate_salt() -> bytes
```
Returns `SALT_SIZE` (16) bytes from `os.urandom` / `secrets.token_bytes`.

```python
def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes
```
- PBKDF2-HMAC-SHA256, output length `KEY_SIZE` (32).
- The password is normalized with `unicodedata.normalize("NFC", password)` and then encoded as UTF-8.
- `ValueError` if `password == ""`, if `len(salt) != SALT_SIZE`, or if `iterations < MIN_ITERATIONS`.
- Deterministic: the same inputs give the same output.

```python
def derive_subkeys(master_key: bytes) -> tuple[bytes, bytes]
```
- Returns `(enc_key, mac_key)`, each 32 bytes, both derived from `master_key` with HKDF-SHA256 (`salt=None`).
- `info=b"spm-v1-encryption"` for `enc_key` and `info=b"spm-v1-mac"` for `mac_key`.
- `ValueError` if `len(master_key) != KEY_SIZE`.
- This gives key separation: the AES key and the HMAC key are never the same bytes.

```python
def encrypt(key: bytes, plaintext: bytes, associated_data: bytes | None = None) -> bytes
```
- AES-256-GCM. Generates a **fresh random 12-byte IV on every call** (never derived, never a counter, never reused).
- Returns `iv || ciphertext || tag`, so `len(result) == IV_SIZE + len(plaintext) + TAG_SIZE`.
- `associated_data` is authenticated but not encrypted. Decryption must pass the same AD.
- `ValueError` if `len(key) != KEY_SIZE`.
- An empty `plaintext` is allowed, so an empty `notes` value still gets encrypted.

```python
def decrypt(key: bytes, blob: bytes, associated_data: bytes | None = None) -> bytes
```
- Takes the output of `encrypt`: splits off the first `IV_SIZE` bytes as the IV and decrypts the rest.
- Raises `spm.errors.DecryptionError` if `len(blob) < IV_SIZE + TAG_SIZE`, or if authentication fails (catch `cryptography.exceptions.InvalidTag`). Do not leak the underlying exception message. Use `raise DecryptionError(...) from None`.
- `ValueError` if `len(key) != KEY_SIZE`.

```python
def compute_mac(key: bytes, data: bytes) -> bytes
```
HMAC-SHA256 of `data`. Returns `MAC_SIZE` (32) bytes. `ValueError` if `len(key) != KEY_SIZE`.

```python
def verify_mac(key: bytes, data: bytes, mac: bytes) -> bool
```
Constant-time comparison (`hmac.compare_digest`). Returns `True` or `False` and never raises on a mismatch or a wrong-length `mac`. `ValueError` if `len(key) != KEY_SIZE`.

### Required tests (`tests/test_crypto.py`), at minimum
- Encrypt then decrypt round trip, including empty plaintext and non-ASCII bytes.
- Two encryptions of the same plaintext produce different IVs and different blobs.
- Flipping any bit in the IV, the ciphertext, or the tag raises `DecryptionError`.
- A wrong key raises `DecryptionError`. Mismatched associated data raises `DecryptionError`. A truncated blob raises `DecryptionError`.
- `derive_key` is deterministic, changes when the salt or password changes, produces 32 bytes, and rejects `iterations < 600_000`, a bad salt length, and an empty password.
- NFC normalization: `"é"` and `"é"` derive the same key.
- `derive_subkeys` returns two distinct 32-byte keys, deterministic for the same input.
- `compute_mac`/`verify_mac` round trip, rejection of tampered data, and rejection of a wrong-length mac without raising.
- `generate_salt` returns 16 bytes and two calls differ.

---

## 3. `src/spm/vault.py` (Worker 2)

### Module constants (exact names)

```python
FORMAT_NAME: str = "spm-vault"
FORMAT_VERSION: int = 1
VERIFIER_PLAINTEXT: bytes = b"spm-vault-verifier-v1"
MAX_FAILED_ATTEMPTS: int = 5
LOCKOUT_SECONDS: int = 30
```

`vault.py` must `import time` and call `time.time()` at call time, and must read `MAX_FAILED_ATTEMPTS` / `LOCKOUT_SECONDS` from module globals at call time, so tests can `monkeypatch` them.

### On-disk format (version 1)

The vault is one UTF-8 JSON file. Binary values are standard base64 (`base64.b64encode(...).decode("ascii")`).

```json
{
  "format": "spm-vault",
  "version": 1,
  "kdf": {
    "name": "pbkdf2-hmac-sha256",
    "salt": "<b64, 16 bytes>",
    "iterations": 600000
  },
  "cipher": "aes-256-gcm",
  "verifier": "<b64 of encrypt(enc_key, VERIFIER_PLAINTEXT, b\"spm:v1:verifier\")>",
  "entries": [
    {
      "id": "<32 lowercase hex chars, secrets.token_hex(16)>",
      "site": "github.com",
      "created_at": "2026-12-14T22:00:00Z",
      "updated_at": "2026-12-14T22:00:00Z",
      "username": "<b64 of encrypt(enc_key, username_utf8, aad(id, \"username\"))>",
      "password": "<b64 of encrypt(enc_key, password_utf8, aad(id, \"password\"))>",
      "notes":    "<b64 of encrypt(enc_key, notes_utf8, aad(id, \"notes\"))>"
    }
  ],
  "mac": "<b64 of compute_mac(mac_key, canonical_bytes(document_without_mac))>"
}
```

- **Plaintext:** `format`, `version`, `kdf`, `cipher`, `entries[].id`, `entries[].site`, `entries[].created_at`, `entries[].updated_at`.
- **Encrypted:** `verifier`, `entries[].username`, `entries[].password`, `entries[].notes`.
- `aad(id, field) = f"spm:v1:{id}:{field}".encode("ascii")`. This binds each ciphertext to its entry and field, so blobs can't be swapped between entries or fields.
- Timestamps are UTC, `datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")`.
- `canonical_bytes(obj) = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")`, where `obj` is the whole document dict with the `"mac"` key removed.
- The HMAC covers **everything** except itself, including salt, iteration count, verifier, site names, ids, timestamps, and entry order. Editing any byte of meaning in the file is detected at unlock.
- Keys: `master_key = derive_key(master_password, salt, iterations)`, then `enc_key, mac_key = derive_subkeys(master_key)`.
- Entries are stored in the order they were added. Writing the file uses `json.dumps(doc, indent=2)` plus a trailing newline (pretty output is fine because the MAC uses `canonical_bytes`, not the file bytes).

### Lockout state file

- Path: `Path(str(vault_path) + ".attempts")`, e.g. `vault.json.attempts`.
- Content: `{"failures": <int>, "locked_until": <float epoch seconds>}`. Written atomically with mode `0o600`.
- It is a separate, unauthenticated file: it can't sit inside the MAC'd vault because the key is unknown when a wrong password is entered. This is a usability speed bump against repeated guessing through the tool, not protection against offline attacks. PBKDF2 is the real defense, and the README will say so.
- If the file is missing or unparseable, treat it as `failures=0, locked_until=0`.

### Atomic writes (vault file and attempts file)

1. `parent.mkdir(mode=0o700, parents=True, exist_ok=True)`.
2. `fd, tmp = tempfile.mkstemp(dir=parent, prefix="." + name + ".", suffix=".tmp")`.
3. Write all bytes, `flush`, `os.fsync(fd)`, then `os.chmod(tmp, 0o600)`.
4. `os.replace(tmp, path)`.
5. Best-effort `fsync` of the parent directory (ignore `OSError`).
6. On any exception, remove `tmp` if it still exists and re-raise.

The vault file must never be left half-written.

### Public API

```python
from dataclasses import dataclass

@dataclass(frozen=True)
class Entry:
    site: str
    username: str
    password: str
    notes: str
    created_at: str
    updated_at: str


class Vault:
    @classmethod
    def create(cls, path: str | os.PathLike[str], master_password: str) -> Vault: ...
    @classmethod
    def unlock(cls, path: str | os.PathLike[str], master_password: str) -> Vault: ...
    @property
    def path(self) -> Path: ...
    def add(self, site: str, username: str, password: str, notes: str = "") -> Entry: ...
    def get(self, site: str) -> Entry: ...
    def search(self, query: str) -> list[str]: ...
    def list_sites(self) -> list[str]: ...
    def update(
        self,
        site: str,
        *,
        username: str | None = None,
        password: str | None = None,
        notes: str | None = None,
        new_site: str | None = None,
    ) -> Entry: ...
    def delete(self, site: str) -> None: ...
```

A `Vault` instance is always unlocked: the only ways to get one are `create` and `unlock`. It holds `enc_key` and `mac_key` in memory, never the master password. Don't expose keys as public attributes.

#### Site names
- Before use, every `site` argument is `.strip()`ped. An empty result raises `ValueError`.
- Site names are stored as given (after stripping).
- **Matching is case-insensitive** (`str.casefold()`), and site names are unique case-insensitively. `get("GitHub.com")` finds `github.com`, and `add("GITHUB.COM", ...)` when `github.com` exists raises `EntryExistsError`.

#### `create(path, master_password)`
- `ValueError` if `master_password == ""`. The minimum length policy belongs to the CLI, not here.
- `VaultExistsError` if `path` exists.
- Creates parent directories (mode `0o700`), generates the salt, uses `DEFAULT_ITERATIONS`, derives keys, encrypts the verifier, writes an empty-entries vault atomically with mode `0o600`, and returns the unlocked `Vault`.

#### `unlock(path, master_password)`, in this exact order
1. Read the attempts file. If `locked_until > time.time()`, raise `VaultLockedOutError(locked_until - time.time())` **without** deriving a key.
2. If the vault file doesn't exist, raise `VaultNotFoundError(str(path))`.
3. Parse and validate the structure. Any problem raises `TamperedVaultError`: invalid JSON or UTF-8, a missing or extra top-level key, a wrong type, `format != "spm-vault"`, `version != 1`, `kdf.name != "pbkdf2-hmac-sha256"`, `cipher != "aes-256-gcm"`, a salt that isn't 16 bytes, `iterations` that isn't an `int` (and not a `bool`) or is `< MIN_ITERATIONS`, bad base64 (`base64.b64decode(s, validate=True)`), a malformed entry, a duplicate entry id, or duplicate sites (casefold).
4. Derive the keys. Decrypt `verifier` with AD `b"spm:v1:verifier"`. If that raises `DecryptionError` or the plaintext `!= VERIFIER_PLAINTEXT`, then:
   - set `failures += 1`;
   - if `failures >= MAX_FAILED_ATTEMPTS`, set `locked_until = time.time() + LOCKOUT_SECONDS` and `failures = 0`;
   - write the attempts file and raise `WrongMasterPasswordError()`.
5. Verify the MAC over `canonical_bytes(doc without "mac")`. On a mismatch, raise `TamperedVaultError`. This does **not** count as a failed password attempt.
6. On success, delete the attempts file if present (ignore `FileNotFoundError`) and return the `Vault`.

Entries don't need to be decrypted at unlock. If an entry field fails to decrypt later (in `get` or `update`), raise `TamperedVaultError`.

#### Operations
Every mutating operation (`add`, `update`, `delete`) persists immediately via an atomic write and recomputes the MAC. If the write fails, the in-memory state must stay as it was before the call.

- `add(site, username, password, notes="")`: `ValueError` on an empty site (after strip) or an empty password. An empty username or notes is allowed. Raises `EntryExistsError(site)` if the site exists (casefold). Generates a new `id`, sets `created_at == updated_at = now`, encrypts the three fields with fresh IVs and per-field AAD, and returns the `Entry`.
- `get(site)`: decrypts and returns the `Entry`. Raises `EntryNotFoundError(site)`.
- `search(query)`: case-insensitive substring match of `query.strip().casefold()` against `site.casefold()`. Returns the matching site names (as stored), sorted by `casefold()`. An empty query returns every site. **Decrypts nothing.**
- `list_sites()`: every site name, sorted by `casefold()`. Decrypts nothing.
- `update(site, *, username=None, password=None, notes=None, new_site=None)`: `None` means "leave unchanged". Raises `EntryNotFoundError(site)`. `ValueError` if `password == ""` or `new_site` strips to empty. Raises `EntryExistsError(new_site)` if `new_site` collides (casefold) with a *different* entry. A change of case only (`"github.com"` to `"GitHub.com"`) is allowed. Keeps `id` and `created_at` and sets `updated_at = now`. Re-encrypts **all three** fields with fresh IVs, even unchanged ones, and returns the updated `Entry`. If all four arguments are `None`, it is a no-op that returns the current entry without writing.
- `delete(site)`: raises `EntryNotFoundError(site)` and removes the entry otherwise.

### Required tests (`tests/test_vault.py`), at minimum
- Create then unlock round trip, and add/get/update/delete/search/list_sites behavior as specified, including casefold matching and uniqueness.
- `create` on an existing path raises `VaultExistsError`, and `unlock` on a missing path raises `VaultNotFoundError`.
- The file on disk contains no plaintext username, password, or notes, and does contain the site name in plaintext.
- The file mode is `0o600`.
- A wrong password raises `WrongMasterPasswordError`. After `MAX_FAILED_ATTEMPTS` failures, `unlock` raises `VaultLockedOutError` even with the correct password. After the window passes (monkeypatch `time.time`), the correct password works and the attempts file is deleted.
- Tampering each of these raises `TamperedVaultError`: a site name, a timestamp, the iteration count lowered below the minimum, one ciphertext byte of an entry field, swapping two entries' `password` blobs, removing an entry, the `mac` itself, truncated JSON, and garbage bytes.
- Changing the salt, raising the iteration count, or altering the `verifier` changes the derived key or the token. It therefore raises `WrongMasterPasswordError`, because it can't be told apart from a wrong password (the README documents this). Test that it does, and does not unlock.
- Atomicity: if `os.replace` is monkeypatched to raise, the original file is unchanged, no `.tmp` file is left behind, and the in-memory vault state is unchanged.
- Two `add`s of the same password give different ciphertexts.

---

## 4. `src/spm/generator.py` (Worker 3)

```python
DEFAULT_LENGTH: int = 20
MIN_LENGTH: int = 8
MAX_LENGTH: int = 128
SYMBOLS: str = "!@#$%^&*()-_=+[]{};:,.<>?/~"

def generate_password(length: int = DEFAULT_LENGTH, use_symbols: bool = True) -> str
```
- Alphabet: `string.ascii_lowercase + string.ascii_uppercase + string.digits`, plus `SYMBOLS` if `use_symbols`.
- Every character comes from `secrets.choice`.
- The result must contain at least one lowercase letter, one uppercase letter, one digit, and (if `use_symbols`) one symbol. To get this, regenerate the **whole** password until the condition holds (rejection sampling, which keeps the distribution uniform over valid passwords). Do not insert forced characters at fixed positions.
- `ValueError` if `length < MIN_LENGTH` or `length > MAX_LENGTH`.

Tests (`tests/test_generator.py`): length is honored, classes are present, symbols are excluded when `use_symbols=False`, bounds raise `ValueError`, many calls give distinct results, and the module doesn't import `random` (check `spm.generator.__dict__`).

---

## 5. `src/spm/cli.py` (Worker 3)

### Entry point

```python
def build_parser() -> argparse.ArgumentParser
def main(argv: Sequence[str] | None = None) -> int
```
- `main` parses `argv` (or `sys.argv[1:]` when `None`), runs the command, and **returns** an exit code. It does not call `sys.exit` itself; `__main__.py` and the `spm` console script handle that.
- Program name: `spm`.

### Vault path resolution
`--vault PATH` (a global option, placed before the subcommand), else the environment variable `SPM_VAULT`, else `Path.home() / ".spm" / "vault.json"`. Expand `~` in all cases.

### Input rules
- **Every** password (master or entry) is read with `getpass.getpass(prompt)`. The module must `import getpass` and call `getpass.getpass(...)` (not `from getpass import getpass`) so tests can monkeypatch `getpass.getpass`. Never accept a password as a command-line argument.
- Non-secret prompts (username, delete confirmation) use the built-in `input(prompt)`.
- Master password prompt: `"Master password: "`.

### Commands

| Command | Arguments | Behavior |
|---|---|---|
| `init` | none | Prompts `"New master password: "` and `"Confirm master password: "`. Exit 1 if they don't match or the password is shorter than `MIN_MASTER_PASSWORD_LENGTH = 8`. Calls `Vault.create`. Prints `Vault created at <path>`. |
| `add` | `site`, `--username U`, `--notes N`, `--generate`, `--length N` (default `generator.DEFAULT_LENGTH`), `--no-symbols` | Unlocks. If `--username` is absent, prompts `input("Username: ")`. With `--generate`, uses `generate_password(length, not no_symbols)` and does **not** print it. Otherwise prompts `"Password for <site>: "` and `"Confirm password: "` (exit 1 on mismatch or empty). Notes default to `""`. Prints `Added <site>` (plus ` (generated <N>-character password)` when generated). `--length`/`--no-symbols` without `--generate` is a usage error (exit 2, via `parser.error`). |
| `view` | `site`, `--show` | Unlocks, calls `get`, prints the block below. The password shows as `********` unless `--show` is given. |
| `search` | `query` | Unlocks, prints each matching site on its own line. With no matches, prints `No matching entries.` Exit 0 either way. |
| `update` | `site`, `--username U`, `--notes N`, `--rename NEW`, `--password` (flag: prompt for a new password with confirmation), `--generate`, `--length`, `--no-symbols` | `--password` and `--generate` are mutually exclusive (argparse group). If no change option is given, it is a usage error (exit 2, via `parser.error`). Unlocks and calls `update`. Prints `Updated <final site name>`. |
| `delete` | `site`, `--yes` | Unlocks and checks that the entry exists (`get`). Unless `--yes` is given, asks `input("Delete <site>? [y/N]: ")`, and only `y`/`yes` (case-insensitive) proceeds; otherwise prints `Cancelled.` and returns 1. Prints `Deleted <site>`. |
| `list` | none | Unlocks and prints each site on its own line, or `Vault is empty.` |

`view` output (exact labels, one per line):
```
Site:     <site>
Username: <username>
Password: <password or ********>
Notes:    <notes>
Created:  <created_at>
Updated:  <updated_at>
```

### Error handling and exit codes
Every `SPMError` is caught in `main`, printed to **stderr** as `error: <str(exc)>`, and mapped to a code. No tracebacks for expected errors.

| Code | Condition |
|---|---|
| 0 | success |
| 1 | `EntryNotFoundError`, `EntryExistsError`, `VaultNotFoundError`, `VaultExistsError`, `ValueError`, a password confirmation mismatch, a password that is too short or empty, a cancelled delete |
| 2 | argparse usage error (argparse exits with 2 by itself; let `SystemExit` from `parse_args` propagate) |
| 3 | `WrongMasterPasswordError` |
| 4 | `TamperedVaultError` |
| 5 | `VaultLockedOutError` |
| 130 | `KeyboardInterrupt` or `EOFError` at a prompt (print a newline to stderr, then return 130) |

`main` must never print a secret except the entry password in `view --show`.

### Tests (`tests/test_cli.py`)
Drive `main([...])` with `monkeypatch` on `getpass.getpass` and `builtins.input`, use `capsys` for output, and use `--vault <tmp path>`. Cover every command, every exit code above, the masked versus `--show` view, `--generate` storing a password of the right length, the usage errors, and `SPM_VAULT` env resolution. Using the real `Vault` is preferred, since by then it will exist. Until `vault.py` and `crypto.py` land you may develop against a fake that matches this contract, but the final tests must pass against the real modules.

---

## 6. `src/spm/web.py` + `src/spm/static/` (Worker 1, second assignment)

A public **showcase site** for recruiters. It is not a real hosted password manager. Every visitor gets a throwaway sandbox vault that expires. Build it on the real `spm.vault.Vault` and `spm.generator.generate_password`. Never reimplement crypto in Python or in JS. **Start only after `crypto.py` is done and you've sent your `DONE` for it.** `vault.py` and `generator.py` are being written in parallel, so code against this contract and against §3/§4, and run your tests once they land.

### App
- `app: fastapi.FastAPI` at module level, so it runs with `uvicorn spm.web:app --host 0.0.0.0 --port 8000`.
- `def main() -> None` runs uvicorn with host `os.environ.get("SPM_HOST", "0.0.0.0")` and port `int(os.environ.get("SPM_PORT", "8000"))`. (The orchestrator may add a `spm-web` script entry for it.)
- Configuration is read from the environment **at request time or app-startup time** (not import time), so tests can monkeypatch it:
  - `SPM_DEMO_DIR` (default `Path.home() / ".spm" / "demo"`): where sandbox vault files live (`<dir>/<sha256(session_id) hex>.vault.json`). Create it with mode `0o700`.
  - `SPM_COOKIE_SECURE` (`"1"` sets the `Secure` flag on the cookie; default `"0"`).
  - `SPM_DEMO_TTL_SECONDS` (default `1800`): idle time after which a sandbox's vault file, attempts file, and in-memory keys are deleted.
- Module constants: `MAX_SESSIONS = 500` (when exceeded, evict the least recently used session and delete its files), `MAX_ENTRIES = 50`, `MAX_SITE = 100`, `MAX_USERNAME = 200`, `MAX_PASSWORD = 256`, `MAX_NOTES = 2000`, `MIN_MASTER_PASSWORD_LENGTH = 8`.
- Expiry sweep: on every request, purge every session idle longer than the TTL. A background task is optional.

### Sessions
- Cookie `spm_demo`, value `secrets.token_urlsafe(32)`, `HttpOnly`, `SameSite=Strict`, `Path=/`, `Secure` per env. It is issued on the first `/api/*` request that lacks a valid one.
- In memory, keep `session_id -> {vault: Vault | None, last_seen: float}`. The unlocked `Vault` (and so its keys) lives only in process memory. The master password is **never** stored.
- State is per process. Run uvicorn with **one worker**, and the README will say so.

### JSON API
Bodies are Pydantic models. Every error response is `{"error": "<code>", "message": "<human text>"}`, with these mappings:

| Condition | HTTP | `error` |
|---|---|---|
| validation / `ValueError` / limit exceeded | 400 | `invalid` |
| vault not unlocked for this session | 401 | `locked` |
| `WrongMasterPasswordError` | 401 | `wrong_password` |
| no sandbox vault yet | 404 | `no_vault` |
| `EntryNotFoundError` | 404 | `not_found` |
| `EntryExistsError` / `VaultExistsError` | 409 | `exists` |
| `TamperedVaultError` | 422 | `tampered` |
| `VaultLockedOutError` | 423 | `locked_out`, plus `"retry_after": <int seconds>` |

FastAPI's own 422 validation responses must also be converted to `400 invalid` in the same shape.

| Method and path | Body | Success |
|---|---|---|
| `GET /` | | `index.html` |
| `GET /static/*` | | static assets |
| `GET /healthz` | | `200 {"status": "ok"}` (no session) |
| `GET /api/state` | | `{"has_vault": bool, "unlocked": bool, "expires_in": int}` |
| `POST /api/vault` | `{"master_password"}` | `201`. Creates the sandbox vault and leaves it unlocked. A master password under 8 chars gets 400. |
| `DELETE /api/vault` | | `204`. Deletes the sandbox vault and attempts file and forgets the keys. |
| `POST /api/unlock` | `{"master_password"}` | `200 {"unlocked": true}` |
| `POST /api/lock` | | `200 {"unlocked": false}`. Drops the in-memory `Vault`. |
| `GET /api/entries?q=` | | `{"sites": [...]}` (`search(q)`, or `list_sites()` if `q` is empty) |
| `POST /api/entries` | `{"site", "username"="", "password"=null, "notes"="", "generate"=false, "length"=20, "use_symbols"=true}` | `201` with an entry JSON whose password is masked. Exactly one of `password` or `generate=true` is required. |
| `GET /api/entries/{site}` | | `200 {"site","username","password","notes","created_at","updated_at"}` (the password is revealed here, since this is a demo) |
| `PUT /api/entries/{site}` | `{"username"?, "password"?, "notes"?, "new_site"?, "generate"=false, "length"=20, "use_symbols"=true}` | `200` with the masked entry |
| `DELETE /api/entries/{site}` | | `204` |
| `POST /api/generate` | `{"length"=20, "use_symbols"=true}` | `{"password"}` (no session needed) |
| `GET /api/vault/raw` | | `{"path": "vault.json", "content": "<exact on-disk file text>"}`. This works even while the vault is locked. It must not reveal the real server path. |
| `POST /api/vault/tamper` | `{"target", "master_password"}` | See below. |

The masked entry is `{"site","username","password":"********","notes","created_at","updated_at"}`.

**Tamper demo:** `target` is one of `"site_name"`, `"ciphertext"`, `"iterations"`, `"swap_passwords"`, `"mac"`. Copy the session's vault file to a fresh temporary directory, apply the change to the **copy** (rename the first entry's site; flip one bit in the first entry's password ciphertext; change iterations to 100000, a downgrade below the minimum, which must be rejected as tampering; swap the first two entries' password blobs, which returns 400 if there are fewer than 2 entries; replace the mac with a different valid base64 mac), then call `Vault.unlock(copy, master_password)` and delete the temp directory. The response is `200 {"target", "detected": bool, "error": "<exception class name or null>", "message": "<str(exc) or 'vault unlocked normally'>", "diff": "<short human description of what was changed>"}`. A wrong master password gives `detected: false, error: "WrongMasterPasswordError"`. The real vault file and its attempts file must never be touched. Entries that require at least one entry return `400` when the vault is empty.

### Rate limiting (added after integration; lives in `src/spm/ratelimit.py`, owned by the orchestrator)
Every `/api/*` request is charged to a client key from `ratelimit.client_key`: the `SPM_CLIENT_IP_HEADER` value if set and a valid IP, otherwise the peer address, with IPv6 grouped by /64. The limits are:
- `api_limiter`: 300 per 60 s.
- `kdf_limiter`: 20 per 60 s, for `POST /api/vault`, `/api/unlock` and `/api/vault/tamper`.
- `session_limiter`: 20 per 600 s, charged only when the request has no known session cookie.

Over a limit, the response is `429 {"error": "rate_limited", "message", "retry_after"}` plus a `Retry-After` header. Key derivation runs inside `kdf_gate`, which allows 2 concurrent slots and waits up to 15 s. A timeout gives `503 {"error": "busy", "retry_after": 5}`. `web.reset_rate_limits()` clears all buckets (tests call it).

### Security headers (middleware on every response)
`Content-Security-Policy: default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; connect-src 'self' https://cloudflareinsights.com; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Permissions-Policy: camera=(), microphone=(), geolocation=()`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, `Strict-Transport-Security: max-age=63072000; includeSubDomains` only when `SPM_COOKIE_SECURE=1`, and `Cache-Control: no-store` on `/api/*`. `/` and `/healthz` also answer `HEAD`.

### Frontend (`src/spm/static/index.html`, `app.js`, `style.css`)
- Vanilla HTML/CSS/JS. No frameworks, no CDN, no inline scripts or styles (the CSP forbids them), and no build step. Insert user data with `textContent` only, never `innerHTML`.
- It must look polished: this is the recruiter-facing page. Use a clean, modern, responsive layout (it should work on mobile), a light/dark theme via `prefers-color-scheme`, readable type, and clear empty/loading/error states.
- Sections:
  1. Header with project name, a one-line pitch, and a link to the GitHub repo (`https://github.com/anirvanbagchi/secure-password-manager`).
  2. A persistent banner: "Demo sandbox — don't enter real passwords. Your vault is deleted after 30 minutes of inactivity."
  3. Create / unlock / lock / reset vault.
  4. Entries: search box, list, add form (with a "Generate" button using `/api/generate`), detail view with a show/hide password toggle and a copy button, edit, and delete with confirmation.
  5. "Under the hood": the live raw vault JSON from `/api/vault/raw`, refreshed after every change, with a short legend explaining which fields are plaintext vs encrypted, plus the KDF parameters.
  6. "Try to break it": a button for each tamper target, showing the detection result, and a note that 5 wrong master passwords trigger a 30 s lockout (visible if they try).
  7. A short "How it works" explainer: PBKDF2-HMAC-SHA256 600k → HKDF → AES-256-GCM per field with AAD and fresh IVs, plus a whole-file HMAC.
- No comments in HTML/CSS/JS either.

### Tests (`tests/test_web.py`)
Use `fastapi.testclient.TestClient(app)` with `SPM_DEMO_DIR` monkeypatched to `tmp_path`. Cover: `/healthz`; the cookie flags; a full create → add (manual and generated) → list → search → get → update → delete flow; every error code in the table; that `/api/vault/raw` contains the site but not the username, password, or notes; each tamper target being detected while the real file stays byte-identical afterwards; that tamper with a wrong password is not detected; that the security headers are present; that sessions are isolated (two clients can't see each other's entries); TTL expiry (monkeypatch `time.time` or the TTL); and that `GET /` serves HTML.

---

## 8. Version 2 additions: Argon2id, re-keying, safe concurrent writes, clipboard, export/import

Sections 1 to 6 still apply except where this section overrides them. File ownership is unchanged, with one addition: **`src/spm/clipboard.py` and `tests/test_clipboard.py` belong to Worker 3.** `errors.py` (orchestrator) now also has:

```python
class VaultChangedError(SPMError):
    path: str
    def __init__(self, path: str) -> None: ...
class ClipboardUnavailableError(SPMError):
    def __init__(self, message: str = "no clipboard tool found (install wl-clipboard, xclip or xsel)") -> None: ...
```

### 8.1 `crypto.py` (Worker 1)

New constants (exact names):

```python
MAX_ITERATIONS: int = 10_000_000
ARGON2_MEMORY_KIB: int = 65_536
ARGON2_ITERATIONS: int = 3
ARGON2_LANES: int = 4
ARGON2_MIN_MEMORY_KIB: int = 65_536
ARGON2_MAX_MEMORY_KIB: int = 1_048_576
ARGON2_MIN_ITERATIONS: int = 3
ARGON2_MAX_ITERATIONS: int = 10
ARGON2_MIN_LANES: int = 1
ARGON2_MAX_LANES: int = 16
```

- `derive_key` (PBKDF2) also raises `ValueError` if `iterations > MAX_ITERATIONS`.
- New function:
  ```python
  def derive_key_argon2id(
      password: str,
      salt: bytes,
      memory_kib: int = ARGON2_MEMORY_KIB,
      iterations: int = ARGON2_ITERATIONS,
      lanes: int = ARGON2_LANES,
  ) -> bytes
  ```
  - Uses `cryptography.hazmat.primitives.kdf.argon2.Argon2id(salt=salt, length=KEY_SIZE, iterations=iterations, lanes=lanes, memory_cost=memory_kib)`. These are the RFC 9106 "second recommended" parameters: 64 MiB, t=3, p=4.
  - The password gets the same NFC normalization and UTF-8 encoding as `derive_key`.
  - `ValueError` if the password is empty, the salt isn't `SALT_SIZE`, any parameter is outside its `[MIN, MAX]`, or any parameter is a `bool` (`bool` is a subclass of `int`, so check for it explicitly).
- Tests:
  - the RFC 9106 §5.3 Argon2id test vector, run against the library directly, to prove the installed OpenSSL supports it;
  - `derive_key_argon2id` gives the same result as a direct `Argon2id` call with the same parameters;
  - it's deterministic, and different salts or passwords give different keys;
  - every bound, both min−1 and max+1, is rejected;
  - NFC normalization;
  - `derive_key` rejects `MAX_ITERATIONS + 1`.

### 8.2 `vault.py` (Worker 2)

**Format v2.** New vaults are version 2. Version 1 files are still read, and upgraded automatically (see below).

```json
"version": 2,
"kdf": {"name": "argon2id", "salt": "<b64 16 bytes>", "memory_kib": 65536, "iterations": 3, "lanes": 4}
```

- `FORMAT_VERSION = 2`, `SUPPORTED_VERSIONS = frozenset({1, 2})`.
- The version decides the KDF:
  - v1 requires `kdf == {name: "pbkdf2-hmac-sha256", salt, iterations}` with `MIN_ITERATIONS <= iterations <= MAX_ITERATIONS`;
  - v2 requires exactly `{name: "argon2id", salt, memory_kib, iterations, lanes}`, each inside its crypto bounds.
- Any violation is a `TamperedVaultError` at the structure check, **before** any key derivation. These upper bounds stop an edited file from hanging the CLI or exhausting memory. A `bool` is never a valid int.
- Everything else about the document (verifier, entries, AAD, HMAC over `canonical_bytes`) is unchanged.

**Automatic upgrade.** After a v1 vault passes the verifier and MAC checks in `unlock`, re-key it to v2 with the same master password: call `_rekey(master_password)` (below).
- On success, set the new read-only property `Vault.upgraded -> bool` to `True`. It is `False` in every other case.
- If the upgrade write raises `OSError`, swallow it, keep the v1 state, leave `upgraded` as `False`, and still return the unlocked vault. It retries on the next unlock.
- A `VaultChangedError` during the upgrade propagates.

**`_rekey(new_password)`** is a private helper shared by the upgrade and `change_master_password`. It:
1. decrypts every entry, raising `TamperedVaultError` on failure, before anything is written;
2. generates a new salt and uses the default Argon2id parameters to derive new keys;
3. re-encrypts the verifier and every entry field with fresh IVs under the same entry ids, keeping `created_at` and `updated_at` unchanged;
4. persists in one atomic write.

If anything fails, the in-memory state is unchanged.

**New public method:**
```python
def change_master_password(self, new_password: str) -> None
```
It raises `ValueError` if `new_password == ""`, calls `_rekey`, and clears the attempts file on success. The minimum-length policy stays in the CLI.

**Safe concurrent writes.**
- Lock file: `Path(str(path) + ".lock")`, created with mode `0o600` and never deleted.
- Every write (`create`, `add`, `update`, `delete`, the re-key, import) takes an exclusive lock on it:
  - `fcntl.flock(fd, LOCK_EX)` on POSIX;
  - `msvcrt.locking` on Windows;
  - if neither module is importable, no lock.
- While holding the lock, the write first re-reads the current vault file and compares its SHA-256 with the digest this instance recorded when it last read or wrote the file. If they differ, raise `VaultChangedError(str(path))` and write nothing. Otherwise do the atomic write, record the new digest, and release the lock.
- `create` checks that the file doesn't exist while holding the lock.
- `unlock` records the digest of the bytes it read.
- The attempts file is unchanged and needs no lock.

**Export and import.**
```python
@dataclass(frozen=True)
class ImportResult:
    added: int
    overwritten: int
    renamed: int
    skipped: int

def export_to(self, path: str | os.PathLike[str], export_password: str, *, overwrite: bool = False) -> int
def import_from(self, path: str | os.PathLike[str], export_password: str, *, on_conflict: str = "skip") -> ImportResult
```

Export file (UTF-8 JSON, mode `0o600`, written atomically):
```json
{"format": "spm-export", "version": 1,
 "kdf": {"name": "argon2id", "salt": "<b64>", "memory_kib": 65536, "iterations": 3, "lanes": 4},
 "payload": "<b64 of encrypt(enc_key, canonical_bytes(entries), b\"spm:export:v1:\" + canonical_bytes(kdf))>"}
```

`export_to`:
- `entries` is a list of `{site, username, password, notes, created_at, updated_at}` in vault order. `enc_key` comes from `derive_subkeys(derive_key_argon2id(export_password, salt, ...))`, so the export password is independent of the master password.
- Returns the number of entries exported.
- `ValueError` if `export_password == ""`. `FileExistsError` if `path` exists and `overwrite` is `False`.

`import_from`:
- Missing file → `VaultNotFoundError(str(path))`. A bad structure or bounds, or duplicate sites inside the export (casefold), → `TamperedVaultError`. A GCM failure → `WrongMasterPasswordError("wrong export password, or the export file was modified")`. A bad `on_conflict` value → `ValueError`.
- `on_conflict` is one of:
  - `"skip"`: keep the existing entry;
  - `"overwrite"`: replace username, password and notes, keep the existing `created_at`, set `updated_at = now`;
  - `"rename"`: add it as `"<site> (imported)"`, then `"<site> (imported 2)"` and so on until the name is free.
- New entries get new ids and keep the exported timestamps. Everything is applied in **one** write, and nothing is written if nothing changes.

**Tests (`tests/test_vault.py`):** update the existing tests for v2 (create now writes version 2 with argon2id). Add:
- a v1 file (build one in the test with the real PBKDF2 path) unlocks, upgrades on disk to v2, keeps every entry and timestamp, sets `upgraded`, and opens with the same password afterwards;
- an upgrade whose write fails (monkeypatch `os.replace` to raise `OSError`) still unlocks, `upgraded` is `False`, and the file stays v1;
- KDF bounds in both versions, including huge `iterations` or `memory_kib`, rejected before any derivation (assert the KDF function is never called);
- `change_master_password`: the old password fails, the new one works, the salt changed, every ciphertext changed, and the attempts file is cleared;
- `VaultChangedError` when another `Vault` instance wrote in between (two unlocked instances of the same file), with no write happening;
- export/import round trip, every `on_conflict` mode, a wrong export password, a tampered export payload or header, duplicates, `overwrite=False`, and mode `0o600`.

### 8.3 `clipboard.py` (Worker 3)

```python
def copy(text: str) -> None
def paste() -> str
def clear() -> None
```
- **Backend selection, in this order:**
  1. macOS: `pbcopy` / `pbpaste`;
  2. Wayland (`WAYLAND_DISPLAY` set): `wl-copy` / `wl-paste --no-newline`;
  3. X11 (`DISPLAY` set): `xclip -selection clipboard [-o]`, else `xsel --clipboard --input/--output`;
  4. Windows: `powershell.exe -NoProfile -NonInteractive -Command` with `$input | Set-Clipboard` and `Get-Clipboard -Raw`.

  Use `shutil.which` to find each tool. If none is found, raise `ClipboardUnavailableError()`.
- **The text always goes through stdin**, never through argv or the environment. Use `subprocess.run(..., input=..., timeout=5, check=True)`. A failure or timeout raises `ClipboardUnavailableError("clipboard command failed")`.
- `clear()` copies an empty string.
- Tests use a fake backend. Expose a module-level `_find_backend()` that the tests monkeypatch, and assert the secret never appears in argv.

### 8.4 `cli.py` (Worker 3)

- **Upgrade notice:** after any unlock, if `vault.upgraded` is true, print `note: upgraded vault key derivation to Argon2id` to **stderr**.
- **`passwd`:** unlocks, then prompts `"New master password: "` and `"Confirm new master password: "` with getpass. A mismatch or a password under 8 characters exits 1. Then it calls `change_master_password` and prints `Master password changed.`
- **`view SITE --copy [--clear-after N]`:** may be combined with `--show`. `N` defaults to 30, and must be between 5 and 600 or it's a usage error (exit 2).
  - It copies the password, then prints `Copied the password for <site>. Clearing the clipboard in <N>s (Ctrl+C clears it now).`
  - It waits with `time.sleep` in one-second steps (tests monkeypatch it). Then, if `paste()` still equals the password, it calls `clear()` and prints `Clipboard cleared.`; otherwise it prints `Clipboard changed; left as is.`
  - `KeyboardInterrupt` during the wait does the same check and clear immediately, then returns 0.
  - `ClipboardUnavailableError` exits 1.
- **`export PATH [--force]`:** unlocks, then prompts `"Export password: "` and `"Confirm export password: "` (minimum 8 characters, exit 1 on a mismatch). Prints `Exported <n> entries to <path>`. A `FileExistsError` exits 1 with `error: <path> already exists; use --force to overwrite`.
- **`import PATH [--on-conflict {skip,overwrite,rename}]`:** the default is `skip`. Unlocks, prompts `"Export password: "` once, and prints `Imported: <a> added, <o> overwritten, <r> renamed, <s> skipped`.
- **New exit code:** `6` for `VaultChangedError`. `ClipboardUnavailableError` and `FileExistsError` give 1.
- **Tests:** every new command and flag, the exit codes, the upgrade notice, and Ctrl+C during the clear wait.

### 8.5 `web.py` (Worker 1)

- `_remove_files` and the orphan sweep also remove `<vault>.lock`. The orphan regex becomes `^[0-9a-f]{64}\.vault\.json(\.attempts|\.lock)?$`.
- The `"iterations"` tamper target:
  - on a v2 vault, set `kdf.memory_kib` to `1024` (below the minimum) with the diff `Downgraded kdf.memory_kib from <old> to 1024.`;
  - on a v1 vault, keep today's change to 100000 iterations.
- The target name stays `"iterations"` for API compatibility.
- New sandboxes are v2 automatically through `Vault.create`.
- Keep `tests/test_web.py` green and add tests for both points.
- **Do not edit `src/spm/static/*`.** A separate designer is redesigning the frontend right now.

### 8.6 Sequencing

Worker 1 starts §8.1 now and does §8.5 once Worker 2 reports `DONE vault-v2`. Worker 2 does §8.2, coding to the §8.1 contract until it lands. Worker 3 does §8.3 and §8.4, coding to §8.2 with fakes until it lands. Same rules as before:
- no git;
- no comments or docstrings;
- only your own files;
- `DONE <topic>` or `BLOCKED <topic>` messages to `password-project-1`;
- if a permission prompt is denied, don't work around it; report it.

---

## 7. Integration (orchestrator)

After the workers finish, the orchestrator reads every module against this contract, runs the full suite, adds `tests/test_integration.py` (end-to-end flows through `main` and tampering of a real vault file), writes `README.md`, and commits.
