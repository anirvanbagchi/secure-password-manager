# secure-password-manager

[![ci](https://github.com/anirvanbagchi/secure-password-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/anirvanbagchi/secure-password-manager/actions/workflows/ci.yml)
[![codeql](https://github.com/anirvanbagchi/secure-password-manager/actions/workflows/codeql.yml/badge.svg)](https://github.com/anirvanbagchi/secure-password-manager/actions/workflows/codeql.yml)
![python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776ab)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![live demo](https://img.shields.io/badge/demo-ab1.jmistry.com-4f46e5)](https://ab1.jmistry.com)

**Live demo: [ab1.jmistry.com](https://ab1.jmistry.com)** (create a throwaway vault, watch the encrypted file change, and try to break it)

[![The web showcase: a sandbox vault next to the live encrypted vault file](docs/screenshot.png)](https://ab1.jmistry.com)

A local, single-user password manager written in Python. The real product is a command-line tool, `spm`. It ships alongside a small **web showcase**, a sandboxed demo site where anyone can create a throwaway vault, watch the encrypted file change on disk, and try to tamper with it.

- Key derivation: **PBKDF2-HMAC-SHA256**, random 16-byte salt, **600,000 iterations**
- Encryption: **AES-256-GCM** per field, fresh random 12-byte IV for every encryption, field-bound associated data
- Integrity: **HMAC-SHA256** over the entire vault file, under a key separated from the encryption key with HKDF
- Atomic writes, `0600` file permissions, brief lockout after repeated wrong master passwords
- Minimal dependencies: `cryptography` for the core, `fastapi` and `uvicorn` for the showcase
- 255 tests covering crypto, vault, CLI, generator, web, rate limiting, and end-to-end tamper scenarios

> **The web showcase is a demo.** Each visitor gets a sandbox vault that is deleted after 30 minutes of inactivity. Don't put real passwords into a hosted demo. Use the CLI on your own machine for that.

---

## Contents

- [Quick start (CLI)](#quick-start-cli)
- [Usage](#usage)
- [Security design](#security-design)
- [Threat model and limitations](#threat-model-and-limitations)
- [Web showcase](#web-showcase)
- [Docker](#docker)
- [Deploying on Dokploy](#deploying-on-dokploy)
- [Development](#development)
- [Project layout](#project-layout)

---

## Quick start (CLI)

```bash
git clone https://github.com/anirvanbagchi/secure-password-manager.git
cd secure-password-manager
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/spm init
```

Requires Python 3.11+. `python -m spm` works the same as `spm`.

## Usage

Every command prompts for the master password with `getpass`, so it never shows on screen or lands in shell history. Entry passwords are also prompted (with confirmation) or generated, never passed as arguments.

```console
$ spm init
New master password:
Confirm master password:
Vault created at /home/you/.spm/vault.json

$ spm add github.com --username alice --notes "work account"
Master password:
Password for github.com:
Confirm password:
Added github.com

$ spm add bank.example --generate --length 32
Master password:
Username: alice@example.com
Added bank.example (generated 32-character password)

$ spm list
Master password:
bank.example
github.com

$ spm search git
Master password:
github.com

$ spm view github.com
Master password:
Site:     github.com
Username: alice
Password: ********
Notes:    work account
Created:  2026-12-14T22:00:00Z
Updated:  2026-12-14T22:00:00Z

$ spm view github.com --show
...
Password: correct-horse-battery-staple
...

$ spm update github.com --password
$ spm update github.com --generate --no-symbols
$ spm update github.com --username alice2 --notes "rotated" --rename github.io

$ spm delete github.io
Master password:
Delete github.io? [y/N]: y
Deleted github.io
```

| Command | What it does |
|---|---|
| `spm init` | Create a new vault (the master password must be at least 8 characters) |
| `spm add SITE [--username U] [--notes N] [--generate [--length N] [--no-symbols]]` | Add an entry |
| `spm view SITE [--show]` | Show an entry (the password is masked unless `--show`) |
| `spm search QUERY` | Case-insensitive substring search over site names |
| `spm update SITE [--username U] [--notes N] [--rename NEW] [--password \| --generate ...]` | Change an entry |
| `spm delete SITE [--yes]` | Delete an entry (asks for confirmation unless `--yes`) |
| `spm list` | List all site names |

Site names are matched case-insensitively and must be unique, so `GitHub.com` and `github.com` are the same entry.

**Vault location:** `--vault PATH` (before the command), else `$SPM_VAULT`, else `~/.spm/vault.json`.

**Exit codes:** `0` ok, `1` general error (not found, already exists, mismatch, cancelled), `2` usage error, `3` wrong master password, `4` vault tampered or corrupted, `5` locked out, `130` interrupted.

**Password generator:** `--generate` uses the `secrets` module (the OS CSPRNG). It draws from letters, digits and (unless `--no-symbols`) `!@#$%^&*()-_=+[]{};:,.<>?/~`, requires at least one character of each class, and uses rejection sampling of the whole password so the output stays uniform over valid passwords. The default length is 20 (allowed range 8 to 128). At 20 characters from 89 symbols that's roughly 129 bits of entropy.

---

## Security design

### Key derivation

```
master password ──NFC normalize──UTF-8──► PBKDF2-HMAC-SHA256
                                          salt = 16 random bytes (per vault)
                                          iterations = 600,000
                                          │
                                          ▼
                                     master key (32 bytes)
                                          │
                           ┌──── HKDF-SHA256 ────┐
                info="spm-v1-encryption"   info="spm-v1-mac"
                           ▼                     ▼
                    enc_key (32 B)          mac_key (32 B)
                    AES-256-GCM             HMAC-SHA256
```

- **600,000 iterations** matches OWASP's current guidance for PBKDF2-HMAC-SHA256. Each guess costs an attacker the same work, and the per-vault random salt rules out precomputed tables.
- The iteration count is stored in the file so it can be raised later. Vaults with fewer than 600,000 iterations are **refused** as tampered, which blocks downgrade attacks.
- Unicode **NFC normalization** makes the same password typed on different systems (for example a precomposed `é` versus `e` plus a combining accent) derive the same key.
- **HKDF key separation** means the encryption key and the integrity key are never the same bytes.
- The master password and keys are never written to disk. Keys live only in process memory while a command runs.

### Encryption

Each secret field (username, password, notes) is encrypted separately with AES-256-GCM:

- A **fresh 12-byte IV from `os.urandom` for every single encryption**, including re-encryptions on update. IVs are never derived or counted, so (key, IV) pairs don't repeat in practice.
- Stored as `base64(IV ‖ ciphertext ‖ 16-byte tag)`.
- **Associated data** `spm:v1:<entry-id>:<field>` binds each ciphertext to its entry and field. Copying the password blob from one entry into another, or into another field, fails authentication.
- A fixed **verification token** is encrypted under `enc_key` with associated data `spm:v1:verifier`. Unlocking means decrypting it: if GCM authentication fails, the master password is wrong.

### Integrity of the whole file

GCM protects each encrypted field, but site names, timestamps, entry order, and KDF parameters are plaintext. To cover those too, the vault stores an **HMAC-SHA256 over a canonical JSON serialization of the entire document** (sorted keys, no whitespace), keyed with `mac_key`. Unlock checks it with a constant-time comparison. Any edit (renaming a site, deleting or adding an entry, changing a timestamp, swapping blobs) is reported as **tampered** before any data is shown.

Unlock order: lockout check → structure validation → derive keys → check verifier (**wrong password**) → check HMAC (**tampered**). Checking the verifier first is what lets the tool tell "you typed the wrong password" apart from "someone edited the file".

### What's stored where

The vault file is one JSON document, by default `~/.spm/vault.json`, mode `0600` in a `0700` directory:

```json
{
  "format": "spm-vault",
  "version": 1,
  "kdf": { "name": "pbkdf2-hmac-sha256", "salt": "<b64>", "iterations": 600000 },
  "cipher": "aes-256-gcm",
  "verifier": "<b64 IV‖ct‖tag>",
  "entries": [
    {
      "id": "9f2c…",
      "site": "github.com",
      "created_at": "2026-12-14T22:00:00Z",
      "updated_at": "2026-12-14T22:00:00Z",
      "username": "<b64 IV‖ct‖tag>",
      "password": "<b64 IV‖ct‖tag>",
      "notes": "<b64 IV‖ct‖tag>"
    }
  ],
  "mac": "<b64 HMAC-SHA256>"
}
```

| Data | Stored | Protection |
|---|---|---|
| Master password | **Nowhere** | n/a |
| Derived keys | Memory only, for one command | n/a |
| Salt, iteration count | Plaintext | Covered by HMAC; downgrade refused |
| Site names | **Plaintext** (so search works) | Covered by HMAC |
| Entry ids, timestamps, entry count | Plaintext | Covered by HMAC |
| Username, password, notes | AES-256-GCM | Confidentiality + integrity, bound to entry and field |
| Failed-attempt counter | `vault.json.attempts` (plaintext) | None (see limitations) |

### Writes and lockout

- **Atomic writes:** each change is written to a temp file in the same directory, `fsync`ed, `chmod 0600`, then swapped in with `os.replace`. A crash or full disk can't leave a half-written vault. If the write fails, the in-memory state is rolled back too.
- **Lockout:** 5 consecutive wrong master passwords lock the vault for 30 seconds. During a lockout the tool refuses even the correct password without running PBKDF2. A successful unlock resets the counter.

---

## Threat model and limitations

**Designed to protect against:**
- **Theft of the vault file** (lost laptop, leaked backup, synced cloud folder). Without the master password, an attacker has to brute-force PBKDF2 at 600k iterations per guess, offline. A strong master password makes this infeasible.
- **Tampering with the vault file.** Any modification is detected at unlock. Encrypted blobs can't be swapped between entries or fields.
- **Shoulder-surfing and shell history.** Passwords are read with `getpass`, `view` masks the password by default, and secrets never appear in command arguments or error messages.
- **Weak generated passwords.** The generator uses the OS CSPRNG via `secrets`, never `random`.

**Not protected against / known limitations:**
- **A compromised machine.** Malware, a keylogger, or anyone who can read your process memory while `spm` runs can capture the master password or keys. Python also can't reliably zero memory.
- **A weak master password.** PBKDF2 slows guessing but doesn't make a guessable password safe.
- **Metadata is visible.** Site names, the number of entries, and created/updated timestamps are plaintext so search works without decrypting. Anyone with the file can see *which* sites you have accounts on.
- **Tampering with KDF parameters shows up as a wrong password.** If someone raises the iteration count, changes the salt, or edits the verification token, the derived key no longer matches, and that is cryptographically indistinguishable from a wrong password. It is still detected (nothing unlocks), just reported as "wrong master password". Lowering iterations below 600,000 is reported as tampering.
- **Rollback.** An attacker who replaces the vault with an older genuine copy (for example from a backup) won't be detected, because the old copy has a valid HMAC. Detecting that would need state stored outside the file.
- **The lockout is a speed bump, not a defense.** The attempts counter is a separate, unauthenticated file (it can't be authenticated without the key). Deleting it resets the counter, and offline attackers bypass the tool entirely. PBKDF2 is the real protection against guessing.
- **No concurrent-writer locking.** Two `spm` processes changing the same vault at the same time can lose one of the updates (the file itself stays valid).
- **No master password change** command and no export or import yet.
- **The clipboard is not used.** `view --show` prints the password to the terminal, where it may remain in scrollback.
- The web showcase keeps unlocked keys in server memory for the session and is **not** a place for real secrets (see below).

---

## Web showcase

![Demo: create a vault, add a typed and a generated password, then watch two tampering attacks get caught](docs/demo.gif)

`spm.web` is a FastAPI app plus a single static page (no frameworks, no CDN, no inline scripts). It's built on the same `Vault` class as the CLI.

- **Sandboxes:** each browser gets an `HttpOnly`, `SameSite=Strict` session cookie and its own vault file under `SPM_DEMO_DIR`. Idle sandboxes (keys and files) are deleted after `SPM_DEMO_TTL_SECONDS` (default 1800). At most 500 sessions are kept, with the least recently used evicted first. Entry count and field sizes are capped.
- **Under the hood panel:** shows the exact JSON on disk after each action, with site names in plaintext and secrets as ciphertext.
- **Try to break it:** each button tampers with a *copy* of your vault (rename a site, flip a ciphertext bit, downgrade iterations, swap two passwords, forge the MAC) and shows the error that `Vault.unlock` raises. Your real sandbox file is never touched.
- **Rate limiting** (in-process token buckets, per client IP):
  - 20 key-derivation requests (create, unlock, tamper) per minute;
  - 20 new sandbox sessions per 10 minutes, so nobody can flood the 500-session table and evict other visitors;
  - 300 API requests per minute overall.

  Over the limit, the API returns `429` with a `Retry-After` header. Separately, at most 2 PBKDF2 derivations run at once across all clients; a request that waits more than 15 s gets `503 busy`. Per-IP limits are for fairness, while the global cap is what protects the CPU, even from a client that fakes its IP.
- **Headers:** strict CSP (`default-src 'self'`; the only third-party allowance is Cloudflare Web Analytics, `static.cloudflareinsights.com` for its script and `cloudflareinsights.com` for its beacon), HSTS (two years, when served over HTTPS), `X-Frame-Options: DENY`, `nosniff`, `no-referrer`, a locked-down `Permissions-Policy`, `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store` on the API.
- The master password is never stored. The unlocked keys live in server memory for the session, which is exactly why the site must stay a demo.

Run it locally:

```bash
SPM_HOST=127.0.0.1 .venv/bin/spm-web
```

Then open <http://127.0.0.1:8000>. Session state is per process, so always run **one** uvicorn worker.

| Variable | Default | Purpose |
|---|---|---|
| `SPM_DEMO_DIR` | `~/.spm/demo` | Sandbox vault directory |
| `SPM_DEMO_TTL_SECONDS` | `1800` | Idle sandbox lifetime |
| `SPM_COOKIE_SECURE` | `0` | Set to `1` behind HTTPS: marks the cookie `Secure` and sends HSTS |
| `SPM_CLIENT_IP_HEADER` | unset (`CF-Connecting-IP` in the Docker image) | Header that carries the real client IP from a trusted proxy. When unset, the connection's peer address is used |
| `SPM_HOST` / `SPM_PORT` | `0.0.0.0` / `8000` | Bind address for `spm.web.main` |

---

## Docker

The image is `python:3.12-slim`, runs as a non-root user (`spm`, uid 10001), and keeps **all vault data on the `/data` volume**. Nothing secret is baked into the image (`.dockerignore` excludes vaults, attempts files, `.venv`, and `.git`).

```bash
docker build -t secure-password-manager .

docker build --target test -t secure-password-manager:test .
docker run --rm secure-password-manager:test

docker compose up -d --build
```

The first command builds the runtime image, the second and third build and run the test suite inside the container, and the last starts the showcase on 127.0.0.1:8000 with a named `spm-data` volume. The compose file also runs the container with a read-only root filesystem, all capabilities dropped, and `no-new-privileges`.

Use the CLI inside the running container (its vault is `/data/vault.json` on the volume):

```bash
docker compose exec spm spm init
docker compose exec spm spm add github.com --username alice
docker compose exec spm spm list
```

---

## Deploying on Dokploy

The simplest setup is an **Application** built from the Dockerfile. It doesn't need the compose file.

1. In Dokploy, **Create Project**, then **Create Service → Application**.
2. **Provider:** GitHub (or Git) → repository `anirvanbagchi/secure-password-manager`, branch `main`.
3. **Build Type:** `Dockerfile`, Dockerfile path `Dockerfile`, Docker context path `.`. Docker Build Stage is optional: `runtime` is the last stage, so it's the default.
4. **Environment:**
   ```
   SPM_COOKIE_SECURE=1
   SPM_DEMO_TTL_SECONDS=1800
   ```
5. **Advanced → Volumes/Mounts:** add a **Volume Mount** with volume name `spm-data` and mount path `/data`. Vault data lives there and survives redeploys; it's never inside the image. If you use a *bind* mount instead, `chown 10001:10001` the host directory first, because the container runs as a non-root user.
6. **Domains:** add your domain, **container port `8000`**, HTTPS on, certificate provider Let's Encrypt.
7. **Deploy.** The image has a `HEALTHCHECK` on `/healthz`, and the logs should show uvicorn listening on `0.0.0.0:8000`.
8. Optionally, turn on **Auto Deploy** so pushes to `main` redeploy.

Keep replicas at **1**, because demo sessions live in process memory.

**Compose alternative:** **Create Service → Compose**, same repo, compose path `./docker-compose.yml`. Then in **Domains** pick service `spm`, port `8000`. Delete the `ports:` block first if port 8000 is already in use on the host; Dokploy routes through Traefik, so it isn't needed.

To use the CLI on the server, open the service's **Docker Terminal** in Dokploy (or `docker exec -it <container> sh` over SSH) and run `spm init`, `spm list`, and so on. The vault is `/data/vault.json`.

---

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest
```

The test suite runs the real PBKDF2 at 600k iterations (no test shortcuts), so it takes a little while.

On every push and pull request, GitHub Actions runs the suite on Python 3.11, 3.12 and 3.13, builds the Docker image, runs the tests inside it, and smoke-tests the running container (health check, CSP header, non-root user). CodeQL scans the Python, the JavaScript and the workflows, and Dependabot proposes dependency, base-image and action updates weekly.

## Project layout

```
src/spm/
  crypto.py      PBKDF2, HKDF, AES-256-GCM, HMAC helpers
  vault.py       vault format, unlock, CRUD, atomic writes, lockout
  cli.py         argparse CLI (spm)
  generator.py   secrets-based password generator
  web.py         FastAPI showcase
  ratelimit.py   per-client token buckets and a global key-derivation gate
  static/        showcase frontend (HTML/CSS/JS)
  errors.py      shared exception types
tests/           unit tests per module + end-to-end integration tests
CONTRACT.md      interface contract the modules were built against
```

## License

MIT
