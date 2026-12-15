from __future__ import annotations

import base64
import builtins
import getpass
import json
import stat
from collections.abc import Iterable
from pathlib import Path

import pytest

from spm import cli, vault

MASTER = "correct horse battery"


class Prompts:
    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.secrets: list[str] = []
        self.inputs: list[str] = []
        monkeypatch.setattr(getpass, "getpass", self._getpass)
        monkeypatch.setattr(builtins, "input", self._input)

    def _getpass(self, prompt: str = "") -> str:
        if not self.secrets:
            raise AssertionError(f"unexpected getpass prompt {prompt!r}")
        return self.secrets.pop(0)

    def _input(self, prompt: str = "") -> str:
        if not self.inputs:
            raise AssertionError(f"unexpected input prompt {prompt!r}")
        return self.inputs.pop(0)

    def queue(self, secrets: Iterable[str] = (), inputs: Iterable[str] = ()) -> None:
        self.secrets.extend(secrets)
        self.inputs.extend(inputs)


@pytest.fixture
def prompts(monkeypatch: pytest.MonkeyPatch) -> Prompts:
    return Prompts(monkeypatch)


def run(path: Path, prompts: Prompts, args: list[str], secrets: Iterable[str] = (), inputs: Iterable[str] = ()) -> int:
    prompts.queue(secrets, inputs)
    code = cli.main(["--vault", str(path), *args])
    assert prompts.secrets == [], "not every queued password was consumed"
    assert prompts.inputs == [], "not every queued input was consumed"
    return code


def init_vault(path: Path, prompts: Prompts) -> None:
    assert run(path, prompts, ["init"], [MASTER, MASTER]) == 0


def test_full_cli_flow(vault_path: Path, prompts: Prompts, capsys: pytest.CaptureFixture[str]) -> None:
    init_vault(vault_path, prompts)
    assert vault_path.exists()
    assert stat.S_IMODE(vault_path.stat().st_mode) == 0o600

    assert run(vault_path, prompts, ["add", "github.com", "--username", "alice", "--notes", "work account"], [MASTER, "gh-Secret-123", "gh-Secret-123"]) == 0
    assert run(vault_path, prompts, ["add", "Bank.example", "--generate", "--length", "32"], [MASTER], ["bob"]) == 0
    capsys.readouterr()

    assert run(vault_path, prompts, ["list"], [MASTER]) == 0
    assert capsys.readouterr().out.split() == ["Bank.example", "github.com"]

    assert run(vault_path, prompts, ["search", "GIT"], [MASTER]) == 0
    assert capsys.readouterr().out.split() == ["github.com"]

    assert run(vault_path, prompts, ["search", "nothing-here"], [MASTER]) == 0
    assert "No matching entries." in capsys.readouterr().out

    assert run(vault_path, prompts, ["view", "GitHub.com"], [MASTER]) == 0
    out = capsys.readouterr().out
    assert "alice" in out and "work account" in out and "********" in out
    assert "gh-Secret-123" not in out

    assert run(vault_path, prompts, ["view", "github.com", "--show"], [MASTER]) == 0
    assert "gh-Secret-123" in capsys.readouterr().out

    assert run(vault_path, prompts, ["view", "bank.example", "--show"], [MASTER]) == 0
    out = capsys.readouterr().out
    password_line = next(line for line in out.splitlines() if line.startswith("Password:"))
    assert len(password_line.split(":", 1)[1].strip()) == 32

    assert run(vault_path, prompts, ["update", "github.com", "--password", "--rename", "github.io"], [MASTER, "new-Secret-456", "new-Secret-456"]) == 0
    capsys.readouterr()
    assert run(vault_path, prompts, ["view", "github.io", "--show"], [MASTER]) == 0
    out = capsys.readouterr().out
    assert "new-Secret-456" in out and "alice" in out

    assert run(vault_path, prompts, ["delete", "github.io"], [MASTER], ["n"]) == 1
    assert run(vault_path, prompts, ["delete", "github.io"], [MASTER], ["y"]) == 0
    assert run(vault_path, prompts, ["delete", "bank.example", "--yes"], [MASTER]) == 0
    capsys.readouterr()

    assert run(vault_path, prompts, ["list"], [MASTER]) == 0
    assert "Vault is empty." in capsys.readouterr().out
    assert not list(vault_path.parent.glob("*.tmp"))


def test_secrets_never_on_disk_in_plaintext(vault_path: Path, prompts: Prompts) -> None:
    init_vault(vault_path, prompts)
    assert run(vault_path, prompts, ["add", "mail.example", "--username", "carol-unique-user", "--notes", "recovery-code-unique"], [MASTER, "pw-unique-789", "pw-unique-789"]) == 0
    raw = vault_path.read_text()
    assert "mail.example" in raw
    for secret in ("carol-unique-user", "recovery-code-unique", "pw-unique-789", MASTER):
        assert secret not in raw
    doc = json.loads(raw)
    assert doc["kdf"]["iterations"] >= 600_000
    assert len(base64.b64decode(doc["kdf"]["salt"])) == 16


def test_cli_errors_and_exit_codes(vault_path: Path, prompts: Prompts, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(vault_path, prompts, ["list"], [MASTER]) == 1
    init_vault(vault_path, prompts)
    assert run(vault_path, prompts, ["init"], [MASTER, MASTER]) == 1
    assert run(vault_path, prompts, ["view", "missing.example"], [MASTER]) == 1
    assert run(vault_path, prompts, ["add", "a.example", "--username", "u"], [MASTER, "x1", "x1"]) == 0
    assert run(vault_path, prompts, ["add", "A.EXAMPLE", "--username", "u"], [MASTER, "x1", "x1"]) == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert "error:" in err
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--vault", str(vault_path), "update", "a.example"])
    assert excinfo.value.code == 2


def test_wrong_password_then_lockout(vault_path: Path, prompts: Prompts, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    init_vault(vault_path, prompts)
    for _ in range(vault.MAX_FAILED_ATTEMPTS):
        assert run(vault_path, prompts, ["list"], ["wrong password!"]) == 3
    assert run(vault_path, prompts, ["list"], [MASTER]) == 5
    assert "try again" in capsys.readouterr().err
    attempts = Path(str(vault_path) + ".attempts")
    assert attempts.exists()

    real_time = vault.time.time
    monkeypatch.setattr(vault.time, "time", lambda: real_time() + vault.LOCKOUT_SECONDS + 1)
    assert run(vault_path, prompts, ["list"], [MASTER]) == 0
    assert not attempts.exists()


def tamper_site(doc: dict) -> None:
    doc["entries"][0]["site"] = "evil.example"


def tamper_ciphertext(doc: dict) -> None:
    blob = bytearray(base64.b64decode(doc["entries"][0]["password"]))
    blob[-1] ^= 0x01
    doc["entries"][0]["password"] = base64.b64encode(bytes(blob)).decode("ascii")


def tamper_iterations_down(doc: dict) -> None:
    doc["kdf"]["iterations"] = 1000


def tamper_iterations_up(doc: dict) -> None:
    doc["kdf"]["iterations"] = 600_001


def tamper_swap(doc: dict) -> None:
    first, second = doc["entries"][0], doc["entries"][1]
    first["password"], second["password"] = second["password"], first["password"]


def tamper_timestamp(doc: dict) -> None:
    doc["entries"][0]["updated_at"] = "2000-01-01T00:00:00Z"


def tamper_drop_entry(doc: dict) -> None:
    doc["entries"].pop()


def tamper_mac(doc: dict) -> None:
    doc["mac"] = base64.b64encode(b"\x00" * 32).decode("ascii")


def tamper_add_entry(doc: dict) -> None:
    clone = dict(doc["entries"][0])
    clone["id"] = "f" * 32
    clone["site"] = "injected.example"
    doc["entries"].append(clone)


@pytest.mark.parametrize(
    "mutate",
    [tamper_site, tamper_ciphertext, tamper_iterations_down, tamper_swap, tamper_timestamp, tamper_drop_entry, tamper_mac, tamper_add_entry],
)
def test_tampered_vault_detected(vault_path: Path, prompts: Prompts, capsys: pytest.CaptureFixture[str], mutate) -> None:
    init_vault(vault_path, prompts)
    assert run(vault_path, prompts, ["add", "one.example", "--username", "u1"], [MASTER, "p1", "p1"]) == 0
    assert run(vault_path, prompts, ["add", "two.example", "--username", "u2"], [MASTER, "p2", "p2"]) == 0
    doc = json.loads(vault_path.read_text())
    mutate(doc)
    vault_path.write_text(json.dumps(doc, indent=2))
    capsys.readouterr()
    assert run(vault_path, prompts, ["list"], [MASTER]) == 4
    err = capsys.readouterr().err
    assert "error:" in err and "Traceback" not in err


@pytest.mark.parametrize("content", [b"", b"{not json", b"\xff\xfe\x00garbage", b"[]", b'{"format": "spm-vault"}'])
def test_corrupt_file_detected(vault_path: Path, prompts: Prompts, content: bytes) -> None:
    init_vault(vault_path, prompts)
    vault_path.write_bytes(content)
    assert run(vault_path, prompts, ["list"], [MASTER]) == 4


def tamper_salt(doc: dict) -> None:
    doc["kdf"]["salt"] = base64.b64encode(b"\x01" * 16).decode("ascii")


@pytest.mark.parametrize("mutate", [tamper_iterations_up, tamper_salt])
def test_kdf_parameter_change_looks_like_wrong_password(vault_path: Path, prompts: Prompts, mutate) -> None:
    init_vault(vault_path, prompts)
    doc = json.loads(vault_path.read_text())
    mutate(doc)
    vault_path.write_text(json.dumps(doc))
    assert run(vault_path, prompts, ["list"], [MASTER]) == 3


def test_tamper_does_not_count_as_failed_attempt(vault_path: Path, prompts: Prompts) -> None:
    init_vault(vault_path, prompts)
    assert run(vault_path, prompts, ["add", "one.example", "--username", "u1"], [MASTER, "p1", "p1"]) == 0
    doc = json.loads(vault_path.read_text())
    tamper_site(doc)
    vault_path.write_text(json.dumps(doc))
    for _ in range(vault.MAX_FAILED_ATTEMPTS + 1):
        assert run(vault_path, prompts, ["list"], [MASTER]) == 4


def test_env_var_vault_path(tmp_path: Path, prompts: Prompts, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "env" / "v.json"
    monkeypatch.setenv("SPM_VAULT", str(target))
    prompts.queue([MASTER, MASTER])
    assert cli.main(["init"]) == 0
    assert target.exists()


def test_default_vault_path_under_home(isolated_home: Path, prompts: Prompts) -> None:
    prompts.queue([MASTER, MASTER])
    assert cli.main(["init"]) == 0
    assert (isolated_home / ".spm" / "vault.json").exists()


def test_vault_api_and_cli_share_format(vault_path: Path, prompts: Prompts, capsys: pytest.CaptureFixture[str]) -> None:
    v = vault.Vault.create(vault_path, MASTER)
    v.add("api.example", "dave", "api-pass", "made via api")
    capsys.readouterr()
    assert run(vault_path, prompts, ["view", "api.example", "--show"], [MASTER]) == 0
    out = capsys.readouterr().out
    assert "dave" in out and "api-pass" in out and "made via api" in out


def test_tamper_message_is_not_repeated(vault_path: Path, prompts: Prompts, capsys: pytest.CaptureFixture[str]) -> None:
    init_vault(vault_path, prompts)
    vault_path.write_text("{}")
    capsys.readouterr()
    assert run(vault_path, prompts, ["list"], [MASTER]) == 4
    err = capsys.readouterr().err.strip()
    assert err == "error: vault file is corrupted or has been tampered with"
