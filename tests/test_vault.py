from __future__ import annotations

import base64
import json
import os
import shutil
import stat
from pathlib import Path
from typing import Any, Callable

import pytest

from spm import crypto, vault as vault_module
from spm.errors import (
    EntryExistsError,
    EntryNotFoundError,
    TamperedVaultError,
    VaultExistsError,
    VaultLockedOutError,
    VaultNotFoundError,
    WrongMasterPasswordError,
)
from spm.vault import Entry, Vault

MASTER = "correct horse battery staple"


@pytest.fixture(scope="module")
def template(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("template") / "template.json"
    vault = Vault.create(path, MASTER)
    vault.add("github.com", "alice", "gh-secret-1", "work account")
    vault.add("Example.org", "bob", "ex-secret-2", "")
    vault.add("mail.test", "carol@mail.test", "mail-secret-3", "personal")
    return path


@pytest.fixture
def path(tmp_path: Path, template: Path) -> Path:
    target = tmp_path / "vault.json"
    shutil.copy(template, target)
    return target


@pytest.fixture
def vault(path: Path) -> Vault:
    return Vault.unlock(path, MASTER)


def load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def save(path: Path, doc: dict[str, Any]) -> None:
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def tamper(path: Path, mutate: Callable[[dict[str, Any]], None]) -> None:
    doc = load(path)
    mutate(doc)
    save(path, doc)


def flip_byte(value: str) -> str:
    raw = bytearray(base64.b64decode(value))
    raw[20] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_create_then_unlock(tmp_path: Path) -> None:
    target = tmp_path / "sub" / "dir" / "v.json"
    created = Vault.create(target, MASTER)
    assert created.path == target
    assert created.list_sites() == []
    assert Vault.unlock(target, MASTER).list_sites() == []


def test_create_existing_path(path: Path) -> None:
    with pytest.raises(VaultExistsError):
        Vault.create(path, MASTER)


def test_create_empty_master_password(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        Vault.create(tmp_path / "v.json", "")


def test_unlock_missing(tmp_path: Path) -> None:
    with pytest.raises(VaultNotFoundError):
        Vault.unlock(tmp_path / "missing.json", MASTER)


def test_document_structure(path: Path) -> None:
    doc = load(path)
    assert doc["format"] == "spm-vault"
    assert doc["version"] == 1
    assert doc["kdf"]["iterations"] == crypto.DEFAULT_ITERATIONS
    assert len(base64.b64decode(doc["kdf"]["salt"])) == crypto.SALT_SIZE
    assert [e["site"] for e in doc["entries"]] == ["github.com", "Example.org", "mail.test"]


def test_file_has_no_plaintext_secrets(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for secret in ("alice", "gh-secret-1", "work account", "bob", "ex-secret-2", "carol", "mail-secret-3", MASTER):
        assert secret not in text
    assert "github.com" in text


def test_file_mode(path: Path, tmp_path: Path) -> None:
    fresh = tmp_path / "fresh.json"
    Vault.create(fresh, MASTER)
    assert stat.S_IMODE(os.stat(fresh).st_mode) == 0o600
    vault = Vault.unlock(path, MASTER)
    vault.add("new.site", "u", "p")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_get_roundtrip(vault: Vault) -> None:
    entry = vault.get("github.com")
    assert isinstance(entry, Entry)
    assert (entry.site, entry.username, entry.password, entry.notes) == (
        "github.com",
        "alice",
        "gh-secret-1",
        "work account",
    )
    assert entry.created_at == entry.updated_at


def test_get_case_insensitive(vault: Vault) -> None:
    assert vault.get("GITHUB.COM").site == "github.com"
    assert vault.get("  example.ORG ").site == "Example.org"


def test_get_missing(vault: Vault) -> None:
    with pytest.raises(EntryNotFoundError) as info:
        vault.get("nope.com")
    assert info.value.site == "nope.com"


def test_add_persists(path: Path, vault: Vault) -> None:
    added = vault.add("  new.site  ", "", "pw", "")
    assert added.site == "new.site"
    assert added.username == ""
    reloaded = Vault.unlock(path, MASTER)
    assert reloaded.get("new.site").password == "pw"
    assert reloaded.get("new.site").username == ""


def test_add_unicode(vault: Vault) -> None:
    vault.add("ünï.test", "üser", "pässwörd-日本語", "note ✓")
    assert vault.get("ÜNÏ.test").password == "pässwörd-日本語"


def test_add_duplicate_casefold(vault: Vault) -> None:
    with pytest.raises(EntryExistsError):
        vault.add("GITHUB.COM", "x", "y")


def test_add_invalid_arguments(vault: Vault) -> None:
    with pytest.raises(ValueError):
        vault.add("   ", "u", "p")
    with pytest.raises(ValueError):
        vault.add("ok.site", "u", "")


def test_list_sites_sorted(vault: Vault) -> None:
    assert vault.list_sites() == ["Example.org", "github.com", "mail.test"]


def test_search(vault: Vault) -> None:
    assert vault.search("GIT") == ["github.com"]
    assert vault.search("  .TEST ") == ["mail.test"]
    assert vault.search("e") == ["Example.org", "mail.test"]
    assert vault.search("m") == ["Example.org", "github.com", "mail.test"]
    assert vault.search("") == ["Example.org", "github.com", "mail.test"]
    assert vault.search("zzz") == []


def test_search_decrypts_nothing(vault: Vault, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: Any, **kwargs: Any) -> bytes:
        raise AssertionError("decrypt called")

    monkeypatch.setattr(crypto, "decrypt", fail)
    assert vault.search("git") == ["github.com"]
    assert len(vault.list_sites()) == 3


def test_update_fields(path: Path, vault: Vault) -> None:
    before = vault.get("github.com")
    updated = vault.update("github.com", password="new-pw")
    assert updated.password == "new-pw"
    assert updated.username == "alice"
    assert updated.notes == "work account"
    assert updated.created_at == before.created_at
    reloaded = Vault.unlock(path, MASTER)
    assert reloaded.get("github.com").password == "new-pw"


def test_update_all_fields_and_rename(vault: Vault) -> None:
    updated = vault.update("github.com", username="al", password="p2", notes="n2", new_site="gitlab.com")
    assert updated == vault.get("gitlab.com")
    assert (updated.username, updated.password, updated.notes) == ("al", "p2", "n2")
    with pytest.raises(EntryNotFoundError):
        vault.get("github.com")


def test_update_case_only_rename(vault: Vault) -> None:
    vault.update("github.com", new_site="GitHub.com")
    assert vault.list_sites() == ["Example.org", "GitHub.com", "mail.test"]


def test_update_rename_collision(vault: Vault) -> None:
    with pytest.raises(EntryExistsError):
        vault.update("github.com", new_site="EXAMPLE.ORG")


def test_update_invalid_arguments(vault: Vault) -> None:
    with pytest.raises(EntryNotFoundError):
        vault.update("nope.com", password="x")
    with pytest.raises(ValueError):
        vault.update("github.com", password="")
    with pytest.raises(ValueError):
        vault.update("github.com", new_site="  ")


def test_update_noop_does_not_write(path: Path, vault: Vault) -> None:
    before = path.read_bytes()
    entry = vault.update("github.com")
    assert entry == vault.get("github.com")
    assert path.read_bytes() == before


def test_update_changes_every_iv(path: Path, vault: Vault) -> None:
    before = load(path)["entries"][0]
    vault.update("github.com", notes="changed")
    after = load(path)["entries"][0]
    assert after["id"] == before["id"]
    for field in ("username", "password", "notes"):
        old = base64.b64decode(before[field])[: crypto.IV_SIZE]
        new = base64.b64decode(after[field])[: crypto.IV_SIZE]
        assert old != new
    assert after["password"] != before["password"]


def test_update_unchanged_values_still_reencrypt(path: Path, vault: Vault) -> None:
    before = load(path)["entries"][0]
    vault.update("github.com", password="gh-secret-1")
    after = load(path)["entries"][0]
    assert after["password"] != before["password"]
    assert after["username"] != before["username"]


def test_update_sets_updated_at(vault: Vault, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vault_module, "_now", lambda: "2030-01-01T00:00:00Z")
    updated = vault.update("github.com", notes="later")
    assert updated.updated_at == "2030-01-01T00:00:00Z"
    assert updated.created_at != "2030-01-01T00:00:00Z"


def test_delete(path: Path, vault: Vault) -> None:
    vault.delete("GitHub.com")
    assert vault.list_sites() == ["Example.org", "mail.test"]
    assert Vault.unlock(path, MASTER).list_sites() == ["Example.org", "mail.test"]
    with pytest.raises(EntryNotFoundError):
        vault.delete("github.com")


def test_same_password_gives_different_ciphertexts(path: Path, vault: Vault) -> None:
    vault.add("one.test", "u", "shared-password")
    vault.add("two.test", "u", "shared-password")
    entries = {e["site"]: e for e in load(path)["entries"]}
    assert entries["one.test"]["password"] != entries["two.test"]["password"]
    assert entries["one.test"]["username"] != entries["two.test"]["username"]


def test_wrong_password(path: Path) -> None:
    with pytest.raises(WrongMasterPasswordError):
        Vault.unlock(path, "not the password")


def test_lockout_and_recovery(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    clock = {"now": 1_000_000.0}
    monkeypatch.setattr(vault_module.time, "time", lambda: clock["now"])
    monkeypatch.setattr(vault_module, "MAX_FAILED_ATTEMPTS", 3)
    monkeypatch.setattr(vault_module, "LOCKOUT_SECONDS", 60)
    attempts = Path(str(path) + ".attempts")
    for expected in (1, 2):
        with pytest.raises(WrongMasterPasswordError):
            Vault.unlock(path, "bad")
        assert json.loads(attempts.read_text())["failures"] == expected
    with pytest.raises(WrongMasterPasswordError):
        Vault.unlock(path, "bad")
    state = json.loads(attempts.read_text())
    assert state == {"failures": 0, "locked_until": 1_000_060.0}
    assert stat.S_IMODE(os.stat(attempts).st_mode) == 0o600
    clock["now"] += 10
    with pytest.raises(VaultLockedOutError) as info:
        Vault.unlock(path, MASTER)
    assert info.value.retry_after == pytest.approx(50)
    clock["now"] += 51
    assert Vault.unlock(path, MASTER).list_sites() == ["Example.org", "github.com", "mail.test"]
    assert not attempts.exists()


def test_success_resets_failures(path: Path) -> None:
    attempts = Path(str(path) + ".attempts")
    with pytest.raises(WrongMasterPasswordError):
        Vault.unlock(path, "bad")
    assert attempts.exists()
    Vault.unlock(path, MASTER)
    assert not attempts.exists()


def test_lockout_does_not_derive_key(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    Path(str(path) + ".attempts").write_text(json.dumps({"failures": 0, "locked_until": 4_000_000_000.0}))

    def fail(*args: Any, **kwargs: Any) -> bytes:
        raise AssertionError("derive_key called")

    monkeypatch.setattr(crypto, "derive_key", fail)
    with pytest.raises(VaultLockedOutError):
        Vault.unlock(path, MASTER)


def test_corrupt_attempts_file_ignored(path: Path) -> None:
    Path(str(path) + ".attempts").write_text("not json")
    assert Vault.unlock(path, MASTER).list_sites()


def test_tamper_site_name(path: Path) -> None:
    tamper(path, lambda d: d["entries"][0].__setitem__("site", "evil.com"))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tamper_timestamps(path: Path) -> None:
    tamper(path, lambda d: d["entries"][1].__setitem__("updated_at", "2001-01-01T00:00:00Z"))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)
    tamper(path, lambda d: d["entries"][1].__setitem__("updated_at", "x"))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tamper_iterations_lowered(path: Path) -> None:
    tamper(path, lambda d: d["kdf"].__setitem__("iterations", 1000))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tamper_iterations_invalid_type(path: Path) -> None:
    tamper(path, lambda d: d["kdf"].__setitem__("iterations", True))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)
    tamper(path, lambda d: d["kdf"].__setitem__("iterations", "600000"))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tamper_iterations_raised(path: Path) -> None:
    tamper(path, lambda d: d["kdf"].__setitem__("iterations", crypto.MIN_ITERATIONS + 1))
    with pytest.raises(WrongMasterPasswordError):
        Vault.unlock(path, MASTER)
    assert json.loads(Path(str(path) + ".attempts").read_text())["failures"] == 1


def test_tamper_salt(path: Path) -> None:
    other = base64.b64encode(os.urandom(16)).decode("ascii")
    tamper(path, lambda d: d["kdf"].__setitem__("salt", other))
    with pytest.raises(WrongMasterPasswordError):
        Vault.unlock(path, MASTER)
    assert json.loads(Path(str(path) + ".attempts").read_text())["failures"] == 1


def test_tamper_verifier(path: Path) -> None:
    tamper(path, lambda d: d.__setitem__("verifier", flip_byte(d["verifier"])))
    with pytest.raises(WrongMasterPasswordError):
        Vault.unlock(path, MASTER)


def test_tamper_salt_wrong_length(path: Path) -> None:
    short = base64.b64encode(os.urandom(8)).decode("ascii")
    tamper(path, lambda d: d["kdf"].__setitem__("salt", short))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


@pytest.mark.parametrize("field", ["username", "password", "notes"])
def test_tamper_ciphertext_byte(path: Path, field: str) -> None:
    tamper(path, lambda d: d["entries"][0].__setitem__(field, flip_byte(d["entries"][0][field])))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tampered_field_detected_by_decrypt_when_mac_is_valid(path: Path, vault: Vault) -> None:
    doc = load(path)
    doc["entries"][0]["password"] = flip_byte(doc["entries"][0]["password"])
    body = {k: v for k, v in doc.items() if k != "mac"}
    doc["mac"] = base64.b64encode(crypto.compute_mac(vault._mac_key, vault_module.canonical_bytes(body))).decode("ascii")
    save(path, doc)
    reloaded = Vault.unlock(path, MASTER)
    assert reloaded.get("Example.org").password == "ex-secret-2"
    with pytest.raises(TamperedVaultError):
        reloaded.get("github.com")
    with pytest.raises(TamperedVaultError):
        reloaded.update("github.com", notes="x")


def test_tamper_swap_password_blobs(path: Path) -> None:
    def swap(doc: dict[str, Any]) -> None:
        first, second = doc["entries"][0], doc["entries"][1]
        first["password"], second["password"] = second["password"], first["password"]

    tamper(path, swap)
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_swapped_blobs_fail_decryption_via_aad(path: Path, vault: Vault) -> None:
    doc = load(path)
    first, second = doc["entries"][0], doc["entries"][1]
    first["password"], second["password"] = second["password"], first["password"]
    body = {k: v for k, v in doc.items() if k != "mac"}
    doc["mac"] = base64.b64encode(crypto.compute_mac(vault._mac_key, vault_module.canonical_bytes(body))).decode("ascii")
    save(path, doc)
    reloaded = Vault.unlock(path, MASTER)
    with pytest.raises(TamperedVaultError):
        reloaded.get("github.com")


def test_tamper_remove_entry(path: Path) -> None:
    tamper(path, lambda d: d["entries"].pop(1))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tamper_reorder_entries(path: Path) -> None:
    tamper(path, lambda d: d["entries"].reverse())
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tamper_mac(path: Path) -> None:
    tamper(path, lambda d: d.__setitem__("mac", flip_byte(d["mac"])))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)
    tamper(path, lambda d: d.__setitem__("mac", "!!!not base64"))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_tamper_mac_does_not_count_as_failed_attempt(path: Path) -> None:
    tamper(path, lambda d: d.__setitem__("mac", flip_byte(d["mac"])))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)
    assert not Path(str(path) + ".attempts").exists()


def test_truncated_json(path: Path) -> None:
    path.write_bytes(path.read_bytes()[:200])
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_garbage_bytes(path: Path) -> None:
    path.write_bytes(os.urandom(256))
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_non_object_json(path: Path) -> None:
    path.write_text("[1, 2, 3]")
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.__setitem__("format", "other"),
        lambda d: d.__setitem__("version", 2),
        lambda d: d.__setitem__("cipher", "aes-128-cbc"),
        lambda d: d["kdf"].__setitem__("name", "scrypt"),
        lambda d: d.__setitem__("extra", 1),
        lambda d: d.pop("verifier"),
        lambda d: d["entries"][0].__setitem__("extra", "x"),
        lambda d: d["entries"][0].pop("notes"),
        lambda d: d["entries"][0].__setitem__("id", "XYZ"),
        lambda d: d["entries"][1].__setitem__("id", d["entries"][0]["id"]),
        lambda d: d["entries"][1].__setitem__("site", "GITHUB.com"),
        lambda d: d.__setitem__("entries", "nope"),
        lambda d: d["entries"][0].__setitem__("password", "***"),
    ],
)
def test_structural_tampering(path: Path, mutate: Callable[[dict[str, Any]], None]) -> None:
    tamper(path, mutate)
    with pytest.raises(TamperedVaultError):
        Vault.unlock(path, MASTER)


def test_atomic_write_failure_preserves_file_and_state(
    path: Path, vault: Vault, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = path.read_bytes()
    sites_before = vault.list_sites()
    password_before = vault.get("github.com").password

    def boom(*args: Any, **kwargs: Any) -> None:
        raise OSError("disk exploded")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        vault.add("fail.test", "u", "p")
    with pytest.raises(OSError):
        vault.update("github.com", password="changed")
    with pytest.raises(OSError):
        vault.update("github.com", new_site="renamed.test")
    with pytest.raises(OSError):
        vault.delete("github.com")
    monkeypatch.undo()

    assert path.read_bytes() == original
    assert [p.name for p in path.parent.iterdir() if p.name.endswith(".tmp")] == []
    assert vault.list_sites() == sites_before
    assert vault.get("github.com").password == password_before
    vault.add("fail.test", "u", "p")
    assert Vault.unlock(path, MASTER).get("fail.test").password == "p"


def test_create_failure_leaves_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target_dir = tmp_path / "vdir"
    target = target_dir / "v.json"

    def boom(*args: Any, **kwargs: Any) -> None:
        raise OSError("nope")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        Vault.create(target, MASTER)
    assert list(target_dir.iterdir()) == []


def test_vault_does_not_expose_keys(vault: Vault) -> None:
    public = [name for name in dir(vault) if not name.startswith("_")]
    assert not any("key" in name for name in public)
    assert not any(MASTER in str(value) for value in vars(vault).values())
