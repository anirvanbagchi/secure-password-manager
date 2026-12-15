from __future__ import annotations

import builtins
import getpass
import json
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from spm import generator, vault as vault_module
from spm.cli import main
from spm.vault import Vault

MASTER = "correct horse battery"
ENTRY_PASSWORD = "Sup3r-Secret-Entry-Pw"
OTHER_PASSWORD = "An0ther-Secret-Pw!"


@pytest.fixture
def feed(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[str]]:
    def install(passwords: list[str] | None = None, inputs: list[str] | None = None) -> list[str]:
        prompts: list[str] = []
        password_iter: Iterator[str] = iter(passwords or [])
        input_iter: Iterator[str] = iter(inputs or [])

        def fake_getpass(prompt: str = "Password: ", stream: object = None) -> str:
            prompts.append(prompt)
            try:
                return next(password_iter)
            except StopIteration:
                raise AssertionError(f"unexpected password prompt: {prompt}")

        def fake_input(prompt: str = "") -> str:
            prompts.append(prompt)
            try:
                return next(input_iter)
            except StopIteration:
                raise AssertionError(f"unexpected input prompt: {prompt}")

        monkeypatch.setattr(getpass, "getpass", fake_getpass)
        monkeypatch.setattr(builtins, "input", fake_input)
        return prompts

    return install


@pytest.fixture
def run(
    vault_path: Path, feed: Callable[..., list[str]], capsys: pytest.CaptureFixture[str]
) -> Callable[..., tuple[int, str, str]]:
    def invoke(
        *argv: str,
        passwords: list[str] | None = None,
        inputs: list[str] | None = None,
    ) -> tuple[int, str, str]:
        feed(passwords, inputs)
        capsys.readouterr()
        code = main(["--vault", str(vault_path), *argv])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return invoke


@pytest.fixture
def initialized(run: Callable[..., tuple[int, str, str]]) -> None:
    code, _, _ = run("init", passwords=[MASTER, MASTER])
    assert code == 0


@pytest.fixture
def with_entry(initialized: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, _, _ = run(
        "add",
        "github.com",
        "--username",
        "alice",
        "--notes",
        "work account",
        passwords=[MASTER, ENTRY_PASSWORD, ENTRY_PASSWORD],
    )
    assert code == 0


def test_init_creates_vault(run: Callable[..., tuple[int, str, str]], vault_path: Path) -> None:
    code, out, err = run("init", passwords=[MASTER, MASTER])
    assert code == 0
    assert f"Vault created at {vault_path}" in out
    assert vault_path.exists()
    assert MASTER not in out + err


def test_init_prompts(
    vault_path: Path, feed: Callable[..., list[str]]
) -> None:
    prompts = feed([MASTER, MASTER])
    assert main(["--vault", str(vault_path), "init"]) == 0
    assert prompts == ["New master password: ", "Confirm master password: "]


def test_init_mismatch(run: Callable[..., tuple[int, str, str]], vault_path: Path) -> None:
    code, out, err = run("init", passwords=[MASTER, "different password"])
    assert code == 1
    assert err.startswith("error:")
    assert not vault_path.exists()


def test_init_too_short(run: Callable[..., tuple[int, str, str]], vault_path: Path) -> None:
    code, _, err = run("init", passwords=["short", "short"])
    assert code == 1
    assert "at least 8" in err
    assert not vault_path.exists()


def test_init_empty(run: Callable[..., tuple[int, str, str]]) -> None:
    code, _, err = run("init", passwords=["", ""])
    assert code == 1
    assert err.startswith("error:")


def test_init_existing_vault(initialized: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, _, err = run("init", passwords=[MASTER, MASTER])
    assert code == 1
    assert "already exists" in err


def test_add_prompts_for_password(
    initialized: None, vault_path: Path, feed: Callable[..., list[str]]
) -> None:
    prompts = feed([MASTER, ENTRY_PASSWORD, ENTRY_PASSWORD], ["alice"])
    assert main(["--vault", str(vault_path), "add", "example.com"]) == 0
    assert prompts == [
        "Master password: ",
        "Username: ",
        "Password for example.com: ",
        "Confirm password: ",
    ]
    entry = Vault.unlock(vault_path, MASTER).get("example.com")
    assert entry.username == "alice"
    assert entry.password == ENTRY_PASSWORD
    assert entry.notes == ""


def test_add_with_username_and_notes(with_entry: None, vault_path: Path) -> None:
    entry = Vault.unlock(vault_path, MASTER).get("github.com")
    assert (entry.username, entry.password, entry.notes) == (
        "alice",
        ENTRY_PASSWORD,
        "work account",
    )


def test_add_output_has_no_password(
    initialized: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    code, out, err = run(
        "add", "x.com", "--username", "u", passwords=[MASTER, ENTRY_PASSWORD, ENTRY_PASSWORD]
    )
    assert code == 0
    assert out.strip() == "Added x.com"
    assert ENTRY_PASSWORD not in out + err


def test_add_confirmation_mismatch(
    initialized: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, _, err = run(
        "add", "x.com", "--username", "u", passwords=[MASTER, ENTRY_PASSWORD, OTHER_PASSWORD]
    )
    assert code == 1
    assert err.startswith("error:")
    assert ENTRY_PASSWORD not in err and OTHER_PASSWORD not in err
    assert Vault.unlock(vault_path, MASTER).list_sites() == []


def test_add_empty_password(initialized: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, _, err = run("add", "x.com", "--username", "u", passwords=[MASTER, "", ""])
    assert code == 1
    assert err.startswith("error:")


def test_add_duplicate(with_entry: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, _, err = run(
        "add",
        "GITHUB.com",
        "--username",
        "u",
        passwords=[MASTER, ENTRY_PASSWORD, ENTRY_PASSWORD],
    )
    assert code == 1
    assert "already exists" in err


def test_add_generate_default(
    initialized: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, out, err = run("add", "gen.com", "--username", "u", "--generate", passwords=[MASTER])
    assert code == 0
    assert out.strip() == f"Added gen.com (generated {generator.DEFAULT_LENGTH}-character password)"
    stored = Vault.unlock(vault_path, MASTER).get("gen.com").password
    assert len(stored) == generator.DEFAULT_LENGTH
    assert stored not in out + err


def test_add_generate_length_no_symbols(
    initialized: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, out, _ = run(
        "add",
        "gen.com",
        "--username",
        "u",
        "--generate",
        "--length",
        "32",
        "--no-symbols",
        passwords=[MASTER],
    )
    assert code == 0
    assert "generated 32-character password" in out
    stored = Vault.unlock(vault_path, MASTER).get("gen.com").password
    assert len(stored) == 32
    assert stored.isalnum()


def test_add_generate_bad_length(
    initialized: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    code, _, err = run(
        "add", "gen.com", "--username", "u", "--generate", "--length", "3", passwords=[MASTER]
    )
    assert code == 1
    assert err.startswith("error:")


@pytest.mark.parametrize("extra", [["--length", "12"], ["--no-symbols"]])
def test_add_generator_options_require_generate(
    initialized: None, run: Callable[..., tuple[int, str, str]], extra: list[str]
) -> None:
    with pytest.raises(SystemExit) as info:
        run("add", "x.com", "--username", "u", *extra, passwords=[MASTER])
    assert info.value.code == 2


def test_view_masks_password(with_entry: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, out, err = run("view", "github.com", passwords=[MASTER])
    assert code == 0
    assert ENTRY_PASSWORD not in out + err
    lines = out.splitlines()
    assert lines[0] == "Site:     github.com"
    assert lines[1] == "Username: alice"
    assert lines[2] == "Password: ********"
    assert lines[3] == "Notes:    work account"
    assert lines[4].startswith("Created:  ")
    assert lines[5].startswith("Updated:  ")


def test_view_show_reveals_password(
    with_entry: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    code, out, _ = run("view", "github.com", "--show", passwords=[MASTER])
    assert code == 0
    assert f"Password: {ENTRY_PASSWORD}" in out.splitlines()


def test_view_case_insensitive(with_entry: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, out, _ = run("view", "GitHub.COM", passwords=[MASTER])
    assert code == 0
    assert "Site:     github.com" in out


def test_view_missing_entry(initialized: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, out, err = run("view", "nope.com", passwords=[MASTER])
    assert code == 1
    assert "nope.com" in err
    assert "Traceback" not in err
    assert out == ""


def test_search_finds_sites(with_entry: None, run: Callable[..., tuple[int, str, str]]) -> None:
    run("add", "gitlab.com", "--username", "b", "--generate", passwords=[MASTER])
    run("add", "example.org", "--username", "c", "--generate", passwords=[MASTER])
    code, out, err = run("search", "GIT", passwords=[MASTER])
    assert code == 0
    assert out.splitlines() == ["github.com", "gitlab.com"]
    assert ENTRY_PASSWORD not in out + err


def test_search_no_match(with_entry: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, out, _ = run("search", "zzz", passwords=[MASTER])
    assert code == 0
    assert out.strip() == "No matching entries."


def test_search_output_never_contains_passwords(
    initialized: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    run("add", "a.com", "--username", "ua", "--notes", "na", "--generate", passwords=[MASTER])
    run("add", "b.com", "--username", "ub", "--notes", "nb", "--generate", passwords=[MASTER])
    unlocked = Vault.unlock(vault_path, MASTER)
    secrets_found = [unlocked.get(site).password for site in ("a.com", "b.com")]
    code, out, err = run("search", "", passwords=[MASTER])
    assert code == 0
    for secret in secrets_found:
        assert secret not in out + err
    for hidden in ("ua", "ub", "na", "nb"):
        assert hidden not in out.split()


def test_list_empty(initialized: None, run: Callable[..., tuple[int, str, str]]) -> None:
    code, out, _ = run("list", passwords=[MASTER])
    assert code == 0
    assert out.strip() == "Vault is empty."


def test_list_sites_without_passwords(
    with_entry: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    run("add", "Zeta.com", "--username", "z", "--generate", passwords=[MASTER])
    code, out, err = run("list", passwords=[MASTER])
    assert code == 0
    assert out.splitlines() == ["github.com", "Zeta.com"]
    assert ENTRY_PASSWORD not in out + err
    assert "alice" not in out


def test_update_username_and_notes(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, out, _ = run(
        "update", "github.com", "--username", "bob", "--notes", "new", passwords=[MASTER]
    )
    assert code == 0
    assert out.strip() == "Updated github.com"
    entry = Vault.unlock(vault_path, MASTER).get("github.com")
    assert (entry.username, entry.notes, entry.password) == ("bob", "new", ENTRY_PASSWORD)


def test_update_clear_notes(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, _, _ = run("update", "github.com", "--notes", "", passwords=[MASTER])
    assert code == 0
    assert Vault.unlock(vault_path, MASTER).get("github.com").notes == ""


def test_update_password_prompt(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, out, err = run(
        "update", "github.com", "--password", passwords=[MASTER, OTHER_PASSWORD, OTHER_PASSWORD]
    )
    assert code == 0
    assert OTHER_PASSWORD not in out + err
    assert Vault.unlock(vault_path, MASTER).get("github.com").password == OTHER_PASSWORD


def test_update_password_mismatch(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, _, err = run(
        "update", "github.com", "--password", passwords=[MASTER, OTHER_PASSWORD, "nope"]
    )
    assert code == 1
    assert err.startswith("error:")
    assert Vault.unlock(vault_path, MASTER).get("github.com").password == ENTRY_PASSWORD


def test_update_generate(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, out, err = run(
        "update", "github.com", "--generate", "--length", "30", passwords=[MASTER]
    )
    assert code == 0
    stored = Vault.unlock(vault_path, MASTER).get("github.com").password
    assert len(stored) == 30
    assert stored != ENTRY_PASSWORD
    assert stored not in out + err


def test_update_rename(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, out, _ = run("update", "github.com", "--rename", "git.example", passwords=[MASTER])
    assert code == 0
    assert out.strip() == "Updated git.example"
    assert Vault.unlock(vault_path, MASTER).list_sites() == ["git.example"]


def test_update_rename_collision(
    with_entry: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    run("add", "other.com", "--username", "o", "--generate", passwords=[MASTER])
    code, _, err = run("update", "github.com", "--rename", "other.com", passwords=[MASTER])
    assert code == 1
    assert "already exists" in err


def test_update_missing_entry(
    initialized: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    code, _, err = run("update", "nope.com", "--username", "x", passwords=[MASTER])
    assert code == 1
    assert "nope.com" in err


def test_update_no_change_is_usage_error(
    with_entry: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    with pytest.raises(SystemExit) as info:
        run("update", "github.com", passwords=[MASTER])
    assert info.value.code == 2


def test_update_password_and_generate_exclusive(
    with_entry: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    with pytest.raises(SystemExit) as info:
        run("update", "github.com", "--password", "--generate", passwords=[MASTER])
    assert info.value.code == 2


def test_update_length_requires_generate(
    with_entry: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    with pytest.raises(SystemExit) as info:
        run("update", "github.com", "--length", "12", passwords=[MASTER])
    assert info.value.code == 2


def test_delete_with_yes(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    code, out, _ = run("delete", "github.com", "--yes", passwords=[MASTER])
    assert code == 0
    assert out.strip() == "Deleted github.com"
    assert Vault.unlock(vault_path, MASTER).list_sites() == []


@pytest.mark.parametrize("answer", ["y", "Y", "yes", "YES"])
def test_delete_confirmed(
    with_entry: None, run: Callable[..., tuple[int, str, str]], answer: str
) -> None:
    code, out, _ = run("delete", "github.com", passwords=[MASTER], inputs=[answer])
    assert code == 0
    assert "Deleted github.com" in out


@pytest.mark.parametrize("answer", ["", "n", "no", "maybe"])
def test_delete_cancelled(
    with_entry: None,
    run: Callable[..., tuple[int, str, str]],
    vault_path: Path,
    answer: str,
) -> None:
    code, out, _ = run("delete", "github.com", passwords=[MASTER], inputs=[answer])
    assert code == 1
    assert "Cancelled." in out
    assert Vault.unlock(vault_path, MASTER).list_sites() == ["github.com"]


def test_delete_missing_entry_does_not_prompt(
    initialized: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    code, _, err = run("delete", "nope.com", passwords=[MASTER])
    assert code == 1
    assert "nope.com" in err


def test_delete_prompt_text(
    with_entry: None, vault_path: Path, feed: Callable[..., list[str]]
) -> None:
    prompts = feed([MASTER], ["y"])
    assert main(["--vault", str(vault_path), "delete", "github.com"]) == 0
    assert prompts == ["Master password: ", "Delete github.com? [y/N]: "]


def test_wrong_master_password(
    with_entry: None, run: Callable[..., tuple[int, str, str]]
) -> None:
    code, out, err = run("list", passwords=["not the password"])
    assert code == 3
    assert err.startswith("error:")
    assert "wrong master password" in err
    assert "Traceback" not in err
    assert out == ""


def test_missing_vault(run: Callable[..., tuple[int, str, str]]) -> None:
    code, _, err = run("list", passwords=[MASTER])
    assert code == 1
    assert "spm init" in err


def test_tampered_vault(
    with_entry: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    document = json.loads(vault_path.read_text(encoding="utf-8"))
    document["entries"][0]["site"] = "evil.com"
    vault_path.write_text(json.dumps(document), encoding="utf-8")
    code, out, err = run("list", passwords=[MASTER])
    assert code == 4
    assert "tampered" in err
    assert "Traceback" not in err
    assert out == ""


def test_garbage_vault_is_tampered(
    initialized: None, run: Callable[..., tuple[int, str, str]], vault_path: Path
) -> None:
    vault_path.write_bytes(b"\x00\xffnot a vault")
    code, _, err = run("list", passwords=[MASTER])
    assert code == 4
    assert "Traceback" not in err


def test_lockout(
    initialized: None,
    run: Callable[..., tuple[int, str, str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(vault_module, "MAX_FAILED_ATTEMPTS", 2)
    assert run("list", passwords=["wrong one"])[0] == 3
    assert run("list", passwords=["wrong two"])[0] == 3
    code, _, err = run("list", passwords=[MASTER])
    assert code == 5
    assert "try again" in err
    assert "Traceback" not in err


@pytest.mark.parametrize("exc", [KeyboardInterrupt, EOFError])
def test_interrupt_returns_130(
    initialized: None,
    vault_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    exc: type[BaseException],
) -> None:
    def raiser(*args: object, **kwargs: object) -> str:
        raise exc()

    monkeypatch.setattr(getpass, "getpass", raiser)
    capsys.readouterr()
    assert main(["--vault", str(vault_path), "list"]) == 130
    assert capsys.readouterr().err == "\n"


def test_eof_on_username_prompt(
    initialized: None,
    vault_path: Path,
    feed: Callable[..., list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    feed([MASTER])

    def raiser(prompt: str = "") -> str:
        raise EOFError()

    monkeypatch.setattr(builtins, "input", raiser)
    assert main(["--vault", str(vault_path), "add", "x.com"]) == 130


def test_no_command_is_usage_error(vault_path: Path) -> None:
    with pytest.raises(SystemExit) as info:
        main(["--vault", str(vault_path)])
    assert info.value.code == 2


def test_unknown_command_is_usage_error() -> None:
    with pytest.raises(SystemExit) as info:
        main(["frobnicate"])
    assert info.value.code == 2


def test_password_not_accepted_as_argument(vault_path: Path) -> None:
    with pytest.raises(SystemExit) as info:
        main(["--vault", str(vault_path), "add", "x.com", "--password", "hunter2hunter2"])
    assert info.value.code == 2


def test_spm_vault_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    feed: Callable[..., list[str]],
    capsys: pytest.CaptureFixture[str],
) -> None:
    target = tmp_path / "env" / "vault.json"
    monkeypatch.setenv("SPM_VAULT", str(target))
    feed([MASTER, MASTER])
    assert main(["init"]) == 0
    assert target.exists()
    assert str(target) in capsys.readouterr().out


def test_vault_option_beats_env(
    tmp_path: Path,
    vault_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    feed: Callable[..., list[str]],
) -> None:
    env_target = tmp_path / "env.json"
    monkeypatch.setenv("SPM_VAULT", str(env_target))
    feed([MASTER, MASTER])
    assert main(["--vault", str(vault_path), "init"]) == 0
    assert vault_path.exists()
    assert not env_target.exists()


def test_default_path_is_in_home(
    isolated_home: Path, feed: Callable[..., list[str]]
) -> None:
    feed([MASTER, MASTER])
    assert main(["init"]) == 0
    assert (isolated_home / ".spm" / "vault.json").exists()


def test_tilde_is_expanded(
    isolated_home: Path, feed: Callable[..., list[str]]
) -> None:
    feed([MASTER, MASTER])
    assert main(["--vault", "~/custom.json", "init"]) == 0
    assert (isolated_home / "custom.json").exists()
