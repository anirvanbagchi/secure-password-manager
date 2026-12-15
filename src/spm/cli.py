from __future__ import annotations

import argparse
import getpass
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from spm import generator
from spm.errors import (
    EntryExistsError,
    EntryNotFoundError,
    SPMError,
    TamperedVaultError,
    VaultExistsError,
    VaultLockedOutError,
    VaultNotFoundError,
    WrongMasterPasswordError,
)
from spm.vault import Vault

MIN_MASTER_PASSWORD_LENGTH = 8
MASK = "********"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_WRONG_PASSWORD = 3
EXIT_TAMPERED = 4
EXIT_LOCKED_OUT = 5
EXIT_INTERRUPTED = 130


class CommandFailed(Exception):
    pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="spm", description="Secure password manager")
    parser.add_argument("--vault", metavar="PATH", help="path to the vault file")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("init", help="create a new vault")

    add = commands.add_parser("add", help="add an entry")
    add.add_argument("site")
    add.add_argument("--username")
    add.add_argument("--notes")
    _add_generate_options(add)

    view = commands.add_parser("view", help="show an entry")
    view.add_argument("site")
    view.add_argument("--show", action="store_true", help="reveal the password")

    search = commands.add_parser("search", help="search sites")
    search.add_argument("query")

    update = commands.add_parser("update", help="update an entry")
    update.add_argument("site")
    update.add_argument("--username")
    update.add_argument("--notes")
    update.add_argument("--rename", metavar="NEW")
    source = update.add_mutually_exclusive_group()
    source.add_argument("--password", action="store_true", help="prompt for a new password")
    _add_generate_options(update, group=source)

    delete = commands.add_parser("delete", help="delete an entry")
    delete.add_argument("site")
    delete.add_argument("--yes", action="store_true", help="skip confirmation")

    commands.add_parser("list", help="list all sites")
    return parser


def _add_generate_options(
    parser: argparse.ArgumentParser, group: argparse._MutuallyExclusiveGroup | None = None
) -> None:
    target = group if group is not None else parser
    target.add_argument("--generate", action="store_true", help="generate a random password")
    parser.add_argument("--length", type=int, default=None, help="generated password length")
    parser.add_argument("--no-symbols", action="store_true", help="generate without symbols")


def resolve_vault_path(option: str | None) -> Path:
    if option:
        return Path(option).expanduser()
    env = os.environ.get("SPM_VAULT")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".spm" / "vault.json"


def _prompt_new_password(label: str, confirm_label: str) -> str:
    first = getpass.getpass(label)
    second = getpass.getpass(confirm_label)
    if first != second:
        raise CommandFailed("passwords do not match")
    if first == "":
        raise CommandFailed("password must not be empty")
    return first


def _unlock(path: Path) -> Vault:
    return Vault.unlock(path, getpass.getpass("Master password: "))


def _generate_length(args: argparse.Namespace) -> int:
    return args.length if args.length is not None else generator.DEFAULT_LENGTH


def _generated_password(args: argparse.Namespace) -> str:
    return generator.generate_password(_generate_length(args), not args.no_symbols)


def _cmd_init(args: argparse.Namespace, path: Path) -> int:
    password = _prompt_new_password("New master password: ", "Confirm master password: ")
    if len(password) < MIN_MASTER_PASSWORD_LENGTH:
        raise CommandFailed(
            f"master password must be at least {MIN_MASTER_PASSWORD_LENGTH} characters"
        )
    Vault.create(path, password)
    print(f"Vault created at {path}")
    return EXIT_OK


def _cmd_add(args: argparse.Namespace, path: Path) -> int:
    vault = _unlock(path)
    username = args.username if args.username is not None else input("Username: ")
    suffix = ""
    if args.generate:
        password = _generated_password(args)
        suffix = f" (generated {_generate_length(args)}-character password)"
    else:
        password = _prompt_new_password(f"Password for {args.site}: ", "Confirm password: ")
    vault.add(args.site, username, password, args.notes or "")
    print(f"Added {args.site}{suffix}")
    return EXIT_OK


def _cmd_view(args: argparse.Namespace, path: Path) -> int:
    entry = _unlock(path).get(args.site)
    print(f"Site:     {entry.site}")
    print(f"Username: {entry.username}")
    print(f"Password: {entry.password if args.show else MASK}")
    print(f"Notes:    {entry.notes}")
    print(f"Created:  {entry.created_at}")
    print(f"Updated:  {entry.updated_at}")
    return EXIT_OK


def _cmd_search(args: argparse.Namespace, path: Path) -> int:
    matches = _unlock(path).search(args.query)
    if not matches:
        print("No matching entries.")
    for site in matches:
        print(site)
    return EXIT_OK


def _cmd_update(args: argparse.Namespace, path: Path) -> int:
    vault = _unlock(path)
    new_password: str | None = None
    if args.generate:
        new_password = _generated_password(args)
    elif args.password:
        new_password = _prompt_new_password("New password: ", "Confirm password: ")
    entry = vault.update(
        args.site,
        username=args.username,
        password=new_password,
        notes=args.notes,
        new_site=args.rename,
    )
    print(f"Updated {entry.site}")
    return EXIT_OK


def _cmd_delete(args: argparse.Namespace, path: Path) -> int:
    vault = _unlock(path)
    vault.get(args.site)
    if not args.yes:
        answer = input(f"Delete {args.site}? [y/N]: ").strip().lower()
        if answer not in ("y", "yes"):
            print("Cancelled.")
            return EXIT_ERROR
    vault.delete(args.site)
    print(f"Deleted {args.site}")
    return EXIT_OK


def _cmd_list(args: argparse.Namespace, path: Path) -> int:
    sites = _unlock(path).list_sites()
    if not sites:
        print("Vault is empty.")
    for site in sites:
        print(site)
    return EXIT_OK


COMMANDS = {
    "init": _cmd_init,
    "add": _cmd_add,
    "view": _cmd_view,
    "search": _cmd_search,
    "update": _cmd_update,
    "delete": _cmd_delete,
    "list": _cmd_list,
}

ERROR_CODES: tuple[tuple[type[Exception], int], ...] = (
    (WrongMasterPasswordError, EXIT_WRONG_PASSWORD),
    (TamperedVaultError, EXIT_TAMPERED),
    (VaultLockedOutError, EXIT_LOCKED_OUT),
    (EntryNotFoundError, EXIT_ERROR),
    (EntryExistsError, EXIT_ERROR),
    (VaultNotFoundError, EXIT_ERROR),
    (VaultExistsError, EXIT_ERROR),
    (SPMError, EXIT_ERROR),
    (ValueError, EXIT_ERROR),
)


def _validate_generate_usage(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.command not in ("add", "update"):
        return
    if (args.length is not None or args.no_symbols) and not args.generate:
        parser.error("--length and --no-symbols require --generate")
    if args.command == "update":
        has_change = any(
            (
                args.username is not None,
                args.notes is not None,
                args.rename is not None,
                args.password,
                args.generate,
            )
        )
        if not has_change:
            parser.error("nothing to update; give at least one change option")


def _describe(exc: Exception) -> str:
    if isinstance(exc, WrongMasterPasswordError):
        return "wrong master password"
    if isinstance(exc, TamperedVaultError):
        detail = str(exc)
        base = "vault file is corrupted or has been tampered with"
        return f"{base} ({detail})" if detail and detail != base else base
    if isinstance(exc, VaultLockedOutError):
        seconds = int(exc.retry_after) + 1
        return f"too many failed attempts; try again in {seconds} second{'' if seconds == 1 else 's'}"
    if isinstance(exc, EntryNotFoundError):
        return f"no entry found for '{exc.site}'"
    if isinstance(exc, EntryExistsError):
        return f"an entry for '{exc.site}' already exists"
    if isinstance(exc, VaultNotFoundError):
        return f"no vault found at {exc.path}; run 'spm init' first"
    if isinstance(exc, VaultExistsError):
        return f"a vault already exists at {exc.path}"
    return str(exc)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _validate_generate_usage(parser, args)
    path = resolve_vault_path(args.vault)
    try:
        return COMMANDS[args.command](args, path)
    except (KeyboardInterrupt, EOFError):
        print(file=sys.stderr)
        return EXIT_INTERRUPTED
    except CommandFailed as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except Exception as exc:
        for exc_type, code in ERROR_CODES:
            if isinstance(exc, exc_type):
                print(f"error: {_describe(exc)}", file=sys.stderr)
                return code
        raise
