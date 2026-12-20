#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 bharathkr1991
#
# Bodhi Studio is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# Bodhi Studio is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""
auth/manage_users.py
====================
Command-line utility to manage Bodhi Studio login users.

users.dat and users.salt are written next to main.py (or BodhiStudio.exe when frozen).

Subcommands
-----------
  add          Add a single user interactively (or via --password-stdin)
  list         List all users (passwords never shown)
  delete       Remove a user
  update       Change a user's active period
  import-json  Bulk-create/update users from a plain JSON file
  template     Print a JSON template to stdout for use with import-json

Security note
-------------
Always delete any plaintext users_input.json immediately after running import-json,
and never commit users_input.json, users.dat, or users.salt to Git.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from auth.user_store import (
    UserRecord,
    UserStoreError,
    _hash_password,
    add_user,
    delete_user,
    load_users,
    save_users,
    store_path,
    validate_password_strength,
    validate_username,
)

_MAX_IMPORT_BYTES = 5 * 1024 * 1024


# ── helpers ──────────────────────────────────────────────────────────────────

def _prompt_date(prompt: str, default: str = "") -> str:
    while True:
        hint = f" (default: {default})" if default else ""
        raw = input(f"{prompt} [YYYY-MM-DD]{hint}: ").strip()
        if not raw and default:
            return default
        try:
            date.fromisoformat(raw)
            return raw
        except ValueError:
            print("  ✗  Invalid date. Use YYYY-MM-DD format (e.g. 2026-01-01).")


def _status_badge(user: UserRecord) -> str:
    today = date.today()
    try:
        af = date.fromisoformat(user["active_from"])
        at = date.fromisoformat(user["active_to"])
    except ValueError:
        return "⚠ INVALID DATES"
    if today < af:
        return f"⏳ NOT YET ACTIVE (from {af})"
    if today > at:
        return f"✗  EXPIRED ({at})"
    return f"✓  ACTIVE  (until {at})"


def _load_users_or_exit() -> list[UserRecord]:
    try:
        return load_users()
    except UserStoreError as exc:
        print(f"\n  ✗  User store error: {exc}\n")
        sys.exit(1)


# ── subcommand handlers ───────────────────────────────────────────────────────

def cmd_add(args: argparse.Namespace) -> None:
    print("\n── Add New User ──────────────────────────────────")

    username = (args.username or input("  Username : ")).strip()
    u_err = validate_username(username)
    if u_err:
        print(f"  ✗  {u_err}")
        sys.exit(1)

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("  Password (min 12 chars or 16+ passphrase) : ")
        confirm = getpass.getpass("  Confirm                                    : ")
        if password != confirm:
            print("  ✗  Passwords do not match.")
            sys.exit(1)

    pw_err = validate_password_strength(username, password)
    if pw_err:
        print(f"  ✗  {pw_err}")
        sys.exit(1)

    today_str = date.today().isoformat()
    active_from = args.active_from or _prompt_date("  Active from", today_str)
    active_to = args.active_to or _prompt_date("  Active to  ")

    try:
        af = date.fromisoformat(active_from)
        at = date.fromisoformat(active_to)
    except ValueError:
        print("  ✗  Dates must use YYYY-MM-DD format.")
        sys.exit(1)

    if af > at:
        print("  ✗  'Active from' must be on or before 'Active to'.")
        sys.exit(1)

    display = (args.display or input(f"  Display name [{username}]: ").strip() or username).strip()

    try:
        add_user(username, password, active_from, active_to, display)
        print(f"\n  ✓  User '{username}' added.")
        print(f"     Active : {active_from}  →  {active_to}")
        print(f"     Store  : {store_path()}\n")
    except (ValueError, UserStoreError) as exc:
        print(f"\n  ✗  {exc}\n")
        sys.exit(1)


def cmd_list(_args: argparse.Namespace) -> None:
    users = _load_users_or_exit()
    print(f"\n  Store: {store_path()}")
    if not users:
        print("  (no users — run 'add' or 'import-json' to create users)\n")
        return
    print(f"\n  {'USERNAME':<20}  {'DISPLAY NAME':<24}  {'ACTIVE FROM':<12}  {'ACTIVE TO':<12}  STATUS")
    print("  " + "─" * 95)
    for u in users:
        print(
            f"  {u['username']:<20}  {u.get('display_name', ''):<24}  "
            f"{u['active_from']:<12}  {u['active_to']:<12}  {_status_badge(u)}"
        )
    print()


def cmd_delete(args: argparse.Namespace) -> None:
    username = (args.username or input("  Username to delete: ")).strip()
    if not username:
        print("  ✗  Username cannot be empty.")
        sys.exit(1)
    confirm = input(f"  Delete user '{username}'? [y/N]: ").strip().lower()
    if confirm != "y":
        print("  Aborted.")
        return
    try:
        deleted = delete_user(username)
    except UserStoreError as exc:
        print(f"  ✗  User store error: {exc}\n")
        sys.exit(1)
    if deleted:
        print(f"  ✓  User '{username}' deleted.\n")
    else:
        print(f"  ✗  User '{username}' not found.\n")
        sys.exit(1)


def cmd_update(args: argparse.Namespace) -> None:
    username = (args.username or input("  Username to update: ")).strip()
    users = _load_users_or_exit()
    match = next((u for u in users if u["username"].lower() == username.lower()), None)
    if not match:
        print(f"  ✗  User '{username}' not found.\n")
        sys.exit(1)

    print(f"\n  Updating '{username}'  (leave blank to keep current value)")
    active_from = (
        args.active_from
        or input(f"  Active from [{match['active_from']}]: ").strip()
        or match["active_from"]
    )
    active_to = (
        args.active_to
        or input(f"  Active to   [{match['active_to']}]  : ").strip()
        or match["active_to"]
    )

    try:
        af = date.fromisoformat(active_from)
        at = date.fromisoformat(active_to)
    except ValueError:
        print("  ✗  Dates must use YYYY-MM-DD format.")
        sys.exit(1)

    if af > at:
        print("  ✗  'Active from' must be on or before 'Active to'.")
        sys.exit(1)

    match["active_from"] = active_from
    match["active_to"] = active_to
    try:
        save_users(users)
    except UserStoreError as exc:
        print(f"  ✗  Failed to save user store: {exc}\n")
        sys.exit(1)
    print(f"  ✓  Updated. New period: {active_from}  →  {active_to}\n")


def cmd_template(_args: argparse.Namespace) -> None:
    """Prints a ready-to-edit JSON template to stdout."""
    template = [
        {
            "username": "alice.smith",
            "password": "REPLACE-WITH-UNIQUE-16+-CHAR-PASSPHRASE",
            "active_from": "2026-01-01",
            "active_to": "2027-12-31",
            "display_name": "Alice Smith",
        },
        {
            "username": "bob.jones",
            "password": "REPLACE-WITH-UNIQUE-16+-CHAR-PASSPHRASE",
            "active_from": "2026-01-01",
            "active_to": "2027-12-31",
            "display_name": "Bob Jones",
        },
    ]
    print(json.dumps(template, indent=2))


def cmd_import_json(args: argparse.Namespace) -> None:
    """
    Reads a plain JSON file of users, validates password strength and dates,
    hashes passwords with Argon2id, and writes encrypted users.dat atomically.
    """
    json_path = Path(args.json_file)
    if not json_path.is_file():
        print(f"\n  ✗  File not found: {json_path}\n")
        sys.exit(1)

    if json_path.stat().st_size > _MAX_IMPORT_BYTES:
        print(f"\n  ✗  JSON file exceeds maximum allowed size ({_MAX_IMPORT_BYTES} bytes).\n")
        sys.exit(1)

    try:
        raw_text = None
        for enc in ("utf-8-sig", "utf-16", "utf-8"):
            try:
                raw_text = json_path.read_text(encoding=enc)
                break
            except (UnicodeDecodeError, UnicodeError):
                continue
        if raw_text is None:
            print("\n  ✗  Could not decode the file. Save it as UTF-8.\n")
            sys.exit(1)
        raw_users = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        print(f"\n  ✗  Invalid JSON: {exc}\n")
        sys.exit(1)

    if not isinstance(raw_users, list) or not raw_users:
        print("\n  ✗  JSON must be a non-empty array (list) of user objects.\n")
        sys.exit(1)

    errors: list[str] = []
    seen_usernames: set[str] = set()

    for idx, entry in enumerate(raw_users):
        label = f"  Entry #{idx + 1}"
        if not isinstance(entry, dict):
            errors.append(f"{label}: must be a JSON object")
            continue

        for required in ("username", "password", "active_from", "active_to"):
            val = entry.get(required)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{label}: missing or invalid string '{required}'")

        uname = entry.get("username", "").strip() if isinstance(entry.get("username"), str) else ""
        if uname:
            u_err = validate_username(uname)
            if u_err:
                errors.append(f"{label}: {u_err}")
            elif uname.lower() in seen_usernames:
                errors.append(f"{label}: duplicate username '{uname}' in JSON file")
            else:
                seen_usernames.add(uname.lower())

        pw = entry.get("password", "") if isinstance(entry.get("password"), str) else ""
        if uname and pw:
            pw_err = validate_password_strength(uname, pw)
            if pw_err:
                errors.append(f"{label} ('{uname}'): {pw_err}")

        parsed_dates: dict[str, date] = {}
        for date_field in ("active_from", "active_to"):
            val = entry.get(date_field)
            if isinstance(val, str) and val.strip():
                try:
                    parsed_dates[date_field] = date.fromisoformat(val.strip())
                except ValueError:
                    errors.append(f"{label}: '{date_field}' must be YYYY-MM-DD, got {val!r}")

        if "active_from" in parsed_dates and "active_to" in parsed_dates:
            if parsed_dates["active_from"] > parsed_dates["active_to"]:
                errors.append(f"{label}: 'active_from' must be on or before 'active_to'")

        disp = entry.get("display_name")
        if disp is not None and not isinstance(disp, str):
            errors.append(f"{label}: 'display_name' must be a string when provided")

    if errors:
        print("\n  ✗  Validation errors found:\n")
        for e in errors:
            print(e)
        print()
        sys.exit(1)

    mode = getattr(args, "mode", "merge")
    if mode == "replace":
        existing: list[UserRecord] = []
    else:
        existing = _load_users_or_exit()

    existing_map = {u["username"].lower(): u for u in existing}

    added = 0
    updated = 0
    for entry in raw_users:
        uname = entry["username"].strip()
        record = UserRecord(
            username=uname,
            password_hash=_hash_password(entry["password"]),
            active_from=entry["active_from"].strip(),
            active_to=entry["active_to"].strip(),
            display_name=(entry.get("display_name") or uname).strip(),
        )
        if uname.lower() in existing_map:
            existing_map[uname.lower()] = record
            updated += 1
        else:
            existing_map[uname.lower()] = record
            added += 1

    final_list = list(existing_map.values())
    try:
        save_users(final_list)
    except UserStoreError as exc:
        print(f"\n  ✗  Failed to save user store: {exc}\n")
        sys.exit(1)

    print("\n  ✓  Import complete.")
    print(f"     Added   : {added} new user(s)")
    print(f"     Updated : {updated} existing user(s)")
    print(f"     Total   : {len(final_list)} user(s) in store")
    print(f"     Store   : {store_path()}")
    print(f"\n  ⚠  Delete plaintext file '{json_path}' immediately after verifying logins.\n")


# ── entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bodhi Studio — user account manager",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # add (no --password flag so secrets are not exposed in shell history / process lists)
    p_add = sub.add_parser("add", help="Add a single user")
    p_add.add_argument("--username", "-u")
    p_add.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read password from stdin instead of prompting interactively",
    )
    p_add.add_argument("--from", dest="active_from", metavar="YYYY-MM-DD")
    p_add.add_argument("--to", dest="active_to", metavar="YYYY-MM-DD")
    p_add.add_argument("--display", "-d", metavar="NAME")

    # list
    sub.add_parser("list", help="List all users")

    # delete
    p_del = sub.add_parser("delete", help="Delete a user")
    p_del.add_argument("--username", "-u")

    # update
    p_upd = sub.add_parser("update", help="Update a user's active period")
    p_upd.add_argument("--username", "-u")
    p_upd.add_argument("--from", dest="active_from", metavar="YYYY-MM-DD")
    p_upd.add_argument("--to", dest="active_to", metavar="YYYY-MM-DD")

    # template
    sub.add_parser(
        "template",
        help="Print a JSON template to stdout (pipe to a file, edit, then use import-json)",
    )

    # import-json
    p_imp = sub.add_parser(
        "import-json",
        help="Bulk-create/update users from a plain JSON file (hashed with Argon2id on import)",
    )
    p_imp.add_argument(
        "json_file",
        metavar="FILE",
        help="Path to the JSON file (use 'template' subcommand to generate one)",
    )
    p_imp.add_argument(
        "--replace",
        dest="mode",
        action="store_const",
        const="replace",
        default="merge",
        help="Replace the entire user store instead of merging (default: merge)",
    )

    args = parser.parse_args()
    dispatch = {
        "add": cmd_add,
        "list": cmd_list,
        "delete": cmd_delete,
        "update": cmd_update,
        "template": cmd_template,
        "import-json": cmd_import_json,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
