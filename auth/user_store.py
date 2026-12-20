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
auth/user_store.py
==================
Encrypted local user store for Bodhi Studio login.

Security note
-------------
Because the application runs client-side, `_APP_SECRET` ships with the binary.
Treat `users.dat` as a local convenience/access gate rather than a hard boundary
against reverse engineering or local clock tampering. For enforced licensing or
expiry control, move authentication to a server-side API.

Store location
--------------
- Packaged (.exe): <folder containing BodhiStudio.exe>/users.dat & users.salt
- Development:     <bodhi_studio>/users.dat & users.salt
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
import time
from datetime import date
from pathlib import Path
from typing import TypedDict

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.backends import default_backend as _backend
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError as _exc:
    raise ImportError(
        "The 'cryptography' package is required for the login system.\n"
        "Install it with:  pip install cryptography"
    ) from _exc

try:
    from argon2 import PasswordHasher as _PasswordHasher
    from argon2.exceptions import (
        InvalidHashError as _InvalidHashError,
        VerificationError as _VerificationError,
        VerifyMismatchError as _VerifyMismatchError,
    )
    _PH = _PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
except ImportError as _exc:
    raise ImportError(
        "The 'argon2-cffi' package is required for secure password hashing.\n"
        "Install it with:  pip install argon2-cffi"
    ) from _exc


class UserStoreError(RuntimeError):
    """Raised when users.dat or users.salt is missing, unreadable, or corrupted."""


if getattr(sys, "frozen", False):
    _APP_DIR = Path(sys.executable).resolve().parent
else:
    _APP_DIR = Path(__file__).resolve().parent.parent   # bodhi_studio/

_STORE_PATH = _APP_DIR / "users.dat"
_SALT_PATH = _APP_DIR / "users.salt"
_LOCKOUT_FILE = Path.home() / ".bodhi_studio" / "login_state.json"

# Kept consistent so existing stores remain readable until rotated/re-encrypted.
_APP_SECRET = b"BodhiStudio::LoginKey::v1::D9kP2mXqR7wNtYsLhVbCfJuAeZo"

_USERNAME_RE = re.compile(r"^[A-Za-z0-9._@-]{3,64}$")
_MIN_PASSWORD_LEN = 12
_MAX_PASSWORD_LEN = 256
_COMMON_WEAK = {
    "password1234",
    "password123!",
    "changeme1234",
    "123456789012",
    "qwertyuiop12",
    "admin1234567",
    "bodhistudio1",
    "letmein12345",
}

_USER_FAIL_LIMIT = 3
_GLOBAL_FAIL_LIMIT = 6
_LOCKOUT_SCHEDULE = (15, 30, 60, 120, 300)
_MAX_LOCKOUT_SECONDS = 300

# Precomputed once so unknown-username checks incur comparable Argon2id work
_DUMMY_HASH = _PH.hash("__bodhi_timing_dummy_value__")


class UserRecord(TypedDict):
    username: str
    password_hash: str
    active_from: str   # ISO date "YYYY-MM-DD"
    active_to: str     # ISO date "YYYY-MM-DD"
    display_name: str


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_salt(create_if_new_store: bool) -> bytes:
    """
    Reads the 32-byte store salt without silently regenerating it when corrupt/missing
    alongside an existing users.dat (which would permanently break decryption).
    """
    if _SALT_PATH.exists():
        try:
            raw = _SALT_PATH.read_bytes()
        except OSError as exc:
            raise UserStoreError(f"Could not read salt file '{_SALT_PATH}': {exc}") from exc
        if len(raw) != 32:
            raise UserStoreError(
                f"Salt file '{_SALT_PATH}' is corrupted (expected 32 bytes, got {len(raw)})."
            )
        return raw

    if _STORE_PATH.exists() or not create_if_new_store:
        raise UserStoreError(
            f"Salt file '{_SALT_PATH}' is missing. Restore the matching users.salt beside users.dat."
        )

    salt = os.urandom(32)
    _atomic_write_bytes(_SALT_PATH, salt)
    return salt


def _derive_fernet_key(create_salt_if_new: bool = False) -> bytes:
    file_salt = _read_salt(create_if_new_store=create_salt_if_new)
    kdf = PBKDF2HMAC(
        algorithm=_hashes.SHA256(),
        length=32,
        salt=file_salt,
        iterations=600_000,
        backend=_backend(),
    )
    return base64.urlsafe_b64encode(kdf.derive(_APP_SECRET))


def _get_fernet(create_salt_if_new: bool = False) -> Fernet:
    return Fernet(_derive_fernet_key(create_salt_if_new=create_salt_if_new))


def _hash_password(plaintext: str) -> str:
    if not isinstance(plaintext, str) or not plaintext:
        raise ValueError("Password cannot be empty.")
    if len(plaintext) > _MAX_PASSWORD_LEN:
        raise ValueError(f"Password must not exceed {_MAX_PASSWORD_LEN} characters.")
    return _PH.hash(plaintext)


def _verify_password(plaintext: str, stored_hash: str) -> bool:
    if not isinstance(plaintext, str) or not isinstance(stored_hash, str):
        return False
    if len(plaintext) > _MAX_PASSWORD_LEN or not stored_hash:
        return False

    # Read-only verification support for legacy pbkdf2$ records
    if stored_hash.startswith("pbkdf2$"):
        try:
            raw = base64.b64decode(stored_hash[7:], validate=True)
            if len(raw) != 48:
                return False
            salt, dk = raw[:16], raw[16:]
            check = hashlib.pbkdf2_hmac("sha256", plaintext.encode("utf-8"), salt, 100_000)
            return hmac.compare_digest(dk, check)
        except Exception:
            return False

    try:
        return bool(_PH.verify(stored_hash, plaintext))
    except (_VerifyMismatchError, _InvalidHashError, _VerificationError):
        return False


def _validate_user_record_list(data: object) -> list[UserRecord]:
    if not isinstance(data, list):
        raise UserStoreError("User store payload is not a list.")
    validated: list[UserRecord] = []
    required = ("username", "password_hash", "active_from", "active_to")
    for idx, entry in enumerate(data):
        if not isinstance(entry, dict):
            raise UserStoreError(f"User store entry #{idx + 1} is not an object.")
        for field in required:
            if not isinstance(entry.get(field), str) or not entry[field].strip():
                raise UserStoreError(f"User store entry #{idx + 1} is missing valid '{field}'.")
        validated.append(
            UserRecord(
                username=entry["username"],
                password_hash=entry["password_hash"],
                active_from=entry["active_from"],
                active_to=entry["active_to"],
                display_name=str(entry.get("display_name") or entry["username"]),
            )
        )
    return validated


# ---------------------------------------------------------------------------
# Persistent failed-login lockout state
# ---------------------------------------------------------------------------

def _load_lockout_state() -> dict:
    if not _LOCKOUT_FILE.exists():
        return {"users": {}, "global": {"fails": 0, "strikes": 0, "lock_until": 0.0}}
    try:
        data = json.loads(_LOCKOUT_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid lockout file")
        data.setdefault("users", {})
        data.setdefault("global", {"fails": 0, "strikes": 0, "lock_until": 0.0})
        return data
    except Exception:
        return {"users": {}, "global": {"fails": 0, "strikes": 0, "lock_until": 0.0}}


def _save_lockout_state(state: dict) -> None:
    try:
        _atomic_write_bytes(_LOCKOUT_FILE, json.dumps(state, indent=2).encode("utf-8"))
    except OSError:
        pass


def _remaining_lock_seconds(lock_until: float, now: float) -> int:
    if not isinstance(lock_until, (int, float)) or lock_until <= now:
        return 0
    return int(min(max(1.0, lock_until - now), _MAX_LOCKOUT_SECONDS))


def check_login_lockout(username: str) -> int:
    """Returns remaining lockout seconds for this username (or global spray lock), else 0."""
    now = time.time()
    state = _load_lockout_state()
    uname_key = (username or "").strip().lower()
    user_rem = 0
    if uname_key and uname_key in state["users"]:
        user_rem = _remaining_lock_seconds(state["users"][uname_key].get("lock_until", 0.0), now)
    global_rem = _remaining_lock_seconds(state["global"].get("lock_until", 0.0), now)
    return max(user_rem, global_rem)


def record_failed_login(username: str) -> tuple[int, int]:
    """
    Records a failed login attempt persistently with exponential backoff.
    Returns (attempts_remaining_before_lock, lockout_seconds_active).
    """
    now = time.time()
    state = _load_lockout_state()
    uname_key = (username or "").strip().lower()

    lock_secs = 0
    attempts_left = _USER_FAIL_LIMIT

    if uname_key:
        entry = state["users"].setdefault(uname_key, {"fails": 0, "strikes": 0, "lock_until": 0.0})
        entry["fails"] = int(entry.get("fails", 0)) + 1
        if entry["fails"] >= _USER_FAIL_LIMIT:
            strikes = int(entry.get("strikes", 0))
            duration = _LOCKOUT_SCHEDULE[min(strikes, len(_LOCKOUT_SCHEDULE) - 1)]
            entry["fails"] = 0
            entry["strikes"] = strikes + 1
            entry["lock_until"] = now + duration
            lock_secs = duration
            attempts_left = 0
        else:
            attempts_left = _USER_FAIL_LIMIT - entry["fails"]

    g_entry = state["global"]
    g_entry["fails"] = int(g_entry.get("fails", 0)) + 1
    if g_entry["fails"] >= _GLOBAL_FAIL_LIMIT:
        g_strikes = int(g_entry.get("strikes", 0))
        g_duration = _LOCKOUT_SCHEDULE[min(g_strikes, len(_LOCKOUT_SCHEDULE) - 1)]
        g_entry["fails"] = 0
        g_entry["strikes"] = g_strikes + 1
        g_entry["lock_until"] = now + g_duration
        lock_secs = max(lock_secs, g_duration)
        attempts_left = 0

    _save_lockout_state(state)
    return attempts_left, lock_secs


def clear_failed_logins(username: str) -> None:
    state = _load_lockout_state()
    uname_key = (username or "").strip().lower()
    if uname_key in state["users"]:
        state["users"].pop(uname_key, None)
    state["global"] = {"fails": 0, "strikes": 0, "lock_until": 0.0}
    _save_lockout_state(state)


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def validate_username(username: str) -> str | None:
    clean = (username or "").strip()
    if not _USERNAME_RE.match(clean):
        return (
            "Username must be 3-64 characters using only letters, digits, '.', '_', '@', or '-'."
        )
    return None


def validate_password_strength(username: str, password: str) -> str | None:
    """Enforces strong passwords/passphrases and prevents username reuse."""
    if not isinstance(password, str) or len(password) < _MIN_PASSWORD_LEN:
        return f"Password must be at least {_MIN_PASSWORD_LEN} characters long."
    if len(password) > _MAX_PASSWORD_LEN:
        return f"Password must not exceed {_MAX_PASSWORD_LEN} characters."

    pw_low = password.strip().lower()
    u_low = (username or "").strip().lower()
    if u_low and (pw_low == u_low or (len(u_low) >= 4 and u_low in pw_low)):
        return "Password must not match or contain the username."
    if pw_low in _COMMON_WEAK:
        return "Password is too common. Choose a stronger password or passphrase."

    classes = sum(
        (
            any(ch.islower() for ch in password),
            any(ch.isupper() for ch in password),
            any(ch.isdigit() for ch in password),
            any(not ch.isalnum() and not ch.isspace() for ch in password),
        )
    )
    is_strong_passphrase = len(password) >= 16 and len(set(password)) >= 6
    if classes < 3 and not is_strong_passphrase:
        return (
            "Password must include at least 3 character types (upper, lower, digit, symbol), "
            "or be a passphrase of 16+ characters."
        )
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def store_path() -> Path:
    """Returns the resolved path to users.dat."""
    return _STORE_PATH


def load_users() -> list[UserRecord]:
    """
    Decrypts and returns the user list.
    Returns [] ONLY when users.dat does not yet exist.
    Raises UserStoreError on missing/corrupt salt, decryption failure, or invalid data.
    """
    if not _STORE_PATH.exists():
        return []
    try:
        ciphertext = _STORE_PATH.read_bytes()
    except OSError as exc:
        raise UserStoreError(f"Could not read user store '{_STORE_PATH}': {exc}") from exc

    fernet = _get_fernet(create_salt_if_new=False)
    try:
        plaintext = fernet.decrypt(ciphertext)
    except InvalidToken as exc:
        raise UserStoreError(
            "Failed to decrypt users.dat (corrupted file or mismatched users.salt). "
            "Restore the matching users.salt or recreate the store with --replace."
        ) from exc

    try:
        data = json.loads(plaintext.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UserStoreError(f"User store JSON is corrupted: {exc}") from exc

    return _validate_user_record_list(data)


def save_users(users: list[UserRecord]) -> None:
    """Encrypts and atomically persists the user list to users.dat."""
    validated = _validate_user_record_list(users)
    fernet = _get_fernet(create_salt_if_new=not _STORE_PATH.exists())
    plaintext = json.dumps(validated, indent=2).encode("utf-8")
    ciphertext = fernet.encrypt(plaintext)
    _atomic_write_bytes(_STORE_PATH, ciphertext)


def add_user(
    username: str,
    password: str,
    active_from: str,
    active_to: str,
    display_name: str = "",
) -> None:
    """Validates and adds a new user. Raises ValueError on bad input or duplicate username."""
    clean_user = (username or "").strip()
    u_err = validate_username(clean_user)
    if u_err:
        raise ValueError(u_err)

    pw_err = validate_password_strength(clean_user, password)
    if pw_err:
        raise ValueError(pw_err)

    af = date.fromisoformat(active_from)
    at = date.fromisoformat(active_to)
    if af > at:
        raise ValueError("'active_from' must be on or before 'active_to'.")

    users = load_users()
    if any(u["username"].lower() == clean_user.lower() for u in users):
        raise ValueError(f"User '{clean_user}' already exists.")

    users.append(
        UserRecord(
            username=clean_user,
            password_hash=_hash_password(password),
            active_from=active_from.strip(),
            active_to=active_to.strip(),
            display_name=(display_name or clean_user).strip(),
        )
    )
    save_users(users)


def delete_user(username: str) -> bool:
    """Removes a user by username. Returns True if found and removed."""
    users = load_users()
    new_list = [u for u in users if u["username"].lower() != username.strip().lower()]
    if len(new_list) == len(users):
        return False
    save_users(new_list)
    return True


def authenticate(username: str, password: str) -> tuple[bool, str]:
    """
    Validates credentials, persistent lockout state, and active period.

    Returns
    -------
    (True,  display_name)   on success
    (False, error_message)  on failure
    """
    clean_user = (username or "").strip()
    if not clean_user or not isinstance(password, str) or not password:
        return False, "Please enter both username and password."
    if len(password) > _MAX_PASSWORD_LEN:
        return False, "Invalid username or password."

    lock_rem = check_login_lockout(clean_user)
    if lock_rem > 0:
        return False, f"Too many failed attempts. Please wait {lock_rem}s before trying again."

    try:
        users = load_users()
    except UserStoreError as exc:
        return False, str(exc)

    if not users:
        return False, "No users configured. Run manage_users.py to create an account."

    match = next((u for u in users if u["username"].lower() == clean_user.lower()), None)
    if match is None:
        # Spend comparable Argon2id time to avoid leaking valid usernames
        _verify_password(password, _DUMMY_HASH)
        _, lock_secs = record_failed_login(clean_user)
        if lock_secs > 0:
            return False, f"Too many failed attempts. Please wait {lock_secs}s before trying again."
        return False, "Invalid username or password."

    if not _verify_password(password, match["password_hash"]):
        _, lock_secs = record_failed_login(clean_user)
        if lock_secs > 0:
            return False, f"Too many failed attempts. Please wait {lock_secs}s before trying again."
        return False, "Invalid username or password."

    today = date.today()
    try:
        af = date.fromisoformat(match["active_from"])
        at = date.fromisoformat(match["active_to"])
    except ValueError:
        return False, "Account has an invalid active period — contact your administrator."

    if today < af:
        return False, f"Account not yet active. Access starts on {af.strftime('%d %b %Y')}."
    if today > at:
        return False, f"Account expired on {at.strftime('%d %b %Y')}. Contact your administrator."

    clear_failed_logins(clean_user)
    return True, match.get("display_name") or match["username"]
