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

import ctypes
import ipaddress
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import boto3
from botocore import UNSIGNED

CONFIG_DIR = Path.home() / ".bodhi_studio"
CONFIG_FILE = CONFIG_DIR / "settings.json"
SECRETS_DPAPI_FILE = CONFIG_DIR / "secrets.dpapi"

_KEYRING_SERVICE = "BodhiStudio"
_AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
_BEARER_PREFIX_RE = re.compile(r"^bearer\s+", re.IGNORECASE)
_BEDROCK_HOST_SUFFIXES = (
    ".amazonaws.com",
    ".amazonaws.com.cn",
    ".api.aws",
    ".sc2s.sgov.gov",
    ".c2s.ic.gov",
)

SECRET_KEYS: tuple[str, ...] = (
    "gemini_api_key",
    "oai_api_key",
    "aws_bearer_token",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
)

DEFAULT_SETTINGS = {
    "provider": "Google Gemini / Vertex AI",
    # Gemini / Vertex AI settings
    "gemini_auth_mode": "Gemini Developer API (API Key)",
    "gemini_api_key": "",
    "gcp_project_id": "",
    "gcp_location": "global",
    # Universal OpenAI-Compatible settings (OpenAI, Azure Foundry, OpenRouter, Groq, Ollama, LM Studio, vLLM)
    "oai_preset": "OpenAI (api.openai.com)",
    "oai_base_url": "https://api.openai.com/v1",
    "oai_api_key": "",
    # AWS Bedrock settings
    "auth_mode": "Default Credential Chain (~/.aws or Env)",
    "aws_bearer_token": "",
    "aws_profile": "default",
    "aws_access_key_id": "",
    "aws_secret_access_key": "",
    "aws_session_token": "",
    "aws_region": "ap-southeast-2",
    # Shared inference, UI, trust & search settings
    "searxng_url": "",
    "default_model": "gemini-4-hydrogen",
    "max_tokens": 32768,
    "temperature": 0.2,
    "editor_font_size": 14,
    "chat_font_size": 13,
    "trusted_workspaces": [],
}


# ---------------------------------------------------------------------------
# Atomic file & URL validation helpers
# ---------------------------------------------------------------------------

def _atomic_write_bytes(path: Path, data: bytes) -> None:
    """Writes bytes atomically with owner-only permissions on POSIX."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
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


def is_loopback_hostname(hostname: str) -> bool:
    """Returns True strictly for 'localhost' or loopback IP literals (127.0.0.0/8, ::1)."""
    host = (hostname or "").strip().rstrip(".").lower()
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%")[0]).is_loopback
    except ValueError:
        return False


def validate_endpoint_url(url: str, allow_local_http: bool = True) -> str:
    """
    Validates an AI or search endpoint URL.
    - Rejects control chars, whitespace, backslashes, and embedded userinfo.
    - Requires https:// for all non-loopback hosts so API keys and prompts stay encrypted in transit.
    """
    cleaned = (url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("Endpoint URL is empty.")
    if len(cleaned) > 2048:
        raise ValueError("Endpoint URL exceeds maximum allowed length (2048 chars).")
    if any(ord(ch) <= 32 or ch == "\\" for ch in cleaned):
        raise ValueError("Endpoint URL contains invalid whitespace, backslash, or control characters.")

    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Endpoint URL must use https:// (or http:// for localhost), got {scheme!r}.")
    if parsed.username or parsed.password:
        raise ValueError("Endpoint URL must not embed credentials (user:pass@host).")

    try:
        _ = parsed.port  # Validates port range and rejects malformed brackets
    except ValueError as exc:
        raise ValueError(f"Endpoint URL has an invalid port: {exc}") from exc

    hostname = (parsed.hostname or "").strip()
    if not hostname:
        raise ValueError("Endpoint URL is missing a valid hostname.")

    is_local = is_loopback_hostname(hostname)
    if scheme == "http" and not (allow_local_http and is_local):
        raise ValueError(
            f"Refusing insecure http:// connection to non-local host '{hostname}'. "
            "Use https:// to protect API keys and prompts."
        )
    return cleaned


def _clean_secret_value(raw: str, strip_bearer_prefix: bool = False) -> str:
    value = (raw or "").strip()
    if strip_bearer_prefix and _BEARER_PREFIX_RE.match(value):
        value = _BEARER_PREFIX_RE.sub("", value, count=1).strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        value = "".join(ch for ch in value if not ch.isspace() and ord(ch) >= 32)
    return value


# ---------------------------------------------------------------------------
# Secure secret storage (OS keyring primary, Windows DPAPI fallback)
# ---------------------------------------------------------------------------

def _get_keyring_module():
    """Returns the keyring module only if a real (non-fail/non-null) OS backend is active."""
    try:
        import keyring  # type: ignore

        backend = keyring.get_keyring()
        backend_id = f"{backend.__class__.__module__}.{backend.__class__.__qualname__}".lower()
        if ".fail." in backend_id or ".null." in backend_id or backend_id.endswith((".fail", ".null")):
            return None
        return keyring
    except Exception:
        return None


if os.name == "nt":
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _CRYPTPROTECT_UI_FORBIDDEN = 0x01
    _crypt32 = ctypes.windll.crypt32
    _kernel32 = ctypes.windll.kernel32

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL


def _dpapi_protect(plaintext: bytes) -> bytes:
    buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    in_blob = _DATA_BLOB(len(plaintext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "BodhiStudioSecrets",
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError("Windows DPAPI CryptProtectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes) -> bytes:
    buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    in_blob = _DATA_BLOB(len(ciphertext), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if out_blob.pbData:
            _kernel32.LocalFree(out_blob.pbData)


def _read_dpapi_secrets() -> dict[str, str]:
    if os.name != "nt" or not SECRETS_DPAPI_FILE.exists():
        return {}
    try:
        raw = _dpapi_unprotect(SECRETS_DPAPI_FILE.read_bytes())
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, dict):
            return {k: str(v) for k, v in data.items() if k in SECRET_KEYS and isinstance(v, str)}
    except Exception:
        pass
    return {}


def _write_dpapi_secrets(secrets_map: dict[str, str]) -> None:
    if os.name != "nt":
        raise RuntimeError("Windows DPAPI is only available on Windows.")
    filtered = {k: v for k, v in secrets_map.items() if k in SECRET_KEYS and v}
    if not filtered:
        if SECRETS_DPAPI_FILE.exists():
            try:
                SECRETS_DPAPI_FILE.unlink()
            except OSError:
                pass
        return
    payload = json.dumps(filtered, indent=2).encode("utf-8")
    _atomic_write_bytes(SECRETS_DPAPI_FILE, _dpapi_protect(payload))


def get_secret_storage_status() -> str:
    """Human-readable label describing the active encrypted credential backend."""
    if _get_keyring_module() is not None:
        return "OS Credential Vault (keyring)"
    if os.name == "nt":
        return f"Windows DPAPI ({SECRETS_DPAPI_FILE})"
    return "Unavailable (install 'keyring' with a system secret backend)"


def _load_secrets() -> dict[str, str]:
    loaded: dict[str, str] = {k: "" for k in SECRET_KEYS}
    kr = _get_keyring_module()
    if kr is not None:
        for key in SECRET_KEYS:
            try:
                val = kr.get_password(_KEYRING_SERVICE, key)
                if val:
                    loaded[key] = val
            except Exception:
                pass

    # Merge any existing DPAPI-stored secrets for keys not yet present in keyring
    if os.name == "nt" and any(not loaded[k] for k in SECRET_KEYS):
        dpapi_map = _read_dpapi_secrets()
        for key, val in dpapi_map.items():
            if not loaded[key] and val:
                loaded[key] = val
    return loaded


def _save_secrets(secrets_map: dict[str, str]) -> None:
    """
    Persists credentials into OS keyring (primary) or Windows DPAPI (fallback).
    Refuses to write plaintext secrets to disk if neither secure backend is available.
    """
    normalized = {k: str(secrets_map.get(k, "") or "") for k in SECRET_KEYS}
    has_any_secret = any(bool(v) for v in normalized.values())

    kr = _get_keyring_module()
    if kr is not None:
        for key, val in normalized.items():
            if val:
                kr.set_password(_KEYRING_SERVICE, key, val)
            else:
                try:
                    kr.delete_password(_KEYRING_SERVICE, key)
                except Exception:
                    pass
        # Clean up legacy DPAPI file once migrated cleanly into keyring
        if os.name == "nt" and SECRETS_DPAPI_FILE.exists():
            try:
                SECRETS_DPAPI_FILE.unlink()
            except OSError:
                pass
        return

    if os.name == "nt":
        _write_dpapi_secrets(normalized)
        return

    if has_any_secret:
        raise RuntimeError(
            "No encrypted credential backend is available. Install 'keyring' with a working "
            "OS secret service (e.g., macOS Keychain or Linux SecretService/libsecret) so API "
            "keys are not stored in plain text."
        )


# ---------------------------------------------------------------------------
# Public settings API
# ---------------------------------------------------------------------------

def load_settings() -> dict:
    """Loads non-secret preferences from settings.json and credentials from secure storage."""
    merged = DEFAULT_SETTINGS.copy()
    legacy_secrets: dict[str, str] = {}
    had_secret_keys_in_json = False

    if CONFIG_FILE.exists():
        try:
            saved = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                if saved.get("provider") == "Google Gemini API":
                    saved["provider"] = "Google Gemini / Vertex AI"

                for key in SECRET_KEYS:
                    if key in saved:
                        had_secret_keys_in_json = True
                        raw_val = str(saved.pop(key) or "")
                        if raw_val:
                            legacy_secrets[key] = raw_val

                merged.update(saved)
        except Exception:
            pass

    vault_secrets = _load_secrets()
    for key in SECRET_KEYS:
        merged[key] = vault_secrets.get(key) or legacy_secrets.get(key, "")

    # One-time automatic migration: move any legacy plaintext keys into vault and scrub JSON
    if had_secret_keys_in_json:
        try:
            if legacy_secrets:
                _save_secrets({k: merged[k] for k in SECRET_KEYS})
            non_secret = {k: v for k, v in merged.items() if k not in SECRET_KEYS}
            _atomic_write_bytes(CONFIG_FILE, json.dumps(non_secret, indent=2).encode("utf-8"))
        except Exception:
            # Leave legacy file intact if secure migration cannot run yet so keys are not silently lost
            pass

    return merged


def save_settings(settings: dict) -> None:
    """Persists credentials to OS vault/DPAPI and non-secret preferences atomically to settings.json."""
    merged = DEFAULT_SETTINGS.copy()
    merged.update(settings)

    secrets_map = {k: str(merged.get(k, "") or "") for k in SECRET_KEYS}
    existing_vault = _load_secrets()
    if secrets_map != existing_vault:
        _save_secrets(secrets_map)

    non_secret = {k: v for k, v in merged.items() if k not in SECRET_KEYS}
    _atomic_write_bytes(CONFIG_FILE, json.dumps(non_secret, indent=2).encode("utf-8"))


# ---------------------------------------------------------------------------
# Provider client builders
# ---------------------------------------------------------------------------

def _is_bedrock_https_url(url: str) -> bool:
    parsed = urlsplit(url)
    if (parsed.scheme or "").lower() != "https":
        return False
    host = (parsed.hostname or "").lower()
    if not host or "bedrock" not in host:
        return False
    return host.endswith(_BEDROCK_HOST_SUFFIXES)


def build_boto3_session(settings: dict) -> boto3.Session:
    """
    Creates a boto3.Session from the configured auth mode.
    Bearer tokens are attached per-session via botocore event hooks over HTTPS only —
    never written into process-wide os.environ.
    """
    region = (settings.get("aws_region") or "ap-southeast-2").strip() or "ap-southeast-2"
    if not _AWS_REGION_RE.match(region):
        raise ValueError(f"Invalid AWS region format: {region!r}.")

    mode = settings.get("auth_mode", "")

    if mode == "Bedrock API Key (Bearer Token)":
        token = _clean_secret_value(settings.get("aws_bearer_token", ""), strip_bearer_prefix=True)
        if not token:
            raise ValueError("Bedrock API Key is empty. Enter your ABSK... bearer token in Settings (Ctrl+,).")

        session = boto3.Session(region_name=region)

        def _force_unsigned(**_kwargs):
            return UNSIGNED

        def _inject_bearer(request, **_kwargs):
            if _is_bedrock_https_url(request.url):
                request.headers["Authorization"] = f"Bearer {token}"

        for svc in ("bedrock", "bedrock-runtime"):
            session.events.register(f"choose-signer.{svc}", _force_unsigned)
            session.events.register(f"before-send.{svc}", _inject_bearer)

        return session

    if mode == "Named AWS Profile":
        profile = (settings.get("aws_profile") or "default").strip() or "default"
        return boto3.Session(profile_name=profile, region_name=region)

    if mode == "Explicit Access Keys":
        ak = _clean_secret_value(settings.get("aws_access_key_id", ""))
        sk = _clean_secret_value(settings.get("aws_secret_access_key", ""))
        st = _clean_secret_value(settings.get("aws_session_token", "")) or None
        if not ak or not sk:
            raise ValueError("AWS Access Key ID or Secret Access Key is empty.")
        return boto3.Session(
            aws_access_key_id=ak,
            aws_secret_access_key=sk,
            aws_session_token=st,
            region_name=region,
        )

    return boto3.Session(region_name=region)


def build_gemini_client(settings: dict, timeout_ms: int = 300_000):
    """Creates a google-genai Client for either Gemini Developer API or Google Cloud Vertex AI."""
    try:
        from google import genai
        from google.genai import types
    except ImportError as exc:
        raise ImportError(
            "google-genai SDK is not installed. Run `pip install google-genai` in your environment."
        ) from exc

    http_opts = types.HttpOptions(timeout=timeout_ms)
    auth_mode = settings.get("gemini_auth_mode", "Gemini Developer API (API Key)")

    if auth_mode == "Google Cloud Vertex AI (Project + Location)":
        project = (settings.get("gcp_project_id") or "").strip()
        location = (settings.get("gcp_location") or "global").strip() or "global"
        if not project:
            raise ValueError("GCP Project ID is empty. Enter it in Settings (Ctrl+,).")
        return genai.Client(
            vertexai=True,
            project=project,
            location=location,
            http_options=http_opts,
        )

    api_key = _clean_secret_value(settings.get("gemini_api_key", ""))
    if not api_key:
        raise ValueError("Gemini API Key is empty. Enter it in Settings (Ctrl+,).")
    return genai.Client(api_key=api_key, http_options=http_opts)


def build_openai_compatible_client(settings: dict):
    """Creates an OpenAI client after enforcing HTTPS for non-loopback endpoints."""
    try:
        from openai import OpenAI
    except ImportError as exc:
        raise ImportError(
            "openai SDK is not installed. Run `pip install openai` in your environment."
        ) from exc

    base_url = validate_endpoint_url(settings.get("oai_base_url", ""), allow_local_http=True)
    raw_key = _clean_secret_value(settings.get("oai_api_key", ""), strip_bearer_prefix=True)

    is_local = is_loopback_hostname(urlsplit(base_url).hostname or "")
    if not raw_key and not is_local:
        raise ValueError(
            f"API Key is empty for '{base_url}'. Enter your key in Settings (Ctrl+,) and click 'Save Configuration'."
        )

    api_key = raw_key or "not-required"

    return OpenAI(
        base_url=base_url,
        api_key=api_key,
        timeout=300.0,
        max_retries=0,
    )
