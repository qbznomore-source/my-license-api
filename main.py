import base64
import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any, NotRequired, TypedDict, cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from postgrest import APIError
from supabase import Client, create_client
import uvicorn

app = FastAPI(title="License Verification API")
_NONCE_MIN_LENGTH = 24
DEFAULT_LICENSE_TABLE = "licenses"
DEFAULT_LOGIN_ATTEMPTS_TABLE = "login_attempts"
DEFAULT_LICENSE_LOG_TABLE = "license_logs"
SCHEMA_SQL_FILENAME = "supabase_schema.sql"


class LicenseRow(TypedDict):
    key: str
    is_active: bool
    hwid: str | None
    expiry_date: NotRequired[str | None]


class VersionInfo(TypedDict):
    latest_version: str | None
    minimum_supported_version: str | None
    update_required: bool


class LoginAttemptRow(TypedDict):
    hwid: str
    attempts: int
    last_attempt: str


class SignedLicensePayload(TypedDict, total=False):
    status: str
    status_code: int
    message: str
    latest_version: str | None
    minimum_supported_version: str | None
    update_required: bool
    expires_at: str
    issued_at: str
    nonce: str
    hwid_sha256: str
    license_key_sha256: str


def _get_required_env(name: str) -> str:
    value = os.getenv(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def _get_supabase_key() -> str:
    value = os.getenv("SUPABASE_KEY") or os.getenv("SUPABASE_ANON_KEY")
    if not value:
        raise RuntimeError(
            "Missing required environment variable: SUPABASE_KEY or SUPABASE_ANON_KEY"
        )
    return value


def _decode_base64_key_material(value: str, *, name: str) -> bytes:
    normalized = value.strip()
    if not normalized:
        raise RuntimeError(f"Missing required environment variable: {name}")

    padding = "=" * (-len(normalized) % 4)
    try:
        return base64.urlsafe_b64decode(normalized + padding)
    except Exception as exc:
        raise RuntimeError(f"Environment variable {name} is not valid base64.") from exc


@lru_cache
def get_license_signing_private_key() -> Ed25519PrivateKey:
    raw_key = _decode_base64_key_material(
        _get_required_env("LICENSE_SIGNING_PRIVATE_KEY"),
        name="LICENSE_SIGNING_PRIVATE_KEY",
    )
    if len(raw_key) != 32:
        raise RuntimeError("LICENSE_SIGNING_PRIVATE_KEY must decode to exactly 32 bytes.")
    return Ed25519PrivateKey.from_private_bytes(raw_key)


def _env_flag(name: str, default: bool = True) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off"}


def _get_table_name(env_name: str, default: str) -> str:
    value = os.getenv(env_name, "").strip()
    return value or default


def _get_license_table_name() -> str:
    return _get_table_name("LICENSE_TABLE", DEFAULT_LICENSE_TABLE)


def _get_login_attempts_table_name() -> str:
    return _get_table_name("LOGIN_ATTEMPTS_TABLE", DEFAULT_LOGIN_ATTEMPTS_TABLE)


def _get_license_log_table_name() -> str:
    return _get_table_name("LICENSE_LOG_TABLE", DEFAULT_LICENSE_LOG_TABLE)


def _is_missing_table_error(exc: Exception) -> bool:
    return isinstance(exc, APIError) and exc.code == "PGRST205"


def _build_missing_table_detail(table_name: str, *, env_name: str | None = None) -> str:
    detail = (
        f"Supabase table 'public.{table_name}' was not found. "
        f"Create it by running '{SCHEMA_SQL_FILENAME}' in the Supabase SQL Editor."
    )
    if env_name:
        detail += f" If your table uses a different name, set {env_name}."
    return detail


def _parse_expiry_date(value: str | None) -> datetime | None:
    if not value:
        return None

    normalized = value.strip()
    if not normalized:
        return None

    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"

    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _canonicalize_signed_payload(payload: SignedLicensePayload) -> bytes:
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def _hash_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _is_valid_hwid(hwid: str) -> bool:
    cleaned = hwid.strip().lower()
    return len(cleaned) == 64 and all(ch in "0123456789abcdef" for ch in cleaned)


def _format_lockout_detail(wait_time: datetime, now: datetime) -> str:
    remaining = wait_time - now
    total_seconds = max(int(remaining.total_seconds()), 0)
    hours = total_seconds // 3600
    minutes = (total_seconds % 3600) // 60
    return (
        f"You entered the wrong license 5 times. This device is blocked. "
        f"Please wait {hours} hour(s) and {minutes} minute(s)."
    )


def _get_login_attempt(
    supabase: Client,
    *,
    hwid: str,
) -> LoginAttemptRow | None:
    try:
        response = (
            supabase.table(_get_login_attempts_table_name())
            .select("*")
            .eq("hwid", hwid)
            .maybe_single()
            .execute()
        )
    except Exception:
        return None
    if response is None or not isinstance(response.data, dict):
        return None
    return cast(LoginAttemptRow, response.data)


def _clear_login_attempts(supabase: Client, *, hwid: str) -> None:
    try:
        supabase.table(_get_login_attempts_table_name()).delete().eq("hwid", hwid).execute()
    except Exception:
        return


def _record_failed_login_attempt(
    supabase: Client,
    *,
    hwid: str,
    now: datetime,
    current_attempt: LoginAttemptRow | None,
) -> int:
    attempts_table_name = _get_login_attempts_table_name()
    if current_attempt is not None:
        new_count = current_attempt["attempts"] + 1
        try:
            (
                supabase.table(attempts_table_name)
                .update(
                    {
                        "attempts": new_count,
                        "last_attempt": now.isoformat(),
                    }
                )
                .eq("hwid", hwid)
                .execute()
            )
        except Exception:
            return new_count
        return new_count

    try:
        (
            supabase.table(attempts_table_name)
            .insert(
                {
                    "hwid": hwid,
                    "attempts": 1,
                    "last_attempt": now.isoformat(),
                }
            )
            .execute()
        )
    except Exception:
        return 1
    return 1


def _normalize_version(value: str | None) -> tuple[int, ...] | None:
    if not value:
        return None

    cleaned = value.strip()
    if not cleaned:
        return None

    parts: list[int] = []
    for part in cleaned.split("."):
        digits = "".join(ch for ch in part if ch.isdigit())
        if not digits:
            parts.append(0)
            continue
        parts.append(int(digits))
    return tuple(parts)


def _is_version_older(current_version: str | None, target_version: str | None) -> bool:
    current = _normalize_version(current_version)
    target = _normalize_version(target_version)
    if current is None or target is None:
        return False

    max_len = max(len(current), len(target))
    padded_current = current + (0,) * (max_len - len(current))
    padded_target = target + (0,) * (max_len - len(target))
    return padded_current < padded_target


def _get_version_info(app_version: str | None) -> VersionInfo:
    latest_version = os.getenv("LATEST_APP_VERSION")
    minimum_supported_version = os.getenv("MIN_SUPPORTED_VERSION")
    return {
        "latest_version": latest_version,
        "minimum_supported_version": minimum_supported_version,
        "update_required": _is_version_older(app_version, latest_version),
    }


def _build_signed_payload(
    *,
    key: str,
    hwid: str,
    nonce: str,
    status: str,
    status_code: int,
    message: str,
    version_info: VersionInfo,
    expires_at: datetime | None = None,
) -> SignedLicensePayload:
    payload: SignedLicensePayload = {
        "status": status,
        "status_code": status_code,
        "message": message,
        "latest_version": version_info["latest_version"],
        "minimum_supported_version": version_info["minimum_supported_version"],
        "update_required": version_info["update_required"],
        "issued_at": datetime.now(timezone.utc).isoformat(),
        "nonce": nonce,
        "hwid_sha256": _hash_text(hwid),
        "license_key_sha256": _hash_text(key),
    }
    if expires_at is not None:
        payload["expires_at"] = expires_at.isoformat()
    return payload


def _signed_json_response(
    *,
    key: str,
    hwid: str,
    nonce: str,
    status: str,
    status_code: int,
    message: str,
    version_info: VersionInfo,
    expires_at: datetime | None = None,
) -> JSONResponse:
    payload = _build_signed_payload(
        key=key,
        hwid=hwid,
        nonce=nonce,
        status=status,
        status_code=status_code,
        message=message,
        version_info=version_info,
        expires_at=expires_at,
    )
    signature = base64.b64encode(
        get_license_signing_private_key().sign(_canonicalize_signed_payload(payload))
    ).decode("ascii")
    return JSONResponse(
        status_code=status_code,
        content={
            "payload": payload,
            "signature": signature,
        },
    )


def _log_license_event(
    supabase: Client,
    *,
    key: str,
    hwid: str,
    status: str,
    message: str,
    app_version: str | None,
    client_ip: str | None,
) -> None:
    if not _env_flag("LICENSE_ACTIVITY_LOGGING", default=True):
        return

    table_name = _get_license_log_table_name()
    payload = {
        "license_key": key,
        "hwid": hwid,
        "status": status,
        "message": message,
        "app_version": app_version,
        "client_ip": client_ip,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }

    try:
        supabase.table(table_name).insert(payload).execute()
    except Exception:
        return


def _respond_with_log(
    supabase: Client,
    *,
    key: str,
    hwid: str,
    nonce: str,
    status: str,
    detail: str,
    status_code: int,
    app_version: str | None,
    client_ip: str | None,
    version_info: VersionInfo,
    expires_at: datetime | None = None,
) -> JSONResponse:
    _log_license_event(
        supabase,
        key=key,
        hwid=hwid,
        status=status,
        message=detail,
        app_version=app_version,
        client_ip=client_ip,
    )
    return _signed_json_response(
        key=key,
        hwid=hwid,
        nonce=nonce,
        status=status,
        status_code=status_code,
        message=detail,
        version_info=version_info,
        expires_at=expires_at,
    )


@lru_cache
def get_supabase() -> Client:
    return create_client(
        _get_required_env("SUPABASE_URL"),
        _get_supabase_key(),
    )


@app.get("/")
def health_check() -> dict[str, str]:
    return {"status": "ok", "message": "License API is running."}


@app.get("/verify")
def verify_license(
    key: str,
    hwid: str,
    request: Request,
    app_version: str | None = None,
    nonce: str | None = None,
) -> JSONResponse:
    try:
        supabase = get_supabase()
        get_license_signing_private_key()
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    client_ip = request.client.host if request.client is not None else None
    version_info = _get_version_info(app_version)
    license_table_name = _get_license_table_name()
    clean_key = key.strip()
    clean_hwid = hwid.strip()
    clean_nonce = nonce.strip() if isinstance(nonce, str) else ""

    if not clean_key:
        return _respond_with_log(
            supabase,
            key="(empty)",
            hwid=clean_hwid or "(empty)",
            nonce=clean_nonce,
            status="invalid_request",
            detail="License key is required.",
            status_code=400,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    if len(clean_nonce) < _NONCE_MIN_LENGTH:
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid or "(empty)",
            nonce=clean_nonce,
            status="invalid_request",
            detail="Request nonce is missing or invalid.",
            status_code=400,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    if not _is_valid_hwid(clean_hwid):
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid or "(empty)",
            nonce=clean_nonce,
            status="invalid_hwid",
            detail="Invalid device fingerprint. Please restart the app and try again.",
            status_code=400,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    if _is_version_older(app_version, version_info["minimum_supported_version"]):
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="upgrade_blocked",
            detail="This app version is too old. Please update before continuing.",
            status_code=426,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    attempt_data = _get_login_attempt(supabase, hwid=clean_hwid)
    if attempt_data is not None:
        try:
            last_attempt = _parse_expiry_date(attempt_data["last_attempt"])
        except ValueError:
            _clear_login_attempts(supabase, hwid=clean_hwid)
            last_attempt = None

        if last_attempt is not None and attempt_data["attempts"] >= 5:
            wait_time = last_attempt + timedelta(hours=24)
            if now < wait_time:
                return _respond_with_log(
                    supabase,
                    key=clean_key,
                    hwid=clean_hwid,
                    nonce=clean_nonce,
                    status="hwid_locked",
                    detail=_format_lockout_detail(wait_time, now),
                    status_code=403,
                    app_version=app_version,
                    client_ip=client_ip,
                    version_info=version_info,
                )
            _clear_login_attempts(supabase, hwid=clean_hwid)
            attempt_data = None

    try:
        license_response = (
            supabase.table(license_table_name)
            .select("*")
            .eq("key", clean_key)
            .limit(1)
            .execute()
        )
    except Exception as exc:
        detail = "Could not read license data from the database."
        if _is_missing_table_error(exc):
            detail = _build_missing_table_detail(license_table_name, env_name="LICENSE_TABLE")
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="server_config_error",
            detail=detail,
            status_code=500,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    if not license_response.data or not isinstance(license_response.data, list):
        attempt_count = _record_failed_login_attempt(
            supabase,
            hwid=clean_hwid,
            now=now,
            current_attempt=attempt_data,
        )
        if attempt_count >= 5:
            wait_time = now + timedelta(hours=24)
            return _respond_with_log(
                supabase,
                key=clean_key,
                hwid=clean_hwid,
                nonce=clean_nonce,
                status="hwid_locked",
                detail=_format_lockout_detail(wait_time, now),
                status_code=403,
                app_version=app_version,
                client_ip=client_ip,
                version_info=version_info,
            )
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="not_found",
            detail="License key was not found.",
            status_code=404,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    _clear_login_attempts(supabase, hwid=clean_hwid)

    raw_license_data = license_response.data[0]
    if not isinstance(raw_license_data, dict):
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="invalid_row",
            detail="Invalid license data returned by database.",
            status_code=500,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    license_data = cast(LicenseRow, raw_license_data)
    if not license_data["is_active"]:
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="inactive",
            detail="This license is inactive.",
            status_code=403,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    expires_at: datetime | None = None
    try:
        expires_at = _parse_expiry_date(license_data.get("expiry_date"))
    except ValueError:
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="invalid_expiry",
            detail="Invalid expiry_date value in database.",
            status_code=500,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    if expires_at is not None and expires_at <= now:
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="expired",
            detail="This license has expired.",
            status_code=403,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    registered_hwid = (license_data["hwid"] or "").strip()
    if not registered_hwid:
        try:
            update_response = (
                supabase.table(license_table_name)
                .update({"hwid": clean_hwid})
                .eq("key", clean_key)
                .execute()
            )
        except Exception as exc:
            detail = "Could not update the license in the database."
            if _is_missing_table_error(exc):
                detail = _build_missing_table_detail(license_table_name, env_name="LICENSE_TABLE")
            return _respond_with_log(
                supabase,
                key=clean_key,
                hwid=clean_hwid,
                nonce=clean_nonce,
                status="server_config_error",
                detail=detail,
                status_code=500,
                app_version=app_version,
                client_ip=client_ip,
                version_info=version_info,
            )
        if not update_response.data:
            return _respond_with_log(
                supabase,
                key=clean_key,
                hwid=clean_hwid,
                nonce=clean_nonce,
                status="hwid_register_failed",
                detail="Could not register this device for the license.",
                status_code=500,
                app_version=app_version,
                client_ip=client_ip,
                version_info=version_info,
            )

        message = "Machine registered successfully."
        _log_license_event(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            status="registered",
            message=message,
            app_version=app_version,
            client_ip=client_ip,
        )
        return _signed_json_response(
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="registered",
            status_code=200,
            message=message,
            version_info=version_info,
            expires_at=expires_at,
        )

    if registered_hwid != clean_hwid:
        return _respond_with_log(
            supabase,
            key=clean_key,
            hwid=clean_hwid,
            nonce=clean_nonce,
            status="hwid_mismatch",
            detail="This license is already bound to another device.",
            status_code=403,
            app_version=app_version,
            client_ip=client_ip,
            version_info=version_info,
        )

    message = "License verified successfully."
    _log_license_event(
        supabase,
        key=clean_key,
        hwid=clean_hwid,
        status="verified",
        message=message,
        app_version=app_version,
        client_ip=client_ip,
    )
    return _signed_json_response(
        key=clean_key,
        hwid=clean_hwid,
        nonce=clean_nonce,
        status="verified",
        status_code=200,
        message=message,
        version_info=version_info,
        expires_at=expires_at,
    )


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
