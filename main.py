import os
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Any, NotRequired, TypedDict, cast

from fastapi import FastAPI, HTTPException, Request
from supabase import Client, create_client
import uvicorn

app = FastAPI(title="License Verification API")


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


def _env_flag(name: str, default: bool = True) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() not in {"0", "false", "no", "off"}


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


def _format_lockout_detail(wait_time: datetime, now: datetime) -> str:
    remaining = wait_time - now
    total_seconds = max(int(remaining.total_seconds()), 0)
    hours = total_seconds // 3600
    minutes = (total_seconds % 3600) // 60
    return (
        f"អ្នកវាយខុស ៥ដងហើយ! ម៉ាស៊ីនត្រូវបាន Block។ "
        f"សូមរង់ចាំ {hours}ម៉ោង {minutes}នាទី ទៀត។"
    )


def _get_login_attempt(
    supabase: Client,
    *,
    hwid: str,
) -> LoginAttemptRow | None:
    response = (
        supabase.table("login_attempts")
        .select("*")
        .eq("hwid", hwid)
        .maybe_single()
        .execute()
    )
    if response is None or not isinstance(response.data, dict):
        return None
    return cast(LoginAttemptRow, response.data)


def _clear_login_attempts(supabase: Client, *, hwid: str) -> None:
    try:
        supabase.table("login_attempts").delete().eq("hwid", hwid).execute()
    except Exception:
        return


def _record_failed_login_attempt(
    supabase: Client,
    *,
    hwid: str,
    now: datetime,
    current_attempt: LoginAttemptRow | None,
) -> int:
    if current_attempt is not None:
        new_count = current_attempt["attempts"] + 1
        (
            supabase.table("login_attempts")
            .update(
                {
                    "attempts": new_count,
                    "last_attempt": now.isoformat(),
                }
            )
            .eq("hwid", hwid)
            .execute()
        )
        return new_count

    (
        supabase.table("login_attempts")
        .insert(
            {
                "hwid": hwid,
                "attempts": 1,
                "last_attempt": now.isoformat(),
            }
        )
        .execute()
    )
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


def _build_success_payload(
    message: str,
    *,
    version_info: VersionInfo,
    expires_at: datetime | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "status": "success",
        "message": message,
        "latest_version": version_info["latest_version"],
        "minimum_supported_version": version_info["minimum_supported_version"],
        "update_required": version_info["update_required"],
    }
    if expires_at is not None:
        payload["expires_at"] = expires_at.isoformat()
    return payload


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

    table_name = os.getenv("LICENSE_LOG_TABLE", "license_logs")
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
        # Logging should not block license verification.
        return


def _raise_with_log(
    supabase: Client,
    *,
    key: str,
    hwid: str,
    status: str,
    detail: str,
    status_code: int,
    app_version: str | None,
    client_ip: str | None,
) -> None:
    _log_license_event(
        supabase,
        key=key,
        hwid=hwid,
        status=status,
        message=detail,
        app_version=app_version,
        client_ip=client_ip,
    )
    raise HTTPException(status_code=status_code, detail=detail)


@lru_cache
def get_supabase() -> Client:
    return create_client(
        _get_required_env("SUPABASE_URL"),
        _get_supabase_key(),
    )


@app.get("/")
def health_check():
    return {"status": "ok", "message": "License API is running."}


@app.get("/verify")
def verify_license(key: str, hwid: str, request: Request, app_version: str | None = None):
    try:
        supabase = get_supabase()
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    client_ip = request.client.host if request.client is not None else None
    version_info = _get_version_info(app_version)

    if _is_version_older(app_version, version_info["minimum_supported_version"]):
        detail = "Version នេះចាស់ពេកហើយ។ សូម Update កម្មវិធីទៅ Version ថ្មីជាងនេះ។"
        _raise_with_log(
            supabase,
            key=key,
            hwid=hwid,
            status="upgrade_blocked",
            detail=detail,
            status_code=426,
            app_version=app_version,
            client_ip=client_ip,
        )

    attempt_data = _get_login_attempt(supabase, hwid=hwid)
    if attempt_data is not None:
        try:
            last_attempt = _parse_expiry_date(attempt_data["last_attempt"])
        except ValueError:
            _clear_login_attempts(supabase, hwid=hwid)
            last_attempt = None

        if last_attempt is not None and attempt_data["attempts"] >= 5:
            wait_time = last_attempt + timedelta(hours=24)
            if now < wait_time:
                _raise_with_log(
                    supabase,
                    key=key,
                    hwid=hwid,
                    status="hwid_locked",
                    detail=_format_lockout_detail(wait_time, now),
                    status_code=403,
                    app_version=app_version,
                    client_ip=client_ip,
                )
            _clear_login_attempts(supabase, hwid=hwid)
            attempt_data = None

    license_response = (
        supabase.table("licenses")
        .select("*")
        .eq("key", key)
        .limit(1)
        .execute()
    )

    if not license_response.data or not isinstance(license_response.data, list):
        attempt_count = _record_failed_login_attempt(
            supabase,
            hwid=hwid,
            now=now,
            current_attempt=attempt_data,
        )
        if attempt_count >= 5:
            wait_time = now + timedelta(hours=24)
            _raise_with_log(
                supabase,
                key=key,
                hwid=hwid,
                status="hwid_locked",
                detail=_format_lockout_detail(wait_time, now),
                status_code=403,
                app_version=app_version,
                client_ip=client_ip,
            )
        _raise_with_log(
            supabase,
            key=key,
            hwid=hwid,
            status="not_found",
            detail="License មិនត្រឹមត្រូវ! សូមពិនិត្យម្តងទៀត។",
            status_code=404,
            app_version=app_version,
            client_ip=client_ip,
        )

    _clear_login_attempts(supabase, hwid=hwid)

    raw_license_data = license_response.data[0]
    if not isinstance(raw_license_data, dict):
        _raise_with_log(
            supabase,
            key=key,
            hwid=hwid,
            status="invalid_row",
            detail="Invalid license data returned by database.",
            status_code=500,
            app_version=app_version,
            client_ip=client_ip,
        )

    license_data = cast(LicenseRow, raw_license_data)

    if not license_data["is_active"]:
        _raise_with_log(
            supabase,
            key=key,
            hwid=hwid,
            status="inactive",
            detail="License នេះត្រូវបានបិទ!",
            status_code=403,
            app_version=app_version,
            client_ip=client_ip,
        )

    expires_at: datetime | None = None
    try:
        expires_at = _parse_expiry_date(license_data.get("expiry_date"))
    except ValueError:
        _raise_with_log(
            supabase,
            key=key,
            hwid=hwid,
            status="invalid_expiry",
            detail="Invalid expiry_date value in database.",
            status_code=500,
            app_version=app_version,
            client_ip=client_ip,
        )

    if expires_at is not None and expires_at <= datetime.now(timezone.utc):
        _raise_with_log(
            supabase,
            key=key,
            hwid=hwid,
            status="expired",
            detail="License នេះផុតកំណត់ហើយ!",
            status_code=403,
            app_version=app_version,
            client_ip=client_ip,
        )

    registered_hwid = license_data["hwid"]

    if not registered_hwid:
        update_response = (
            supabase.table("licenses")
            .update({"hwid": hwid})
            .eq("key", key)
            .execute()
        )
        if not update_response.data:
            _raise_with_log(
                supabase,
                key=key,
                hwid=hwid,
                status="hwid_register_failed",
                detail="មិនអាចចុះឈ្មោះ HWID បានទេ!",
                status_code=500,
                app_version=app_version,
                client_ip=client_ip,
            )

        message = "ចុះឈ្មោះម៉ាស៊ីនជោគជ័យ!"
        _log_license_event(
            supabase,
            key=key,
            hwid=hwid,
            status="registered",
            message=message,
            app_version=app_version,
            client_ip=client_ip,
        )
        return _build_success_payload(
            message,
            version_info=version_info,
            expires_at=expires_at,
        )

    if registered_hwid != hwid:
        _raise_with_log(
            supabase,
            key=key,
            hwid=hwid,
            status="hwid_mismatch",
            detail="License នេះកំពុងប្រើលើម៉ាស៊ីនផ្សេង!",
            status_code=403,
            app_version=app_version,
            client_ip=client_ip,
        )

    message = "ការផ្ទៀងផ្ទាត់ជោគជ័យ!"
    _log_license_event(
        supabase,
        key=key,
        hwid=hwid,
        status="verified",
        message=message,
        app_version=app_version,
        client_ip=client_ip,
    )
    return _build_success_payload(
        message,
        version_info=version_info,
        expires_at=expires_at,
    )


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
