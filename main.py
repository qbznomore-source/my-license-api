import os
from functools import lru_cache
from typing import TypedDict, cast

from fastapi import FastAPI, HTTPException
from supabase import Client, create_client
import uvicorn

app = FastAPI(title="License Verification API")


class LicenseRow(TypedDict):
    key: str
    is_active: bool
    hwid: str | None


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
def verify_license(key: str, hwid: str):
    try:
        supabase = get_supabase()
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    response = (
        supabase.table("licenses")
        .select("*")
        .eq("key", key)
        .limit(1)
        .execute()
    )

    if not response.data or not isinstance(response.data, list):
        raise HTTPException(status_code=404, detail="រកមិនឃើញ License នេះទេ!")

    raw_license_data = response.data[0]
    if not isinstance(raw_license_data, dict):
        raise HTTPException(status_code=500, detail="Invalid license data returned by database.")

    license_data = cast(LicenseRow, raw_license_data)

    if not license_data.get("is_active"):
        raise HTTPException(status_code=403, detail="License នេះត្រូវបានបិទ!")

    registered_hwid = license_data.get("hwid")

    if not registered_hwid:
        update_response = (
            supabase.table("licenses")
            .update({"hwid": hwid})
            .eq("key", key)
            .execute()
        )
        if not update_response.data:
            raise HTTPException(status_code=500, detail="មិនអាចចុះឈ្មោះ HWID បានទេ!")
        return {"status": "success", "message": "ចុះឈ្មោះម៉ាស៊ីនជោគជ័យ!"}

    if registered_hwid != hwid:
        raise HTTPException(
            status_code=403,
            detail="License នេះកំពុងប្រើលើម៉ាស៊ីនផ្សេង!",
        )

    return {"status": "success", "message": "ការផ្ទៀងផ្ទាត់ជោគជ័យ!"}


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
