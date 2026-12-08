import hashlib
import hmac
import json
import os
import time
from urllib.parse import parse_qsl

import httpx
from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
MAX_FILE_SIZE = 20 * 1024 * 1024  # 20 MB
MAX_INIT_DATA_AGE = 24 * 60 * 60  # 24 hours
TELEGRAM_API = "https://api.telegram.org"

app = FastAPI(title="Telegram Mini App Export Bridge", version="1.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Telegram signed initData is verified before sending.
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


def verify_telegram_init_data(init_data: str) -> int:
    if not BOT_TOKEN:
        raise HTTPException(status_code=500, detail="BOT_TOKEN_NOT_CONFIGURED")
    if not init_data:
        raise HTTPException(status_code=401, detail="TELEGRAM_INIT_DATA_REQUIRED")
    try:
        pairs = dict(parse_qsl(init_data, keep_blank_values=True))
        received_hash = pairs.pop("hash", "")
        if not received_hash:
            raise ValueError("Missing hash")
        check_string = "\n".join(f"{key}={value}" for key, value in sorted(pairs.items()))
        secret_key = hmac.new(b"WebAppData", BOT_TOKEN.encode("utf-8"), hashlib.sha256).digest()
        calculated_hash = hmac.new(secret_key, check_string.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calculated_hash, received_hash):
            raise ValueError("Invalid signature")
        auth_date = int(pairs.get("auth_date", "0"))
        now = int(time.time())
        if auth_date <= 0 or auth_date > now + 60 or now - auth_date > MAX_INIT_DATA_AGE:
            raise ValueError("Expired initData")
        user = json.loads(pairs.get("user", "{}"))
        user_id = int(user.get("id", 0))
        if user_id <= 0:
            raise ValueError("Missing Telegram user id")
        return user_id
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=401, detail="INVALID_OR_EXPIRED_TELEGRAM_INIT_DATA")


@app.get("/health")
async def health():
    return {"ok": True, "service": "telegram-export-bridge"}


async def telegram_send(method: str, field_name: str, filename: str, content: bytes, mime_type: str, user_id: int):
    url = f"{TELEGRAM_API}/bot{BOT_TOKEN}/{method}"
    try:
        async with httpx.AsyncClient(timeout=90) as client:
            response = await client.post(
                url,
                data={"chat_id": str(user_id), "caption": "تم إنشاء الملف من التطبيق المصغّر."},
                files={field_name: (filename, content, mime_type)},
            )
        try:
            result = response.json()
        except ValueError:
            result = {}
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="TELEGRAM_API_CONNECTION_FAILED")
    return response, result


@app.post("/send-export")
async def send_export(
    file: UploadFile = File(...),
    kind: str = Form(default="file"),
    telegram_init_data: str = Header(default="", alias="X-Telegram-Init-Data"),
):
    user_id = verify_telegram_init_data(telegram_init_data)
    filename = (file.filename or "export.bin").replace("\\", "_").replace("/", "_")[:120]
    extension = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    allowed = {"pdf": "application/pdf", "png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg"}
    if extension not in allowed:
        raise HTTPException(status_code=400, detail="ONLY_PDF_PNG_JPG_ALLOWED")
    content = await file.read(MAX_FILE_SIZE + 1)
    await file.close()
    if not content:
        raise HTTPException(status_code=400, detail="EMPTY_FILE")
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="FILE_TOO_LARGE_MAX_20MB")

    mime_type = allowed[extension]
    if extension == "pdf" and not content.startswith(b"%PDF"):
        raise HTTPException(status_code=400, detail="INVALID_PDF_FILE")
    if extension == "png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        raise HTTPException(status_code=400, detail="INVALID_PNG_FILE")
    if extension in {"jpg", "jpeg"} and not content.startswith(b"\xff\xd8\xff"):
        raise HTTPException(status_code=400, detail="INVALID_JPEG_FILE")

    # PDFs are sent as documents. Images are sent as Telegram photos when possible;
    # if Telegram rejects photo dimensions/size, safely fall back to a document.
    is_image = extension in {"png", "jpg", "jpeg"} and kind.lower() == "image"
    if is_image and len(content) <= 10 * 1024 * 1024:
        response, result = await telegram_send("sendPhoto", "photo", filename, content, mime_type, user_id)
        if response.status_code == 200 and result.get("ok"):
            return {"ok": True, "message": "PHOTO_SENT_TO_TELEGRAM", "kind": "image", "file_name": filename}
        response, result = await telegram_send("sendDocument", "document", filename, content, mime_type, user_id)
    else:
        response, result = await telegram_send("sendDocument", "document", filename, content, mime_type, user_id)

    if response.status_code != 200 or not result.get("ok"):
        description = result.get("description", "Telegram could not send the file")
        raise HTTPException(status_code=502, detail=str(description)[:250])
    return {"ok": True, "message": "FILE_SENT_TO_TELEGRAM", "kind": kind, "file_name": filename}
