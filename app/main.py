import base64
import hashlib
import hmac
import json
import os
import socket
import time
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, jsonify, request
from flask_cors import CORS
from pymongo import MongoClient

app = Flask(__name__)

APP_ENV = os.getenv("APP_ENV", "development")
API_VERSION = os.getenv("API_VERSION", "1.0.0")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
SECRET_KEY = os.getenv("SECRET_KEY", "change-me-in-production-secret-key")
TOKEN_TTL_SECONDS = int(os.getenv("ADMIN_TOKEN_TTL", "86400"))
MONGO_URI = os.getenv("MONGO_URI", "").strip()
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "lab_portal")

raw_origins = os.getenv("ALLOWED_ORIGINS", "*")
allowed_origins = (
    "*" if raw_origins.strip() == "*" else [o.strip() for o in raw_origins.split(",") if o.strip()]
)

CORS(
    app,
    resources={
        r"/*": {
            "origins": allowed_origins,
            "methods": ["GET", "POST", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization", "X-API-Key"],
        }
    },
)

visitors_col = None
_mongo_initialized = False
FALLBACK_VISITORS = []


def _get_visitors_collection():
    global visitors_col, _mongo_initialized
    if _mongo_initialized:
        return visitors_col
    _mongo_initialized = True
    if not MONGO_URI:
        return None
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
        visitors_col = client[MONGO_DB_NAME]["visitors"]
    except Exception:
        visitors_col = None
    return visitors_col


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("utf-8"))


def create_admin_token() -> str:
    payload = {
        "role": "admin",
        "exp": int(time.time()) + TOKEN_TTL_SECONDS,
    }
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signature = hmac.new(
        SECRET_KEY.encode("utf-8"),
        encoded_payload.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return f"{encoded_payload}.{_b64url_encode(signature)}"


def verify_admin_token(token: str) -> bool:
    if not token or "." not in token:
        return False
    try:
        encoded_payload, encoded_sig = token.split(".", 1)
        expected_sig = hmac.new(
            SECRET_KEY.encode("utf-8"),
            encoded_payload.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        actual_sig = _b64url_decode(encoded_sig)
        if not hmac.compare_digest(expected_sig, actual_sig):
            return False
        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
        return payload.get("role") == "admin" and int(payload.get("exp", 0)) > int(time.time())
    except Exception:
        return False


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        token = ""
        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1].strip()
        if not verify_admin_token(token):
            return jsonify({"error": "Unauthorized admin access"}), 401
        return fn(*args, **kwargs)

    return wrapper


def _list_visitors():
    col = _get_visitors_collection()
    if col is not None:
        return list(col.find({}, {"_id": 0}).sort("id", 1))
    return FALLBACK_VISITORS


@app.get("/health")
def health():
    col = _get_visitors_collection()
    return jsonify({"status": "healthy", "storage": "mongodb" if col is not None else "memory"}), 200


@app.get("/config")
def config():
    col = _get_visitors_collection()
    return jsonify(
        {
            "environment": APP_ENV,
            "api_version": API_VERSION,
            "host": socket.gethostname(),
            "storage": "mongodb" if col is not None else "memory",
        }
    ), 200


@app.get("/status")
def status():
    col = _get_visitors_collection()
    items = _list_visitors()
    return jsonify(
        {
            "status": "online",
            "environment": APP_ENV,
            "api_version": API_VERSION,
            "host": socket.gethostname(),
            "storage": "mongodb" if col is not None else "memory",
            "visitors_count": len(items),
        }
    ), 200


@app.post("/echo")
def echo():
    body = request.get_json(silent=True) or {}
    return jsonify(
        {
            "received": True,
            "tag": "lab",
            "payload": body,
        }
    ), 201


@app.post("/visitors")
def add_visitor():
    body = request.get_json(silent=True) or {}
    raw_name = body.get("name", "")
    name = " ".join(str(raw_name).strip().split())

    if not name:
        return jsonify({"error": "Name is required"}), 400
    if len(name) > 60:
        return jsonify({"error": "Name must be 60 characters or fewer"}), 400

    col = _get_visitors_collection()
    if col is not None:
        last_doc = col.find_one(sort=[("id", -1)], projection={"id": 1, "_id": 0})
        next_id = (last_doc["id"] + 1) if last_doc and "id" in last_doc else 1
        entry = {
            "id": next_id,
            "name": name,
            "checked_in_at": datetime.now(timezone.utc).isoformat(),
        }
        col.insert_one(dict(entry))
        total = col.count_documents({})
        return jsonify({"visitor": entry, "count": total}), 201

    entry = {
        "id": len(FALLBACK_VISITORS) + 1,
        "name": name,
        "checked_in_at": datetime.now(timezone.utc).isoformat(),
    }
    FALLBACK_VISITORS.append(entry)
    return jsonify({"visitor": entry, "count": len(FALLBACK_VISITORS)}), 201


@app.get("/visitors")
def get_visitors():
    items = _list_visitors()
    return jsonify({"visitors": items, "count": len(items)}), 200


@app.post("/admin/login")
def admin_login():
    if not ADMIN_PASSWORD:
        return jsonify({"error": "ADMIN_PASSWORD is not configured on server"}), 503

    body = request.get_json(silent=True) or {}
    password = str(body.get("password", ""))

    if not password or not hmac.compare_digest(password, ADMIN_PASSWORD):
        return jsonify({"error": "Invalid admin password"}), 401

    token = create_admin_token()
    return jsonify({"authenticated": True, "token": token, "expires_in": TOKEN_TTL_SECONDS}), 200


@app.get("/admin/verify")
@require_admin
def admin_verify():
    return jsonify({"authenticated": True}), 200


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
