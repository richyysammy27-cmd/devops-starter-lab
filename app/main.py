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
from pymongo import ASCENDING, MongoClient, ReturnDocument

app = Flask(__name__)

APP_ENV = os.getenv("APP_ENV", "development")
API_VERSION = os.getenv("API_VERSION", "1.0.0")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
DEFAULT_SECRET_KEY = "change-me-in-production-secret-key"
SECRET_KEY = os.getenv("SECRET_KEY", DEFAULT_SECRET_KEY)
TOKEN_TTL_SECONDS = int(os.getenv("ADMIN_TOKEN_TTL", "86400"))
MONGO_URI = os.getenv("MONGO_URI", "").strip()
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "lab_portal")
MONGO_RETRY_COOLDOWN_SECONDS = 10

if APP_ENV.lower() == "production" and (not SECRET_KEY or SECRET_KEY == DEFAULT_SECRET_KEY):
    raise RuntimeError("SECRET_KEY must be set to a strong custom value when APP_ENV=production")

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

_db = None
_visitors_col = None
_counters_col = None
_last_mongo_attempt = 0.0
_indexes_ensured = False
FALLBACK_VISITORS = []
_fallback_next_id = 1


def _get_mongo_handles():
    global _db, _visitors_col, _counters_col, _last_mongo_attempt, _indexes_ensured

    if _visitors_col is not None and _counters_col is not None:
        return _visitors_col, _counters_col

    if not MONGO_URI:
        return None, None

    now = time.monotonic()
    if _last_mongo_attempt and (now - _last_mongo_attempt) < MONGO_RETRY_COOLDOWN_SECONDS:
        return None, None

    _last_mongo_attempt = now
    try:
        client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2500)
        client.admin.command("ping")
        db = client[MONGO_DB_NAME]
        visitors = db["visitors"]
        counters = db["counters"]

        if not _indexes_ensured:
            visitors.create_index([("id", ASCENDING)], unique=True)
            _indexes_ensured = True

        _db = db
        _visitors_col = visitors
        _counters_col = counters
        return _visitors_col, _counters_col
    except Exception:
        _db = None
        _visitors_col = None
        _counters_col = None
        return None, None


def _next_visitor_id(counters_col, visitors_col) -> int:
    if counters_col is not None:
        doc = counters_col.find_one_and_update(
            {"_id": "visitor_id"},
            {"$inc": {"seq": 1}},
            upsert=True,
            return_document=ReturnDocument.AFTER,
        )
        return int(doc["seq"])

    last_doc = visitors_col.find_one(sort=[("id", -1)], projection={"id": 1, "_id": 0})
    return (int(last_doc["id"]) + 1) if last_doc and "id" in last_doc else 1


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
    visitors_col, _ = _get_mongo_handles()
    if visitors_col is not None:
        return list(visitors_col.find({}, {"_id": 0}).sort("id", 1))
    return FALLBACK_VISITORS


@app.get("/health")
def health():
    visitors_col, _ = _get_mongo_handles()
    return jsonify({"status": "healthy", "storage": "mongodb" if visitors_col is not None else "memory"}), 200


@app.get("/config")
def config():
    visitors_col, _ = _get_mongo_handles()
    return jsonify(
        {
            "environment": APP_ENV,
            "api_version": API_VERSION,
            "host": socket.gethostname(),
            "storage": "mongodb" if visitors_col is not None else "memory",
        }
    ), 200


@app.get("/status")
def status():
    visitors_col, _ = _get_mongo_handles()
    count = visitors_col.count_documents({}) if visitors_col is not None else len(FALLBACK_VISITORS)
    return jsonify(
        {
            "status": "online",
            "environment": APP_ENV,
            "api_version": API_VERSION,
            "host": socket.gethostname(),
            "storage": "mongodb" if visitors_col is not None else "memory",
            "visitors_count": count,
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
    global _fallback_next_id

    body = request.get_json(silent=True) or {}
    raw_name = body.get("name", "")
    name = " ".join(str(raw_name).strip().split())

    if not name:
        return jsonify({"error": "Name is required"}), 400
    if len(name) > 60:
        return jsonify({"error": "Name must be 60 characters or fewer"}), 400

    visitors_col, counters_col = _get_mongo_handles()
    if visitors_col is not None:
        next_id = _next_visitor_id(counters_col, visitors_col)
        entry = {
            "id": next_id,
            "name": name,
            "checked_in_at": datetime.now(timezone.utc).isoformat(),
        }
        visitors_col.insert_one(dict(entry))
        total = visitors_col.count_documents({})
        return jsonify({"visitor": entry, "count": total}), 201

    entry = {
        "id": _fallback_next_id,
        "name": name,
        "checked_in_at": datetime.now(timezone.utc).isoformat(),
    }
    _fallback_next_id += 1
    FALLBACK_VISITORS.append(entry)
    return jsonify({"visitor": entry, "count": len(FALLBACK_VISITORS)}), 201


@app.get("/visitors")
@require_admin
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
