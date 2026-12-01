import base64
import hashlib
import hmac
import json
import logging
import os
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from functools import wraps

import bcrypt
import certifi
from flask import Flask, jsonify, request
from flask_cors import CORS
from pymongo import MongoClient, ReturnDocument
from pymongo.errors import DuplicateKeyError, PyMongoError

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("leos_lab")

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Security & Environment Configuration
# ---------------------------------------------------------------------------
ENV = os.getenv("FLASK_ENV", os.getenv("ENV", "production")).lower()
SECRET_KEY = os.getenv("SECRET_KEY", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
MONGODB_URI = os.getenv("MONGODB_URI", "")
DB_NAME = os.getenv("MONGODB_DB", "lab_portal")
ALLOWED_ORIGINS = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "*").split(",")
    if origin.strip()
]

if ENV == "production" and (not SECRET_KEY or len(SECRET_KEY) < 24):
    raise RuntimeError(
        "CRITICAL: SECRET_KEY must be set (min 24 chars) in production."
    )
if not SECRET_KEY:
    SECRET_KEY = "dev-only-insecure-secret-key-change-me"

CORS(
    app,
    resources={r"/*": {"origins": ALLOWED_ORIGINS if ALLOWED_ORIGINS != ["*"] else "*"}},
    supports_credentials=False,
)

# ---------------------------------------------------------------------------
# MongoDB Connection with Retry & Index Setup
# ---------------------------------------------------------------------------
_mongo_client = None
_db = None


def get_db():
    global _mongo_client, _db
    if _db is not None:
        return _db
    if not MONGODB_URI:
        raise RuntimeError("MONGODB_URI environment variable is not configured.")

    last_err = None
    for attempt in range(1, 4):
        try:
            client = MongoClient(
                MONGODB_URI,
                tlsCAFile=certifi.where(),
                serverSelectionTimeoutMS=6000,
                connectTimeoutMS=6000,
                retryWrites=True,
            )
            client.admin.command("ping")
            db = client[DB_NAME]
            # Ensure atomic IDs & phone uniqueness on validated_users
            db.visitors.create_index("id", unique=True)
            db.validated_users.create_index("id", unique=True)
            db.validated_users.create_index("phone_normalized", unique=True)
            _mongo_client = client
            _db = db
            logger.info("Connected to MongoDB database '%s'.", DB_NAME)
            return _db
        except PyMongoError as exc:
            last_err = exc
            logger.warning("MongoDB connection attempt %d/3 failed: %s", attempt, exc)
            time.sleep(0.8 * attempt)

    raise RuntimeError(f"Unable to connect to MongoDB: {last_err}")


def get_next_sequence(db, sequence_name: str) -> int:
    doc = db.counters.find_one_and_update(
        {"_id": sequence_name},
        {"$inc": {"seq": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    return int(doc["seq"])


# ---------------------------------------------------------------------------
# Lightweight In-Memory Rate Limiter (Anti-Brute-Force / Flood)
# ---------------------------------------------------------------------------
_rate_buckets = defaultdict(list)


def check_rate_limit(bucket_key: str, max_requests: int = 10, window_sec: int = 60) -> bool:
    now = time.time()
    client_ip = (
        request.headers.get("X-Forwarded-For", request.remote_addr or "unknown")
        .split(",")[0]
        .strip()
    )
    key = f"{bucket_key}:{client_ip}"
    timestamps = [ts for ts in _rate_buckets[key] if now - ts < window_sec]
    if len(timestamps) >= max_requests:
        _rate_buckets[key] = timestamps
        return False
    timestamps.append(now)
    _rate_buckets[key] = timestamps
    return True


# ---------------------------------------------------------------------------
# Role-Separated HMAC Session Tokens (Prevents Privilege Escalation & IDOR)
# ---------------------------------------------------------------------------
def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


def issue_token(payload: dict, ttl_seconds: int = 86400 * 7) -> str:
    body = {
        **payload,
        "iat": int(time.time()),
        "exp": int(time.time()) + ttl_seconds,
    }
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    encoded = _b64url_encode(raw)
    sig = hmac.new(
        SECRET_KEY.encode("utf-8"),
        encoded.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{encoded}.{_b64url_encode(sig)}"


def verify_token(token: str, expected_role: str):
    if not token or "." not in token:
        return None
    try:
        encoded, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(
            SECRET_KEY.encode("utf-8"),
            encoded.encode("ascii"),
            hashlib.sha256,
        ).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        claims = json.loads(_b64url_decode(encoded).decode("utf-8"))
        if claims.get("role") != expected_role:
            return None
        if int(claims.get("exp", 0)) < int(time.time()):
            return None
        return claims
    except Exception:
        return None


def _extract_bearer_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    return ""


def require_admin(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_bearer_token()
        claims = verify_token(token, expected_role="admin")
        if not claims:
            return jsonify({"error": "Unauthorized admin access"}), 401
        request.admin_claims = claims
        return fn(*args, **kwargs)

    return wrapper


def require_user(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        token = _extract_bearer_token()
        claims = verify_token(token, expected_role="user")
        if not claims or "user_id" not in claims:
            return jsonify({"error": "Authentication required"}), 401
        request.user_claims = claims
        return fn(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Input Validation & Sanitization Helpers (NoSQL Injection / XSS Hygiene)
# ---------------------------------------------------------------------------
SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9 .'\-_]{1,60}$")
PHONE_CLEAN_RE = re.compile(r"[^0-9+]")


def sanitize_name(raw_name) -> str:
    if not isinstance(raw_name, str):
        return ""
    cleaned = " ".join(raw_name.strip().split())
    if not (1 <= len(cleaned) <= 60):
        return ""
    if not SAFE_NAME_RE.match(cleaned):
        return ""
    return cleaned


def normalize_phone(raw_phone) -> str:
    if not isinstance(raw_phone, str):
        return ""
    cleaned = PHONE_CLEAN_RE.sub("", raw_phone.strip())
    digits_only = cleaned.lstrip("+")
    if not (7 <= len(digits_only) <= 15):
        return ""
    return cleaned


def serialize_visitor(doc: dict) -> dict:
    return {
        "id": doc.get("id"),
        "name": doc.get("name"),
        "checked_in_at": doc.get("checked_in_at"),
    }


def serialize_validated_user(doc: dict) -> dict:
    # Strictly excludes password_hash and internal _id
    return {
        "id": doc.get("id"),
        "visitor_id": doc.get("visitor_id"),
        "name": doc.get("name"),
        "gender": doc.get("gender"),
        "phone": doc.get("phone"),
        "validated_at": doc.get("validated_at"),
    }


# ---------------------------------------------------------------------------
# Security Headers
# ---------------------------------------------------------------------------
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# ---------------------------------------------------------------------------
# Public & Health Endpoints
# ---------------------------------------------------------------------------
@app.route("/health", methods=["GET"])
def health():
    db_ok = False
    try:
        db = get_db()
        db.command("ping")
        db_ok = True
    except Exception:
        db_ok = False
    return jsonify(
        {
            "status": "ok" if db_ok else "degraded",
            "service": "leos-lab-api",
            "version": "1.0.0",
            "database": "connected" if db_ok else "unreachable",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    ), (200 if db_ok else 503)


@app.route("/echo", methods=["POST"])
def echo():
    if not check_rate_limit("echo", max_requests=30, window_sec=60):
        return jsonify({"error": "Too many requests. Please slow down."}), 429
    payload = request.get_json(silent=True)
    if payload is None or not isinstance(payload, dict):
        return jsonify({"error": "Valid JSON object body required"}), 400
    if len(json.dumps(payload)) > 4096:
        return jsonify({"error": "Payload exceeds 4KB limit"}), 413
    return jsonify(
        {
            "echo": payload,
            "received_at": datetime.now(timezone.utc).isoformat(),
        }
    ), 200


# ---------------------------------------------------------------------------
# Visitor Check-In & Validation Flow
# ---------------------------------------------------------------------------
@app.route("/visitors", methods=["POST"])
def create_visitor():
    if not check_rate_limit("checkin", max_requests=15, window_sec=60):
        return jsonify({"error": "Too many check-in attempts. Try again shortly."}), 429

    data = request.get_json(silent=True) or {}
    name = sanitize_name(data.get("name"))
    if not name:
        return jsonify(
            {"error": "Please enter a valid name (1-60 letters, numbers, spaces, or -')."}
        ), 400

    try:
        db = get_db()
        visitor_id = get_next_sequence(db, "visitors")
        now_iso = datetime.now(timezone.utc).isoformat()
        visitor_doc = {
            "id": visitor_id,
            "name": name,
            "checked_in_at": now_iso,
        }
        db.visitors.insert_one(visitor_doc)
        return jsonify(
            {
                "message": "Checked in",
                "visitor": serialize_visitor(visitor_doc),
            }
        ), 201
    except PyMongoError as exc:
        logger.error("Failed to create visitor: %s", exc)
        return jsonify({"error": "Database error during check-in"}), 500


@app.route("/visitors/validate", methods=["POST"])
def validate_visitor():
    if not check_rate_limit("validate", max_requests=10, window_sec=60):
        return jsonify({"error": "Too many attempts. Please wait a minute."}), 429

    data = request.get_json(silent=True) or {}
    name = sanitize_name(data.get("name"))
    gender = data.get("gender")
    phone = normalize_phone(data.get("phone"))
    password = data.get("password")
    visitor_id = data.get("visitor_id")

    if not name:
        return jsonify({"error": "Valid name is required."}), 400
    if gender not in ("Male", "Female"):
        return jsonify({"error": "Please select Male or Female."}), 400
    if not phone:
        return jsonify({"error": "Please enter a valid phone number (7-15 digits)."}), 400
    if not isinstance(password, str) or not (6 <= len(password) <= 128):
        return jsonify({"error": "Password must be between 6 and 128 characters."}), 400

    if visitor_id is not None and not isinstance(visitor_id, int):
        visitor_id = None

    try:
        db = get_db()
        existing = db.validated_users.find_one({"phone_normalized": phone})
        if existing:
            return jsonify(
                {"error": "An account with this phone number already exists. Please log in."}
            ), 409

        user_id = get_next_sequence(db, "validated_users")
        password_hash = bcrypt.hashpw(
            password.encode("utf-8"), bcrypt.gensalt(rounds=12)
        ).decode("utf-8")
        now_iso = datetime.now(timezone.utc).isoformat()

        user_doc = {
            "id": user_id,
            "visitor_id": visitor_id,
            "name": name,
            "gender": gender,
            "phone": phone,
            "phone_normalized": phone,
            "password_hash": password_hash,
            "validated_at": now_iso,
        }
        db.validated_users.insert_one(user_doc)

        token = issue_token(
            {"role": "user", "user_id": user_id, "name": name},
            ttl_seconds=86400 * 14,
        )
        return jsonify(
            {
                "message": "Check-in validated",
                "token": token,
                "user": serialize_validated_user(user_doc),
            }
        ), 201
    except DuplicateKeyError:
        return jsonify(
            {"error": "An account with this phone number already exists. Please log in."}
        ), 409
    except PyMongoError as exc:
        logger.error("Failed to validate user: %s", exc)
        return jsonify({"error": "Database error during validation"}), 500


@app.route("/users/login", methods=["POST"])
def user_login():
    if not check_rate_limit("user_login", max_requests=8, window_sec=60):
        return jsonify({"error": "Too many login attempts. Please wait a minute."}), 429

    data = request.get_json(silent=True) or {}
    password = data.get("password")
    user_id = data.get("user_id")
    phone = normalize_phone(data.get("phone", ""))
    name = sanitize_name(data.get("name", ""))

    if not isinstance(password, str) or not password:
        return jsonify({"error": "Invalid credentials"}), 401

    try:
        db = get_db()
        user_doc = None
        if isinstance(user_id, int):
            user_doc = db.validated_users.find_one({"id": user_id})
        elif phone:
            user_doc = db.validated_users.find_one({"phone_normalized": phone})
        elif name:
            # Case-insensitive exact match fallback if localStorage only stored name
            user_doc = db.validated_users.find_one(
                {"name": {"$regex": f"^{re.escape(name)}$", "$options": "i"}}
            )

        if not user_doc:
            # Constant-time dummy check to avoid timing side-channel
            bcrypt.checkpw(
                b"dummy-password",
                b"$2b$12$C6UzMDM.H6dfI/f/IKcEeO6E4q5o6o5o6o5o6o5o6o5o6o5o6o5o6",
            )
            return jsonify({"error": "Invalid credentials"}), 401

        stored_hash = user_doc.get("password_hash", "").encode("utf-8")
        if not stored_hash or not bcrypt.checkpw(password.encode("utf-8"), stored_hash):
            return jsonify({"error": "Invalid credentials"}), 401

        token = issue_token(
            {
                "role": "user",
                "user_id": int(user_doc["id"]),
                "name": user_doc["name"],
            },
            ttl_seconds=86400 * 14,
        )
        return jsonify(
            {
                "message": "Login successful",
                "token": token,
                "user": serialize_validated_user(user_doc),
            }
        ), 200
    except PyMongoError as exc:
        logger.error("User login DB error: %s", exc)
        return jsonify({"error": "Service temporarily unavailable"}), 500


@app.route("/users/me", methods=["GET"])
@require_user
def get_current_user():
    # IDOR-safe: user_id is read strictly from the HMAC-verified token, never query/URL params
    user_id = int(request.user_claims["user_id"])
    try:
        db = get_db()
        user_doc = db.validated_users.find_one({"id": user_id})
        if not user_doc:
            return jsonify({"error": "Account not found"}), 404
        return jsonify({"user": serialize_validated_user(user_doc)}), 200
    except PyMongoError as exc:
        logger.error("Failed to fetch current user: %s", exc)
        return jsonify({"error": "Database error"}), 500


# ---------------------------------------------------------------------------
# Admin Authentication & Protected Endpoints
# ---------------------------------------------------------------------------
@app.route("/admin/login", methods=["POST"])
def admin_login():
    if not check_rate_limit("admin_login", max_requests=6, window_sec=60):
        return jsonify({"error": "Too many admin login attempts. Wait 60 seconds."}), 429

    if not ADMIN_PASSWORD:
        return jsonify({"error": "Admin authentication is not configured."}), 503

    data = request.get_json(silent=True) or {}
    provided = data.get("password")
    if not isinstance(provided, str) or not hmac.compare_digest(
        provided.encode("utf-8"), ADMIN_PASSWORD.encode("utf-8")
    ):
        return jsonify({"error": "Invalid credentials"}), 401

    token = issue_token({"role": "admin"}, ttl_seconds=86400)
    return jsonify({"token": token, "role": "admin"}), 200


@app.route("/visitors", methods=["GET"])
@require_admin
def list_visitors():
    try:
        db = get_db()
        docs = list(db.visitors.find({}, {"_id": 0}).sort("id", -1).limit(250))
        return jsonify(
            {
                "count": len(docs),
                "visitors": [serialize_visitor(d) for d in docs],
            }
        ), 200
    except PyMongoError as exc:
        logger.error("Failed to list visitors: %s", exc)
        return jsonify({"error": "Database error"}), 500


@app.route("/validated-users", methods=["GET"])
@require_admin
def list_validated_users():
    try:
        db = get_db()
        docs = list(
            db.validated_users.find({}, {"_id": 0, "password_hash": 0})
            .sort("id", -1)
            .limit(250)
        )
        return jsonify(
            {
                "count": len(docs),
                "validated_users": [serialize_validated_user(d) for d in docs],
            }
        ), 200
    except PyMongoError as exc:
        logger.error("Failed to list validated users: %s", exc)
        return jsonify({"error": "Database error"}), 500


if __name__ == "__main__":
    port = int(os.getenv("PORT", "8080"))
    app.run(host="0.0.0.0", port=port, debug=(ENV != "production"))
