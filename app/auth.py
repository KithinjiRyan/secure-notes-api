"""Registration, login and bearer-token auth (SR-1, SR-2, SR-5)."""

import sqlite3
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

from .db import get_db

bp = Blueprint("auth", __name__, url_prefix="/auth")

TOKEN_MAX_AGE = 3600  # seconds (SR-2)
MIN_PASSWORD_LEN = 12  # SR-1
MAX_USERNAME_LEN = 64  # SR-6
GENERIC_LOGIN_ERROR = "invalid username or password"  # SR-5: never reveal which part was wrong
# Compared against when the user doesn't exist, so timing doesn't reveal valid usernames.
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="auth-token")


def issue_token(user_id: int) -> str:
    return _serializer().dumps({"uid": user_id})


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify(error="authentication required"), 401
        try:
            data = _serializer().loads(header[7:], max_age=TOKEN_MAX_AGE)
        except (BadSignature, SignatureExpired):
            return jsonify(error="authentication required"), 401
        g.user_id = data["uid"]
        return view(*args, **kwargs)

    return wrapped


@bp.post("/register")
def register():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error="username and password are required"), 400
    if not 1 <= len(username) <= MAX_USERNAME_LEN:
        return jsonify(error=f"username must be 1-{MAX_USERNAME_LEN} characters"), 400
    if len(password) < MIN_PASSWORD_LEN:
        return jsonify(error=f"password must be at least {MIN_PASSWORD_LEN} characters"), 400
    try:
        get_db().execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (username, generate_password_hash(password)),
        )
        get_db().commit()
    except sqlite3.IntegrityError:
        return jsonify(error="username already taken"), 409
    return jsonify(status="created"), 201


@bp.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str):
        return jsonify(error=GENERIC_LOGIN_ERROR), 401
    row = get_db().execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()
    stored_hash = row["password_hash"] if row else _DUMMY_HASH
    if not check_password_hash(stored_hash, password) or row is None:
        return jsonify(error=GENERIC_LOGIN_ERROR), 401
    return jsonify(token=issue_token(row["id"]))
