"""Secure Notes API: a small Flask service used to demonstrate a secure SDLC."""

import os
import secrets

from flask import Flask, jsonify


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        # Never hard-code secrets: read from the environment, fall back to a
        # random per-process key so a missing value can never be guessed.
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "notes.db"),
        MAX_CONTENT_LENGTH=16 * 1024,  # reject oversized request bodies (DoS)
    )
    if test_config:
        app.config.update(test_config)
    os.makedirs(app.instance_path, exist_ok=True)

    from . import auth, db, notes

    db.init_app(app)
    app.register_blueprint(auth.bp)
    app.register_blueprint(notes.bp)

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(413)
    @app.errorhandler(500)
    def json_error(err):
        # SR: never leak stack traces or internals to the client (T8)
        code = getattr(err, "code", 500)
        return jsonify(error=getattr(err, "name", "Internal Server Error")), code

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    return app
