"""Notes CRUD. SR-4: every note must be scoped to the authenticated owner."""

from flask import Blueprint, g, jsonify, request

from .auth import login_required
from .db import get_db

bp = Blueprint("notes", __name__, url_prefix="/notes")

MAX_TITLE_LEN = 200  # SR-6
MAX_BODY_LEN = 10_000


def _validate_note(data: dict):
    """Return (title, body, None) if valid, else (None, None, error message)."""
    title, body = data.get("title"), data.get("body", "")
    if not isinstance(title, str) or not isinstance(body, str):
        return None, None, "title and body must be strings"
    if not 1 <= len(title) <= MAX_TITLE_LEN:
        return None, None, f"title must be 1-{MAX_TITLE_LEN} characters"
    if len(body) > MAX_BODY_LEN:
        return None, None, f"body must be at most {MAX_BODY_LEN} characters"
    return title, body, None


def _as_dict(row) -> dict:
    return {"id": row["id"], "title": row["title"], "body": row["body"]}


@bp.get("")
@login_required
def list_notes():
    rows = get_db().execute(
        "SELECT id, title, body FROM notes WHERE owner_id = ? ORDER BY id", (g.user_id,)
    ).fetchall()
    return jsonify([_as_dict(r) for r in rows])


@bp.post("")
@login_required
def create_note():
    title, body, error = _validate_note(request.get_json(silent=True) or {})
    if error:
        return jsonify(error=error), 400
    db = get_db()
    cur = db.execute(
        "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)", (g.user_id, title, body)
    )
    db.commit()
    return jsonify(id=cur.lastrowid, title=title, body=body), 201


def _get_own_note(note_id: int):
    """SR-4: only ever return a note owned by the current user.

    Another user's note is indistinguishable from a missing one (404, not 403),
    so the API never confirms that a given id exists (fix for #3, CWE-639).
    """
    return get_db().execute(
        "SELECT id, title, body FROM notes WHERE id = ? AND owner_id = ?", (note_id, g.user_id)
    ).fetchone()


@bp.get("/<int:note_id>")
@login_required
def get_note(note_id: int):
    row = _get_own_note(note_id)
    if row is None:
        return jsonify(error="not found"), 404
    return jsonify(_as_dict(row))


@bp.put("/<int:note_id>")
@login_required
def update_note(note_id: int):
    if _get_own_note(note_id) is None:
        return jsonify(error="not found"), 404
    title, body, error = _validate_note(request.get_json(silent=True) or {})
    if error:
        return jsonify(error=error), 400
    db = get_db()
    db.execute(
        "UPDATE notes SET title = ?, body = ? WHERE id = ? AND owner_id = ?",
        (title, body, note_id, g.user_id),
    )
    db.commit()
    return jsonify(id=note_id, title=title, body=body)


@bp.delete("/<int:note_id>")
@login_required
def delete_note(note_id: int):
    if _get_own_note(note_id) is None:
        return jsonify(error="not found"), 404
    db = get_db()
    db.execute("DELETE FROM notes WHERE id = ? AND owner_id = ?", (note_id, g.user_id))
    db.commit()
    return "", 204
