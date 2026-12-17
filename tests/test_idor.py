"""Regression tests for #3: IDOR on /notes/<id> (CWE-639, threat model T4/T6, SR-4)."""

import pytest

from tests.helpers import register_and_login


@pytest.fixture()
def alice_note(client):
    alice = register_and_login(client, "alice")
    note_id = client.post("/notes", json={"title": "alice secret", "body": "s"}, headers=alice)
    return alice, note_id.get_json()["id"]


def test_sr4_other_user_cannot_read_note(client, alice_note):
    _, note_id = alice_note
    bob = register_and_login(client, "bob")
    assert client.get(f"/notes/{note_id}", headers=bob).status_code == 404


def test_sr4_other_user_cannot_update_note(client, alice_note):
    alice, note_id = alice_note
    bob = register_and_login(client, "bob")
    r = client.put(f"/notes/{note_id}", json={"title": "pwned"}, headers=bob)
    assert r.status_code == 404
    assert client.get(f"/notes/{note_id}", headers=alice).get_json()["title"] == "alice secret"


def test_sr4_other_user_cannot_delete_note(client, alice_note):
    alice, note_id = alice_note
    bob = register_and_login(client, "bob")
    assert client.delete(f"/notes/{note_id}", headers=bob).status_code == 404
    assert client.get(f"/notes/{note_id}", headers=alice).status_code == 200


def test_sr4_owner_still_has_full_access(client, alice_note):
    alice, note_id = alice_note
    assert client.get(f"/notes/{note_id}", headers=alice).status_code == 200
    assert client.put(f"/notes/{note_id}", json={"title": "x"}, headers=alice).status_code == 200
    assert client.delete(f"/notes/{note_id}", headers=alice).status_code == 204
