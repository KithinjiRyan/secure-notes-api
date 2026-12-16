from tests.helpers import register_and_login


def test_create_and_list(client):
    h = register_and_login(client, "alice")
    r = client.post("/notes", json={"title": "t", "body": "b"}, headers=h)
    assert r.status_code == 201
    assert client.get("/notes", headers=h).get_json() == [{"id": 1, "title": "t", "body": "b"}]


def test_sr3_sql_injection_payload_is_stored_as_text(client):
    h = register_and_login(client, "alice")
    payload = "x'); DROP TABLE notes; --"
    client.post("/notes", json={"title": payload, "body": ""}, headers=h)
    assert client.get("/notes", headers=h).get_json()[0]["title"] == payload


def test_sr4_list_only_shows_own_notes(client):
    alice = register_and_login(client, "alice")
    bob = register_and_login(client, "bob")
    client.post("/notes", json={"title": "alice secret"}, headers=alice)
    assert client.get("/notes", headers=bob).get_json() == []


def test_sr6_note_length_limits(client):
    h = register_and_login(client, "alice")
    assert client.post("/notes", json={"title": ""}, headers=h).status_code == 400
    assert client.post("/notes", json={"title": "t" * 201}, headers=h).status_code == 400
    too_long_body = {"title": "t", "body": "b" * 10_001}
    assert client.post("/notes", json=too_long_body, headers=h).status_code == 400
    assert client.post("/notes", json={"title": 123}, headers=h).status_code == 400
