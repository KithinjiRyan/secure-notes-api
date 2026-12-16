from tests.helpers import PASSWORD, register_and_login


def test_register_and_login(client):
    r = client.post("/auth/register", json={"username": "a", "password": PASSWORD})
    assert r.status_code == 201
    r = client.post("/auth/login", json={"username": "a", "password": PASSWORD})
    assert r.status_code == 200 and "token" in r.get_json()


def test_sr1_short_password_rejected(client):
    r = client.post("/auth/register", json={"username": "a", "password": "short"})
    assert r.status_code == 400


def test_sr1_password_is_hashed(client, app):
    client.post("/auth/register", json={"username": "a", "password": PASSWORD})
    from app.db import get_db

    with app.app_context():
        stored = get_db().execute("SELECT password_hash FROM users").fetchone()[0]
    assert PASSWORD not in stored and stored.startswith("scrypt:")


def test_sr2_missing_or_forged_token_rejected(client):
    assert client.get("/notes").status_code == 401
    assert client.get("/notes", headers={"Authorization": "Bearer forged"}).status_code == 401


def test_sr2_valid_token_accepted(client):
    headers = register_and_login(client, "a")
    assert client.get("/notes", headers=headers).status_code == 200


def test_sr5_login_errors_do_not_enumerate_users(client):
    client.post("/auth/register", json={"username": "alice", "password": PASSWORD})
    unknown = client.post("/auth/login", json={"username": "nobody", "password": PASSWORD})
    wrong = client.post("/auth/login", json={"username": "alice", "password": "wrong-password-123"})
    assert unknown.status_code == wrong.status_code == 401
    assert unknown.get_json() == wrong.get_json()


def test_sr6_username_length_limited(client):
    r = client.post("/auth/register", json={"username": "u" * 65, "password": PASSWORD})
    assert r.status_code == 400
