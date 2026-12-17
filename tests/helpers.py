PASSWORD = "correct-horse-battery"


def register_and_login(client, username: str) -> dict:
    client.post("/auth/register", json={"username": username, "password": PASSWORD})
    r = client.post("/auth/login", json={"username": username, "password": PASSWORD})
    token = r.get_json()["token"]
    return {"Authorization": f"Bearer {token}"}
