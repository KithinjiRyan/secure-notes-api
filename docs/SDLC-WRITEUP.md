# Secure SDLC write-up: secure-notes-api

Repo: https://github.com/KithinjiRyan/secure-notes-api

## 1. Feature shipped
A Flask JSON API where users register, log in and keep private notes: `POST /auth/register`, `POST /auth/login`, and `GET/POST /notes`, `GET/PUT/DELETE /notes/<id>`. It was introduced in [PR #2](https://github.com/KithinjiRyan/secure-notes-api/pull/2), commit [`7263609`](https://github.com/KithinjiRyan/secure-notes-api/commit/7263609), and merged as [`40e865b`](https://github.com/KithinjiRyan/secure-notes-api/commit/40e865b). CI ([`ci.yml`](https://github.com/KithinjiRyan/secure-notes-api/blob/main/.github/workflows/ci.yml)) runs ruff with flake8-bandit rules, bandit SAST, pip-audit and pytest on every PR. It was in place from the first commit, [`7629e7d`](https://github.com/KithinjiRyan/secure-notes-api/commit/7629e7d).

## 2. Threat model
I wrote [`docs/threat-model.md`](https://github.com/KithinjiRyan/secure-notes-api/blob/main/docs/threat-model.md) before any feature code, in [PR #1](https://github.com/KithinjiRyan/secure-notes-api/pull/1) (commit [`5941e91`](https://github.com/KithinjiRyan/secure-notes-api/commit/5941e91)).
- **Assets:** password hashes, note contents, and the token-signing `SECRET_KEY`.
- **Actors:** anonymous internet clients, authenticated users (including a malicious one targeting other users' notes), and the database.
- **Trust boundaries:** internet → API, and API → SQLite.
- **STRIDE (12 threats).** Examples:
  - Spoofing: brute force (T1), mitigated by scrypt and a 12-character minimum password. Forged tokens (T2), mitigated by HMAC-signed tokens with a 1-hour expiry.
  - Tampering: SQL injection (T3), mitigated by parameterised queries only.
  - Information disclosure: IDOR (T6), mitigated by owner-scoped queries that return 404. Username enumeration (T7), mitigated by a generic error.
  - DoS: oversized bodies (T9), mitigated by a 16 KB cap and field length limits.
  - Elevation of privilege: vulnerable dependencies (T11), mitigated by pip-audit.
  - Accepted risks: repudiation (T5) and login rate limiting (T10).
- **Security requirements:** these became SR-1 to SR-7, and each has a `test_sr<N>_*` test.

## 3. Vulnerability found and fixed
- **What:** an Insecure Direct Object Reference (CWE-639, High), recorded in [issue #3](https://github.com/KithinjiRyan/secure-notes-api/issues/3). `_get_note()` selected notes `WHERE id = ?` only. Any logged-in user could read, overwrite or delete another user's note by guessing sequential ids.
- **How it was found:** I seeded it on purpose in PR #2 to demonstrate the response loop. It was then found by manual testing against SR-4: logging in as a second user and requesting the first user's note id. The SAST tools (bandit, ruff `S`) could not flag it, because missing authorisation logic isn't a code pattern they detect.
- **Root cause:** an ownership check was missing at the data-access layer. The tests covered SR-4 only on `GET /notes`, the list endpoint.
- **Fix:** [`25246b3`](https://github.com/KithinjiRyan/secure-notes-api/commit/25246b3), in [PR #4](https://github.com/KithinjiRyan/secure-notes-api/pull/4), merged as [`31cdd1e`](https://github.com/KithinjiRyan/secure-notes-api/commit/31cdd1e).
  - `_get_own_note()` filters on `id = ? AND owner_id = ?`, bound to `g.user_id` from the verified token.
  - UPDATE and DELETE also filter on `owner_id` (defence in depth).
  - Other users' notes return 404, not 403, so the API doesn't reveal that an id exists.
- **Record:** the root cause and the process change are logged in [`docs/vulnerability-log.md`](https://github.com/KithinjiRyan/secure-notes-api/blob/main/docs/vulnerability-log.md).

## 4. Code review
- **Design review on PR #1:** it required tests for SR-4 on each of the GET, PUT and DELETE `/notes/<id>` routes.
- **[Security review on PR #2](https://github.com/KithinjiRyan/secure-notes-api/pull/2#pullrequestreview-6379452642)** found two must-fix issues:
  - [User enumeration](https://github.com/KithinjiRyan/secure-notes-api/pull/2#discussion_r4952502592): "no such user" and "wrong password" were different errors (T7).
  - [Unbounded input](https://github.com/KithinjiRyan/secure-notes-api/pull/2#discussion_r4952502606): no length limits on title, body or username (T9).

  Both were fixed in [`c24a282`](https://github.com/KithinjiRyan/secure-notes-api/commit/c24a282): a single generic error, a dummy-hash comparison so response timing doesn't leak which usernames exist, and a `_validate_note()` helper. The review threads were then resolved.
- **Lesson:** PR #2's "no IDOR" checklist item stayed unticked and the review didn't follow it up. Now no PR is approved while a security item is unticked.
- **Review on PR #4:** checked that the fix was test-first. Every PR uses the security checklist in [`pull_request_template.md`](https://github.com/KithinjiRyan/secure-notes-api/blob/main/.github/pull_request_template.md).

## 5. Security tests
- [`tests/test_idor.py`](https://github.com/KithinjiRyan/secure-notes-api/blob/main/tests/test_idor.py), added in [`51bd8d3`](https://github.com/KithinjiRyan/secure-notes-api/commit/51bd8d3). Run locally before the fix, 3 of its 4 tests failed:
  ```python
  assert client.get(f"/notes/{note_id}", headers=bob).status_code == 404
  assert client.get(f"/notes/{note_id}", headers=alice).get_json()["title"] == "alice secret"
  ```
- [`tests/test_auth.py`](https://github.com/KithinjiRyan/secure-notes-api/blob/main/tests/test_auth.py) checks that passwords are stored as hashes, rejects forged tokens, and returns identical login errors:
  ```python
  assert stored.startswith("scrypt:")
  assert client.get("/notes", headers={"Authorization": "Bearer forged"}).status_code == 401
  assert unknown.get_json() == wrong.get_json()
  ```
- [`tests/test_notes.py`](https://github.com/KithinjiRyan/secure-notes-api/blob/main/tests/test_notes.py) stores an SQL injection payload as plain text and checks length limits:
  ```python
  assert client.get("/notes", headers=h).get_json()[0]["title"] == payload
  ```

All 17 tests pass on main.
