# Threat Model: secure-notes-api

Method: **STRIDE** per element of the data flow diagram. Written *before* the feature code,
and reviewed in a pull request. Update it whenever a PR adds an entry point, data store or trust boundary.

## 1. Scope
A JSON API where users register, log in and manage private text notes.

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /auth/register` | none | Create account |
| `POST /auth/login` | none | Get a bearer token |
| `GET /notes` | token | List *my* notes |
| `POST /notes` | token | Create a note |
| `GET/PUT/DELETE /notes/<id>` | token | Read / update / delete *my* note |

## 2. Data flow diagram
```mermaid
flowchart LR
  U[User / API client] -- HTTPS JSON --> API
  subgraph TB1[Trust boundary: server]
    API[Flask API] -- SQL --> DB[(SQLite: users, notes)]
  end
```
Trust boundaries: **(1)** internet → API (all input is untrusted); **(2)** API → database.

## 3. Assets
- User credentials (password hashes)
- Note contents (confidential to their owner)
- Signing key for auth tokens (`SECRET_KEY`)

## 4. STRIDE analysis

| # | STRIDE | Threat | Element | Mitigation | Status |
|---|---|---|---|---|---|
| T1 | **S**poofing | Attacker guesses or brute-forces a password | `/auth/login` | Min password length 12; slow hash (scrypt); generic error message | Mitigated |
| T2 | **S**poofing | Forged or replayed bearer token | All authed routes | Tokens HMAC-signed with `SECRET_KEY` (itsdangerous), 1 h expiry | Mitigated |
| T3 | **T**ampering | SQL injection via note fields or ids | API → DB | Parameterised queries only; ids typed as `int` by routing | Mitigated |
| T4 | **T**ampering | User edits/deletes another user's note | `PUT/DELETE /notes/<id>` | Every query scoped by `owner_id` | Mitigated |
| T5 | **R**epudiation | User denies having deleted a note | API | Structured audit log of auth + write events (no secrets logged) | Accepted (demo scope) |
| T6 | **I**nformation disclosure | Reading another user's note by id (IDOR) | `GET /notes/<id>` | Lookup scoped by `owner_id`; 404 (not 403) for others' notes | Mitigated |
| T7 | **I**nformation disclosure | Username enumeration via login/register errors | `/auth/*` | Same error for unknown user and wrong password | Mitigated |
| T8 | **I**nformation disclosure | Stack traces / secrets in responses | API | `debug` off; JSON error handlers; secrets from env only | Mitigated |
| T9 | **D**enial of service | Huge request bodies | API | `MAX_CONTENT_LENGTH` 16 KB; field length limits | Mitigated |
| T10 | **D**enial of service | Login brute force floods | `/auth/login` | Rate limiting at reverse proxy | Accepted (out of scope for demo) |
| T11 | **E**levation of privilege | Vulnerable dependency | Build | `pip-audit` in CI; pinned versions | Mitigated |
| T12 | **E**levation of privilege | Insecure code pattern merged | Build | Ruff `S` rules + bandit in CI; security checklist in PR template; required review | Mitigated |

## 5. Security requirements derived from the model
1. **SR-1** Passwords hashed with a slow KDF; min length 12. (T1)
2. **SR-2** Signed, expiring tokens; reject missing/invalid/expired with 401. (T2)
3. **SR-3** No string-built SQL anywhere. (T3)
4. **SR-4** Every note query includes `owner_id = current user`. (T4, T6)
   Must be tested on **each** of `GET /notes`, `GET /notes/<id>`, `PUT /notes/<id>`, `DELETE /notes/<id>`.
   *(Added after VULN-001 / #3, where only the list endpoint was tested.)*
5. **SR-5** Generic auth error messages. (T7)
6. **SR-6** Validate type and length of all JSON input. (T9)
7. **SR-7** CI must run SAST, dependency audit and tests on every PR. (T11, T12)

Each requirement has at least one test named `test_sr<N>_...` in `tests/`.
