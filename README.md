# secure-notes-api

A small Flask notes API built to show a **secure software development lifecycle (SDLC)** end to end:
threat model → secure coding → code review → CI security checks → vulnerability found and fixed.

See [SECURITY.md](SECURITY.md) for how each phase is wired in.

## Run locally
```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
SECRET_KEY=$(python -c 'import secrets;print(secrets.token_hex(32))') flask --app app run
pytest -q
```

## Secure SDLC evidence trail
| Phase | Evidence |
|---|---|
| 1. Design: STRIDE threat model, security requirements SR-1..SR-7 | [PR #1](../../pull/1), [`docs/threat-model.md`](docs/threat-model.md) |
| 2. Build: secure coding against the requirements, PR checklist | [PR #2](../../pull/2), [PR template](.github/pull_request_template.md) |
| 3. Review: security code review found user enumeration and missing input limits, fixed in-PR | [Review on PR #2](../../pull/2) |
| 4. Verify: ruff (flake8-bandit), bandit SAST, pip-audit and pytest on every PR | [`ci.yml`](.github/workflows/ci.yml), Actions tab |
| 5. Respond: IDOR (CWE-639) reported, reproduced by failing tests, fixed, logged | [Issue #3](../../issues/3), [PR #4](../../pull/4), [`docs/vulnerability-log.md`](docs/vulnerability-log.md) |

> The IDOR in PR #2 was **left in deliberately** to demonstrate the find → reproduce → fix → regression-test loop.

**Full write-up for reviewers:** [`docs/SDLC-WRITEUP.md`](docs/SDLC-WRITEUP.md)
