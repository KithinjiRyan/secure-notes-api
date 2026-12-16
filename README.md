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
