# Security Policy

## Reporting a vulnerability
Please open a private [security advisory](../../security/advisories/new) rather than a public issue.
We aim to acknowledge reports within 3 working days.

## How security is built in (secure SDLC)
| Phase | Practice | Where it lives |
|---|---|---|
| Design | STRIDE threat model, reviewed in a PR | `docs/threat-model.md` |
| Build | Secure coding checklist in every PR | `.github/pull_request_template.md` |
| Verify | Lint + SAST + dependency audit + tests on every PR | `.github/workflows/ci.yml` |
| Review | Peer code review with security focus before merge | Pull request reviews |
| Respond | Vulnerability fixed with a regression test | See `docs/vulnerability-log.md` |
