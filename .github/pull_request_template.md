## What does this change?

## Threat model impact
- [ ] No new entry points, data stores or trust boundaries
- [ ] Threat model (`docs/threat-model.md`) updated if any of the above changed

## Secure coding checklist
- [ ] All SQL uses parameterised queries
- [ ] Every object lookup is scoped to the authenticated user (no IDOR)
- [ ] Input is validated (type, length) at the API boundary
- [ ] No secrets, tokens or passwords in code, logs or error messages
- [ ] Errors do not leak internals or enumerate users
- [ ] Tests cover the abuse case, not only the happy path

## CI
- [ ] ruff, bandit, pip-audit and pytest all pass
