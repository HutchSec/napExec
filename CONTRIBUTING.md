# Contributing to napExec

Thanks for your interest. napExec is an independent automation wrapper around
[NetExec](https://github.com/Pennyw0rth/NetExec). Please credit and respect
upstream — this project orchestrates `nxc`, it does not fork or redistribute it.

## Ground rules

- **Authorized use only.** napExec is a tool for authorized security testing.
  Do not add features whose only purpose is to evade authorization, nor sample
  data from real engagements.
- **Detection stays separate from exploitation.** Vulnerability checks in the
  `active` phase are detection-only. Exploitation helpers (like `napexec-relay`)
  live in their own clearly-labeled, opt-in entry points. Keep that boundary.
- **Safety rails are not optional.** Changes that touch spraying must respect
  the lockout governor. Don't add defaults that fire loud or destructive checks.

## Dev setup

```bash
pip install -e ".[dev]"
make lint      # ruff
make test      # pytest
```

## Adding a check

Most checks are just data — add an entry to `napexec/checks.yaml` with a
`protocol`, `kind` (`login`/`enum`/`loot`/`vuln`/`dump`), and `args`. Only the
parser (`runner.py`) needs code changes if you introduce a new output shape.

## Pull requests

- Keep changes focused; add/adjust tests under `tests/`.
- Run `make lint test` before opening the PR.
- Describe the engagement scenario the change helps with.
