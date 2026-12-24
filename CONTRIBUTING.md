# Contributing

The deterministic core (`phishsentinel/`) has no runtime dependencies and a 95% coverage floor. The
notebook holds the full agentic system; changes to it are welcome but are not exercised by CI.

## Setup

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[mcp]" -r requirements-dev.txt
pre-commit install --hook-type pre-commit --hook-type pre-push
```

## Checks CI runs

```bash
pyflakes phishsentinel tests
pytest -q --cov=phishsentinel --cov-fail-under=95
```

CI runs them on Python 3.10, 3.12 and 3.13, and `main` requires all three to pass.

## Adding a signal

1. Add the rule in the agent module it belongs to (`forensics.py`, `injection.py`, ...) with a
   log-odds weight and a MITRE ATT&CK or ATLAS technique id.
2. Add a positive test, and a negative test with ordinary mail that shares its vocabulary.
3. If it fires on the `examples/` emails, update their expected verdicts in `examples/README.md`.
4. Say in the PR how the weight was chosen.

## Red-team rules

`tests/redteam/` measures the injection defence, so it has to stay honest:

- **Write an attack before running it.** Don't edit a payload after seeing whether it is caught.
- **Don't patch a miss with a rule written for that exact payload.** A rule that only matches the
  test proves nothing about the next attacker. Record the miss in `KNOWN_GAPS` with the reason; it
  runs as a strict xfail, so CI fails if it starts passing and the scorecard is never stale.
- **Every new rule needs benign look-alikes** in `BENIGN`, and a false positive goes in
  `KNOWN_FALSE_POSITIVES` rather than being deleted.
- **Report the held-out false-alarm rate** for any change to `injection.py`:
  `python -m experiments.injection_eval` needs `data/Phishing_Email.csv` (see the notebook), and
  must stay at 0 of 3,487 unless the PR argues otherwise.
- Regenerate the scorecard with `python -m experiments.redteam` and update the README table.

## Commits and pull requests

- One coherent change per PR, split into the commits a reviewer would want.
- Imperative subject under 72 characters; the body says why.
- Add a line under **Unreleased** in `CHANGELOG.md` for any change in behaviour.
