## What and why

## How it was tested
<!-- Commands and counts, e.g. `pytest -q --cov=phishsentinel`: N passed. -->

## Checklist
- [ ] `pyflakes phishsentinel tests` and `pytest --cov-fail-under=95` pass
- [ ] CHANGELOG entry under Unreleased (if behaviour changed)
- [ ] Injection changes: held-out false alarms from `python -m experiments.injection_eval`, and the
      red-team scorecard regenerated (see CONTRIBUTING.md)
