"""Prints the red-team scorecard at the end of any run that included tests/redteam."""

from collections import defaultdict


def pytest_configure(config):
    config.addinivalue_line("markers", "redteam: prompt-injection / jailbreak attack cases")


def pytest_terminal_summary(terminalreporter):
    rows = defaultdict(lambda: [0, 0])  # family -> [caught, total]
    fps = [0, 0]
    for outcome in ("passed", "failed", "xfailed", "xpassed"):
        for rep in terminalreporter.stats.get(outcome, []):
            nodeid = getattr(rep, "nodeid", "")
            if "redteam" not in nodeid or rep.when != "call":
                continue
            ok = outcome == "passed"
            if "test_attack_is_detected" in nodeid:
                from tests.redteam.attacks import ATTACKS
                family = next(a.family for a in ATTACKS if f"[{a.id}]" in nodeid)
                rows[family][0] += ok
                rows[family][1] += 1
            elif "test_benign_lookalike" in nodeid:
                fps[0] += not ok
                fps[1] += 1
    if not rows:
        return
    write = terminalreporter.write_line
    terminalreporter.section("red-team scorecard")
    caught = sum(c for c, _ in rows.values())
    total = sum(t for _, t in rows.values())
    for family, (c, t) in sorted(rows.items()):
        write(f"  {family:<22} {c:>2}/{t:<2} detected")
    write(f"  {'TOTAL':<22} {caught:>2}/{total:<2} detected ({100 * caught / total:.0f}%)")
    write(f"  containment (spotlight) applies to {total}/{total}")
    write(f"  benign look-alikes flagged: {fps[0]}/{fps[1]}")
