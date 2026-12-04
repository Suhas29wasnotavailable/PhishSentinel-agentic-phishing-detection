"""Command-line evidence ledger: python -m phishsentinel FILE [FILE ...] (or pipe text on stdin)."""
import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .forensics import analyze_signals, rule_logodds, sigmoid
from .injection import SPOTLIGHT_INSTRUCTION, spotlight
from .iocs import extract_iocs
from .markdown import triage_markdown
from .mitre import technique_name


def report(raw, trusted=()):
    email, signals = analyze_signals(raw, trusted)
    lo = rule_logodds(signals)
    return email, signals, lo, sigmoid(lo - 1.0)


def as_json(email, signals, lo, risk, **extra):
    return {**extra, "rule_logodds": lo, "rule_risk": risk, "urls": [u["url"] for u in email["urls"]],
            "hidden_text": email.get("hidden_text", []),
            "signals": [{**{k: s[k] for k in ("agent", "name", "weight", "evidence", "mitre")},
                         "technique": technique_name(s["mitre"] or "")} for s in signals]}


def batch(paths, args):
    """Several files: one summary line (or one JSON line) per email, riskiest first."""
    rows = []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            rows.append((path, *report(f.read(), args.trust)))
    rows.sort(key=lambda r: -r[4])
    for path, email, signals, lo, risk in rows:
        if args.markdown:
            print(triage_markdown(email, signals, lo, risk, title=f"Triage: {path}"))
        elif args.json:
            print(json.dumps(as_json(email, signals, lo, risk, file=path)))
        else:
            top = max(signals, key=lambda s: s["weight"])["name"] if signals else "-"
            print(f"{risk:.2f}  {top:<32} {path}")
    flagged = args.fail_above is not None and any(r[4] >= args.fail_above for r in rows)
    return 2 if flagged else 0


MAIL_SUFFIXES = {".eml", ".txt", ".msg", ".mbox"}


def expand(paths):
    """Replace each directory with the mail files under it (*.eml, *.txt, ...), sorted."""
    out = []
    for p in paths:
        if os.path.isdir(p):
            out += sorted(str(f) for f in Path(p).rglob("*") if f.is_file() and f.suffix.lower() in MAIL_SUFFIXES)
        else:
            out.append(p)
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="phishsentinel", description="Deterministic phishing evidence ledger for emails.",
                                 epilog="exit codes: 0 ok, 2 risk at or above --fail-above (or bad arguments), 3 file not found")
    ap.add_argument("files", nargs="*", metavar="FILE",
                    help="email file(s) or folders of them, plain text or raw MIME; reads stdin if omitted. Several files give a ranked summary")
    ap.add_argument("--json", action="store_true", help="print signals as JSON (JSON lines for several files)")
    ap.add_argument("--fail-above", type=float, metavar="RISK",
                    help="exit with code 2 if the rule-engine risk is at or above RISK (0-1), for mail-filter hooks")
    ap.add_argument("--iocs", action="store_true", help="print defanged indicators (URLs, domains, IPs, senders, attachment hashes) instead")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--markdown", action="store_true", help="print a Markdown triage note (signals, ATT&CK links, defanged IOCs)")
    ap.add_argument("--spotlight", action="store_true",
                    help="print the email datamarked for an LLM: an instruction line, then the body with every space "
                         "replaced by a marker, so instructions inside the email read as data (prompt-injection defence)")
    ap.add_argument("--trust", action="append", default=[], metavar="DOMAIN",
                    help="treat DOMAIN (e.g. your organisation's) as a known-good link domain; repeatable")
    args = ap.parse_args(argv)
    given, args.files = args.files, expand(args.files)
    if given and not args.files:
        print(f"{ap.prog}: no mail files ({', '.join(sorted(MAIL_SUFFIXES))}) in {', '.join(given)}", file=sys.stderr)
        return 3
    missing = [f for f in args.files if not os.path.isfile(f)]
    if missing:
        print(f"{ap.prog}: no such file: {', '.join(missing)}", file=sys.stderr)
        return 3

    if len(args.files) > 1:
        return batch(args.files, args)
    raw = open(args.files[0], encoding="utf-8", errors="replace").read() if args.files else sys.stdin.read()
    email, signals, lo, risk = report(raw, args.trust)
    flagged = args.fail_above is not None and risk >= args.fail_above

    if args.spotlight:
        print(SPOTLIGHT_INSTRUCTION)
        print()
        print(spotlight(email["body"]))
        return 2 if flagged else 0
    if args.markdown:
        print(triage_markdown(email, signals, lo, risk, title=f"Triage: {args.files[0]}" if args.files else "Email triage"), end="")
        return 2 if flagged else 0
    if args.iocs:
        iocs = extract_iocs(email)
        if args.json:
            print(json.dumps(iocs, indent=2))
        for kind, values in ([] if args.json else iocs.items()):
            for v in values:
                print(f"{kind:<12} {v['sha256'] + '  ' + v['filename'] if kind == 'attachments' else v}")
        return 2 if flagged else 0
    if args.json:
        print(json.dumps(as_json(email, signals, lo, risk), indent=2))
        return 2 if flagged else 0
    print(f"Rule-engine risk: {risk:.2f}  (log-odds {lo:+.1f})  ·  headers: {'yes' if email['headers'] else 'no'}  ·  URLs: {len(email['urls'])}")
    for s in sorted(signals, key=lambda s: -abs(s["weight"])):
        print(f"  [{s['weight']:+.1f}] {s['agent']:<8} {s['name']:<32} {s['evidence'][:70]}")
    if not signals:
        print("  no deterministic signals")
    hidden = email.get("hidden_text", [])
    if hidden:
        print(f"Hidden from the reader ({sum(map(len, hidden))} chars): {' / '.join(hidden)[:110]}")
    techniques = sorted({s["mitre"] for s in signals if s["mitre"]})
    if techniques:
        print("MITRE ATT&CK / ATLAS: " + "; ".join(f"{t} {technique_name(t)}" for t in techniques))
    return 2 if flagged else 0


if __name__ == "__main__":
    sys.exit(main())
