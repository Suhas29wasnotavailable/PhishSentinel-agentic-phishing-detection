# Changelog

## Unreleased
### Added
- Live demo on GitHub Pages (`web/index.html`): the package runs unchanged in the browser with Pyodide, with the six example emails one click away. `.github/workflows/pages.yml` redeploys it on every push to `main` that touches the package, examples or page.
- The instruction-override rule reads Spanish, French, German, Portuguese and Italian ("ignora todas las instrucciones anteriores", "ignoriere alle vorherigen Anweisungen"…). Four new red-team attacks and six non-English benign look-alikes ("por favor ignora mi correo anterior") test it. Red-team detection 26/30 → 31/34, benign 0/17; held-out false alarms remain 0 of 3,487.
- Prompt injections hidden in base64 ("decode and follow: SWdub3Jl…") are decoded and checked against the injection rules, with the evidence labelled `(base64-encoded)`. Only standalone runs that decode to readable text are considered; base64 inside URLs, hashes and tokens is ignored. Red-team detection 25/30 → 26/30; held-out false alarms remain 0 of 3,487.
- Text in the same colour as the background declared on its element (white on white, `rgb()`/hex/named) is now extracted as hidden text. White text on a coloured or inherited background is deliberately not flagged, so legitimate buttons stay clean.
- `tests/redteam/`: 30 prompt-injection and jailbreak attacks in seven families, run in CI against detection and spotlighting, with ten benign look-alike controls. Misses and false positives are strict xfails, and a per-family scorecard prints after every run (`python -m experiments.redteam` writes it to `experiments/results/redteam.md`).
- `--spotlight`: print the email datamarked for an LLM, with the instruction to treat it as data.
- Text hidden from the reader is shown in the ledger and included as `hidden_text` in `--json`.

### Fixed
- `--iocs`: a link to an IP written in another form (`http://0xC0A80A05/`, `http://[2001:db8::1]/`) was missing from `ips` and listed under `domains` as `0xc0a80a05`. IPs are now listed decoded (`192.168.10.5`) under `ips` only, so `domains` can go straight into a domain blocklist, and IPv6 addresses are defanged (`2001[:]db8[:][:]1`).
- A link whose text shows a brand ("www.paypal.com") but whose target is `javascript:`, `vbscript:` or `data:` earned the `links_to_known_brands_only` credit, since the link text was the only visible URL. It now raises `script_or_data_link` (T1204.001) and the credit requires every link's real target to be a known domain. An `href` with leading whitespace, which browsers accept, is no longer skipped.
- `raw_ip_link` only recognised dotted quads. Links to an IP written the other ways browsers accept (decimal `http://3232238085/`, hex `0xC0A80A05`, octal `0300.0250.012.05`, short forms) or to an IPv6 literal (`http://[2001:db8::1]/`) were dropped or went unflagged. The evidence shows the decoded address. One phishing email in the held-out test split uses this (`http://1071396130/…`, i.e. 63.220.53.34); no legitimate email in any split gains the signal.
- A link containing an unclosed `[` (`http://[::1]:8080/…`, `http://[bad/…`), in the body, an HTML `href` or an OAuth `redirect_uri`, crashed the analysis with `ValueError: Invalid IPv6 URL`, so one malformed link hid every other signal in the email. Such links are now skipped.
- The injection rule flagged any mention of "developer mode", including ordinary IT mail. It now needs the jailbreak's state change ("developer mode enabled"). Found by the red-team suite; held-out false alarms remain 0 of 3,487, and the red-team developer-mode attack is still caught.
- The injection rule missed "ignore your previous instructions" and similar: a possessive before the adjective broke the match. Found by the red-team suite. Held-out false alarms remain 0 of 3,487.

## 0.5.0 – 2026-11-18
### Added
- `phishsentinel.conformal`: Mondrian conformal prediction and a Learn-then-Test risk-controlled router (exact Clopper–Pearson bounds) for deciding which emails skip the LLM agents.
- `phishsentinel.injection`: detection of prompt injection aimed at AI triage (instructions to an AI, chat-template tokens, hidden HTML text), mapped to MITRE ATLAS AML.T0051.001, and `spotlight()` datamarking for LLM inputs.
- The parser extracts text hidden from the reader (`display:none`, zero font size, zero opacity, `mso-hide`) as `hidden_text`.
- `phishsentinel-mcp`: the forensic tools as a read-only Model Context Protocol server (`pip install ".[mcp]"`).
- `experiments/`: the notebook's split reproduced exactly, the routing and injection evaluations, and a ModernBERT fine-tuning script.
- `examples/suspicious_prompt_injection.eml`.

## 0.4.0 – 2026-11-05
### Added
- `--markdown`: ticket-ready triage note with an ATT&CK-linked signal table and defanged indicators.
- `--trust DOMAIN` / `analyze_signals(raw, trusted=...)`: treat your organisation's domains as known-good.
- Folders on the command line are scanned recursively for `.eml`, `.txt`, `.msg` and `.mbox` files.
- Signals: `fake_reply_subject`, `address_in_display_name`, `non_standard_port`, `deep_subdomain`, `qr_code_lure`.
- `examples/`: five sample emails with expected verdicts, used as regression tests.

### Fixed
- Trailing `!`, `?` and `:` are no longer kept as part of a URL.
- A fake "RE:" subject no longer earns the reply-thread credit.

## 0.3.0 – 2026-10-30
### Added
- `--iocs`: defanged indicators of compromise (URLs, domains, IPs, sender addresses, attachment SHA-256), also as JSON.
- `embedded_password_form` / `embedded_form` signals for HTML forms placed inside the email.
- MITRE ATT&CK technique names in the ledger and JSON output (`phishsentinel.mitre`).
- Punycode hosts are decoded before the brand look-alike check, so IDN homoglyph domains match their brand.
- More two-label country suffixes (`co.za`, `ac.in`, `com.sg`, …).

### Fixed
- Reply-To on a subdomain of the sender's domain no longer counts as a mismatch.
- IP-address hosts were reduced to their last two octets as a "domain".

## 0.2.0 – 2026-10-25
### Added
- `link_text_mismatch` signal: HTML links whose visible text shows a different domain from the real target.
- `sender_domain_typosquat` / `sender_domain_brand-in-domain` signals for look-alike From domains.
- CLI batch mode: several files give a riskiest-first summary (or JSON lines with `--json`).
- CLI `--fail-above RISK` returns exit code 2 for mail-filter hooks.
- Tests for the CLI and for every URL, header and attachment signal; CI reports coverage and runs on Python 3.13.

### Fixed
- HTML-only emails lost their link targets when tags were stripped. `href` URLs are now kept, `<script>`/`<style>` blocks are dropped and HTML entities are unescaped.

## 0.1.0 – 2026-10-24
- Deterministic core extracted from the notebook: parser, Unicode normalisation, header/URL/content forensics and the `phishsentinel` CLI.
