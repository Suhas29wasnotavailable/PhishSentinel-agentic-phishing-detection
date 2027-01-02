"""Email parsing, Unicode normalisation and URL extraction (the Parser agent)."""
import hashlib
import ipaddress
import re
import unicodedata
from email import message_from_string, policy
from email.utils import parseaddr
from html import unescape
from urllib.parse import urlparse


ZW_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u00ad]")
CONFUSABLES = {  # Cyrillic / Greek look-alikes → Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h",
    "ӏ": "l", "ԛ": "q", "ԝ": "w", "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "ο": "o", "α": "a", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "Ο": "O", "Α": "A", "Ε": "E",
}

def normalize_with_map(s):
    """Return (normalised_text, index_map, stats). index_map[i] = position in the original string."""
    out, idx, zw, glyph = [], [], 0, 0
    for i, ch in enumerate(s):
        if ZW_RE.match(ch):
            zw += 1
            continue
        n = unicodedata.normalize("NFKC", ch)
        mapped = "".join(CONFUSABLES.get(c, c) for c in n)
        if mapped != ch and ch in CONFUSABLES:
            glyph += 1
        for c in mapped:
            out.append(c); idx.append(i)
    return "".join(out), idx, {"zero_width": zw, "homoglyphs": glyph}

def normalize(s):
    return normalize_with_map(s)[0]

URL_RE = re.compile(r"(?i)\bhttps?://\[[0-9a-f:.]+\][^\s<>\"')\]]*|\b(?:https?://|www\.)[^\s<>\"')\]]+")
SPACED_URL_RE = re.compile(r"(?i)\b(?:https?\s*:\s*/\s*/\s*|www\s*\.\s*)[a-z0-9-]+(?:\s*\.\s*[a-z0-9-]+)+(?:\s*/\s*[\w\-.?=&%~]+)*")
MULTI_TLDS = {  # common two-label public suffixes (a small subset of the Public Suffix List)
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "net.in", "org.in", "ac.in", "gov.in", "edu.in", "com.au", "net.au",
    "org.au", "co.jp", "ne.jp", "com.br", "com.cn", "com.sg", "com.my", "com.mx", "com.tr", "co.za", "co.nz", "co.kr",
}

def registered_domain(host):
    host = (host or "").lower().strip(".")
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
        return host
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])

def ip_host(host):
    """The dotted address if ``host`` is an IP literal in any form a browser accepts, else None.

    Browsers resolve inet_aton forms as well as dotted quads: ``3232238341``, ``0xC0A80A05`` and
    ``0300.0250.012.05`` all open 192.168.10.5, which phishing uses to hide a raw IP. IPv6 literals
    are returned as given."""
    host = host.strip("[]").lower()
    if ":" in host:
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError:
            return None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for p in parts:
        try:
            nums.append(int(p, 16) if p.startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p))
        except ValueError:
            return None
    # inet_aton: the last part fills the remaining bytes (a.b.c.d, a.b.cd, a.bcd, abcd)
    limits = [256] * (len(nums) - 1) + [256 ** (5 - len(nums))]
    if any(not 0 <= n < lim for n, lim in zip(nums, limits)):
        return None
    value = 0
    for n in nums[:-1]:
        value = value * 256 + n
    value = value * 256 ** (5 - len(nums)) + nums[-1]
    return str(ipaddress.IPv4Address(value))


def safe_urlparse(url):
    """``urlparse``, or None for a URL it rejects (an unclosed ``[`` raises "Invalid IPv6 URL").
    Mail is attacker-written, so one malformed link must not stop the whole analysis."""
    try:
        return urlparse(url)
    except ValueError:
        return None


def url_hostname(url):
    parsed = safe_urlparse(url)
    try:
        return (parsed.hostname or "").lower() if parsed else ""
    except ValueError:
        return ""


def extract_urls(norm_text):
    found, seen = [], set()
    for rx in (URL_RE, SPACED_URL_RE):
        for m in rx.finditer(norm_text):
            if any(a <= m.start() < b for a, b in seen):
                continue
            url = re.sub(r"\s+", "", m.group(0)).rstrip(".,;:!?")
            full = url if url.lower().startswith("http") else "http://" + url
            host = url_hostname(full)
            if "." not in host and not ip_host(host):
                continue
            seen.add((m.start(), m.end()))
            found.append({"url": url, "host": host, "domain": registered_domain(host),
                          "scheme": safe_urlparse(full).scheme if url.lower().startswith("http") else "", "span": (m.start(), m.end())})
    return found

ANCHOR_RE = re.compile(r"(?is)<a\b[^>]*?\bhref\s*=\s*[\"']?\s*([^\"'\s>]+)[^>]*>(.*?)</a\s*>")

def html_to_text(markup, anchors=None):
    """Strip tags but keep each link's href next to its text, so the URL agent still sees link targets.
    If a list is given as anchors, append {"text", "href"} for every link."""
    def keep(m):
        if anchors is not None:
            anchors.append({"text": unescape(re.sub(r"<[^>]+>", " ", m.group(2))).strip(), "href": unescape(m.group(1))})
        return f" {m.group(2)} [{m.group(1)}] "
    s = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", markup)
    s = ANCHOR_RE.sub(keep, s)
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"[ \t]+", " ", unescape(s))

FORM_RE = re.compile(r"(?is)<form\b([^>]*)>(.*?)</form\s*>")

def html_forms(markup):
    """Forms embedded in an HTML body: their action URL and whether they ask for a password."""
    return [{"action": (re.search(r"(?i)\baction\s*=\s*[\"']?([^\"'\s>]+)", m.group(1)) or [None, ""])[1],
             "password": bool(re.search(r"(?i)<input\b[^>]*\btype\s*=\s*[\"']?password", m.group(2)))}
            for m in FORM_RE.finditer(markup)]

def looks_like_raw_email(s):
    head = s[:3000]
    return bool(re.search(r"(?im)^from:\s.+$", head) and re.search(r"(?im)^(subject|to|received|message-id):\s", head))

HIDDEN_STYLE_RE = re.compile(
    r"(?is)<(\w+)\b[^>]*?(?:\bhidden\b|style\s*=\s*[\"'][^\"']*?(?:display\s*:\s*none|"
    r"visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|%)?\s*[;\"']|opacity\s*:\s*0(?:\.0+)?\s*[;\"']|"
    r"mso-hide\s*:\s*all|max-height\s*:\s*0)[^\"']*[\"'])[^>]*>(.*?)</\1\s*>")


_STYLED_RE = re.compile(r"(?is)<(\w+)\b[^>]*?style\s*=\s*([\"'])(.*?)\2[^>]*>(.*?)</\1\s*>")
_NAMED_COLOURS = {"white": "ffffff", "black": "000000"}


def _colour(value):
    """Normalise #fff, #ffffff, white and rgb(255,255,255) to six hex digits; None if unparsable."""
    v = value.strip().lower().replace("!important", "").strip()
    if v in _NAMED_COLOURS:
        return _NAMED_COLOURS[v]
    m = re.fullmatch(r"#([0-9a-f]{3}|[0-9a-f]{6})", v)
    if m:
        h = m.group(1)
        return "".join(c * 2 for c in h) if len(h) == 3 else h
    m = re.fullmatch(r"rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*(?:,\s*1(?:\.0+)?\s*)?\)", v)
    if m:
        return "".join(f"{min(int(x), 255):02x}" for x in m.groups())
    return None


def _same_colour_text(markup):
    """Text whose colour equals the background declared on the same element: white on white.

    Only a background on the *same* element counts. White text on its own is routine in legitimate
    mail (buttons, banners), and the background it sits on is usually set by an ancestor, which
    this cannot resolve, so it is deliberately not flagged.
    """
    out = []
    for m in _STYLED_RE.finditer(markup):
        decls = dict((k.strip().lower(), v) for k, _, v in
                     (d.partition(":") for d in m.group(3).split(";")) if v.strip())
        fg = _colour(decls.get("color", ""))
        bg = _colour(decls.get("background-color", decls.get("background", "")))
        if fg and fg == bg and m.group(4).strip():
            out.append(m.group(4))
    return out


def hidden_html_text(markup):
    """Text a mail client renders invisibly: display:none, zero font size, zero opacity, text in the
    same colour as its background, and the like.

    Phishing kits hide text to poison spam filters, and since 2023 to address the *AI* reading the
    email -- an instruction a human never sees is still in the context window of every LLM-based
    triage tool. The reader sees nothing; the model sees everything.
    """
    found = [m.group(2) for m in HIDDEN_STYLE_RE.finditer(markup) if m.group(2).strip()]
    found += [t for t in _same_colour_text(markup) if t not in found]
    return [re.sub(r"\s+", " ", html_to_text(t)).strip() for t in found]


def parse_input(raw):
    headers, attachments, anchors, forms, body = None, [], [], [], raw
    hidden = []
    if looks_like_raw_email(raw):
        msg = message_from_string(raw, policy=policy.default)
        from_name, from_addr = parseaddr(str(msg.get("From", "")))
        auth = str(msg.get("Authentication-Results", "") or "")
        res = lambda k: (re.search(rf"{k}=(\w+)", auth).group(1).lower() if re.search(rf"{k}=(\w+)", auth) else "none")
        headers = {"from_name": from_name, "from_addr": from_addr.lower(), "subject": str(msg.get("Subject", "")),
                   "reply_to": parseaddr(str(msg.get("Reply-To", "") or ""))[1].lower(),
                   "return_path": parseaddr(str(msg.get("Return-Path", "") or ""))[1].lower(),
                   "spf": res("spf"), "dkim": res("dkim"), "dmarc": res("dmarc"), "has_auth_header": bool(auth),
                   "threaded": bool(msg.get("In-Reply-To") or msg.get("References"))}
        texts, htmls = [], []
        for part in msg.walk():
            if part.is_multipart():
                continue
            if part.get_filename() or part.get_content_disposition() == "attachment":
                data = part.get_payload(decode=True) or b""
                attachments.append({"filename": part.get_filename() or "unnamed", "size": len(data),
                                    "sha256": hashlib.sha256(data).hexdigest()})
            elif part.get_content_type() == "text/plain":
                texts.append(part.get_content())
            elif part.get_content_type() == "text/html":
                forms += html_forms(part.get_content())
                hidden += hidden_html_text(part.get_content())
                htmls.append(html_to_text(part.get_content(), anchors))
        body = "\n".join(texts) or "\n".join(htmls)
        if headers["subject"]:
            body = headers["subject"] + "\n\n" + body
    norm, idx, obf = normalize_with_map(body)
    return {"body": body, "norm": norm, "idx": idx, "obfuscation": obf, "headers": headers,
            "attachments": attachments, "anchors": anchors, "forms": forms, "urls": extract_urls(norm),
            "hidden_text": [t for t in hidden if t]}
