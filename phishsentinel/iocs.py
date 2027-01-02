"""Indicators of compromise from a parsed email, defanged so they can be pasted into tickets and chats safely."""
import re

from .text import ip_host


def defang(indicator):
    """http://a.example.com/x -> hxxp://a[.]example[.]com/x ; user@example.com -> user@example[.]com ;
    2001:db8::1 -> 2001[:]db8[:][:]1"""
    s = re.sub(r"(?i)^http", "hxxp", indicator)
    head, sep, rest = s.partition("://")
    if not sep:
        head, rest = "", s
    host, slash, path = rest.partition("/")
    bracketed = re.match(r"\[([^\]]+)\]", host)  # an IPv6 host in a URL, optionally with a port
    bare = bracketed.group(1) if bracketed else host
    if ":" in bare and ip_host(bare):
        host = host.replace(bare, bare.replace(":", "[:]"), 1)
    return f"{head}{sep}{host.replace('.', '[.]')}{slash}{path}"


def extract_iocs(email, defanged=True):
    f = defang if defanged else (lambda x: x)
    urls = [u["url"] for u in email["urls"]] + [a["href"] for a in email.get("anchors", []) if "//" in a["href"]]
    # An IP host is an IP indicator, not a domain, and is listed in its decoded form: a link to
    # http://0xC0A80A05/ is a link to 192.168.10.5.
    ips = [ip_host(u["host"]) for u in email["urls"]]
    h = email["headers"] or {}
    return {
        "urls": [f(u) for u in dict.fromkeys(urls)],
        "domains": [f(d) for d in dict.fromkeys(u["domain"] for u, ip in zip(email["urls"], ips) if not ip)],
        "ips": [f(x) for x in dict.fromkeys(ip for ip in ips if ip)],
        "senders": [f(a) for a in dict.fromkeys(a for a in (h.get("from_addr"), h.get("reply_to"), h.get("return_path")) if a)],
        "attachments": [{"filename": a["filename"], "sha256": a["sha256"]} for a in email["attachments"]],
    }
