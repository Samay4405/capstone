"""Raw RFC-822 message -> ParsedEmail. Pure standard library + BeautifulSoup; no network."""
from __future__ import annotations
import email
import re
from email import policy
from email.utils import parseaddr
from urllib.parse import urlparse
from bs4 import BeautifulSoup
from ..knowledge import MULTIPART_TLDS
from ..schemas import ParsedEmail, Link

_URL = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)


def host_of(url: str) -> str:
    """Hostname or '' - never raises (real-world mail contains malformed URLs such as 'http://[bad')."""
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def registered_domain(host: str) -> str:
    host = (host or "").lower().strip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    return ".".join(parts[-3:]) if ".".join(parts[-2:]) in MULTIPART_TLDS else ".".join(parts[-2:])


def _domain(addr: str) -> str:
    return addr.split("@", 1)[1].lower().strip(">") if "@" in addr else ""


def _auth(msg) -> dict:
    """Use the FIRST Authentication-Results header (added by our own receiving MTA); fall back to Received-SPF."""
    ar = msg.get("Authentication-Results") or ""
    # "unknown" = the receiving server recorded nothing (e.g. 2002 corpora). That is NOT the same as "none" (checked, no result).
    out = {"spf": "unknown" if not (ar or msg.get("Received-SPF")) else "none",
           "dkim": "unknown" if not ar else "none", "dmarc": "unknown" if not ar else "none",
           "dkim_domains": [], "dmarc_policy": ""}
    for k in ("spf", "dmarc"):
        m = re.search(rf"\b{k}=(\w+)", ar, re.I)
        if m:
            out[k] = m.group(1).lower()
    dk = re.findall(r"\bdkim=(\w+)", ar, re.I)
    if dk:
        out["dkim"] = "pass" if "pass" in [d.lower() for d in dk] else dk[0].lower()
    out["dkim_domains"] = [d.lower() for d in re.findall(r"header\.d=([\w.-]+)", ar, re.I)]
    m = re.search(r"policy=(\w+)", ar, re.I)
    out["dmarc_policy"] = m.group(1).lower() if m else ""
    if out["spf"] in ("none", "unknown"):
        m = re.match(r"\s*(\w+)", msg.get("Received-SPF") or "")
        if m:
            out["spf"] = m.group(1).lower()
    return out


def _body(msg):
    plain, html, links, atts = [], [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = part.get_filename()
        if name:
            atts.append(str(name))
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            content = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        if ctype == "text/plain":
            plain.append(content)
        elif ctype == "text/html":
            html.append(content)
    for h in html:
        soup = BeautifulSoup(h, "lxml")
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            if href.lower().startswith(("http://", "https://")):
                links.append(Link(a.get_text(" ", strip=True)[:200], href, host_of(href)))
    text = " ".join(plain).strip() or " ".join(BeautifulSoup(h, "lxml").get_text(" ", strip=True) for h in html)
    seen = {l.href for l in links}
    for u in _URL.findall(" ".join(plain) + " " + " ".join(html)):
        u = u.rstrip(".,;")
        if u not in seen:
            seen.add(u)
            links.append(Link("", u, host_of(u)))
    return " ".join(text.split()), links, atts


def parse_message(msg) -> ParsedEmail:
    disp, addr = parseaddr(str(msg.get("From", "") or ""))
    rp = parseaddr(str(msg.get("Return-Path", "") or ""))[1]
    rt = parseaddr(str(msg.get("Reply-To", "") or ""))[1]
    to = parseaddr(str(msg.get("To", "") or ""))[1]
    text, links, atts = _body(msg)
    a = _auth(msg)
    return ParsedEmail(
        subject=str(msg.get("Subject", "") or ""), from_display=disp, from_addr=addr.lower(), from_domain=_domain(addr),
        return_path=rp, return_path_domain=_domain(rp), reply_to=rt, reply_to_domain=_domain(rt),
        to_addr=to.lower(), to_domain=_domain(to), date=str(msg.get("Date", "") or ""),
        message_id=str(msg.get("Message-ID", "") or ""), links=links, text=text, attachments=atts,
        has_headers=bool(msg.get("From")), **a)


def parse_bytes(raw: bytes) -> ParsedEmail:
    return parse_message(email.message_from_bytes(raw, policy=policy.default))


def parse_text(raw: str) -> ParsedEmail:
    return parse_bytes(raw.encode("utf-8", "replace"))


def from_body_only(text: str, subject: str = "") -> ParsedEmail:
    """For corpora without headers (e.g. PhishFuzzer JSON): header/DNS tools abstain; lexical tools still run on links."""
    links = [Link("", u.rstrip(".,;"), host_of(u.rstrip(".,;"))) for u in _URL.findall(text)]
    return ParsedEmail(subject=subject, text=" ".join(text.split()), links=links, has_headers=False)
