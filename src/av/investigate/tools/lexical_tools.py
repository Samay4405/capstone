"""Offline evidence from names, links and attachments (the 'does this look like impersonation?' checks)."""
from __future__ import annotations
import base64
import ipaddress
import re
from ...knowledge import BRAND_DOMAINS, FREEMAIL, FREE_HOSTING_SUFFIXES, URL_SHORTENERS, RISKY_ATTACHMENT_EXT, EXEC_EXT
from ..extract import registered_domain as rd
from .base import ev


_LEET = str.maketrans({"1": "l", "0": "o", "3": "e", "5": "s", "4": "a", "7": "t", "@": "a", "$": "s"})


def _norm(text: str) -> str:
    """lower-case, undo common digit/symbol look-alikes (paypa1 -> paypal), keep letters only"""
    t = (text or "").lower().translate(_LEET).replace("rn", "m")
    return re.sub(r"[^a-z]", "", t)


def _brand_in(text: str):
    t = _norm(text)
    return [b for b in BRAND_DOMAINS if b in t]


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def run(p, ctx):
    out = []
    frm = rd(p.from_domain)
    # --- sender identity -----------------------------------------------------------------
    if p.has_headers and frm:
        for b in _brand_in(p.from_display):
            if frm not in BRAND_DOMAINS[b]:
                sig = "freemail_brand_display" if frm in FREEMAIL else "brand_display_mismatch"
                out.append(ev("lexical", sig, b, f"Display name mentions '{b}' but the sender domain is {frm}"))
                break
        label = _norm(frm.split(".")[0])
        for b in BRAND_DOMAINS:
            if b in label and frm not in BRAND_DOMAINS[b] and len(label) > len(b):
                out.append(ev("lexical", "brand_domain_lookalike", frm, f"Sender domain {frm} embeds the brand '{b}' but is not an official {b} domain"))
                break
        rcpt = rd(p.to_domain)
        if rcpt and frm != rcpt and rcpt.split(".")[0] in re.sub(r"[^a-z0-9.]", "", (p.from_display + " " + p.subject).lower()):
            out.append(ev("lexical", "impersonates_recipient_domain", rcpt,
                          f"Display name/subject references the recipient's own organisation ({rcpt}) but the sender is {frm}"))
    # --- links -------------------------------------------------------------------------------
    hosts = [l.host for l in p.links if l.host]
    to_b64 = base64.b64encode(p.to_addr.encode()).decode().rstrip("=")[:14] if p.to_addr else ""
    flagged = set()

    def once(sig, host, value, desc):
        if (sig, host) not in flagged:
            flagged.add((sig, host))
            out.append(ev("lexical", sig, value, desc))

    for l in p.links:
        h = l.host
        if not h:
            continue
        if l.text and re.match(r"https?://|www\.", l.text.strip(), re.I):
            shown = re.sub(r"^https?://", "", l.text.strip().lower()).split("/")[0]
            if shown and rd(shown) != rd(h):
                once("link_text_href_mismatch", h, l.href, f"Link text shows {shown} but points to {h}")
        if p.to_addr and (p.to_addr in l.href.lower() or (to_b64 and to_b64 in l.href)):
            once("link_personalized", h, h, f"Link to {h} embeds the recipient's address (credential-harvest pattern)")
        if any(h == s or h.endswith("." + s) for s in FREE_HOSTING_SUFFIXES):
            once("link_free_hosting", h, h, f"Link points to a free/anyone-can-host platform ({h})")
        if _is_ip(h):
            once("link_ip_host", h, h, f"Link uses a raw IP address ({h})")
        if "xn--" in h:
            once("link_punycode", h, h, f"Link host {h} uses punycode (possible homograph)")
        if rd(h) in URL_SHORTENERS:
            once("link_shortener", h, h, f"Link uses a URL shortener ({h})")
        if l.href.lower().startswith("http://"):
            once("link_insecure_http", h, h, f"Link {h} is not HTTPS")
    if hosts and p.has_headers and frm:
        if all(rd(h) == frm for h in hosts):
            out.append(ev("lexical", "links_match_sender", frm, "Every link points to the sender's own registered domain"))
        elif not any(rd(h) == frm for h in hosts):
            out.append(ev("lexical", "links_differ_from_sender", sorted({rd(h) for h in hosts})[:3], "No link points to the sender's registered domain"))
    # --- attachments --------------------------------------------------------------------
    for name in p.attachments:
        parts = name.lower().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in EXEC_EXT:
            out.append(ev("lexical", "attachment_exec", name, f"Executable-type attachment: {name}"))
        elif ext in RISKY_ATTACHMENT_EXT:
            out.append(ev("lexical", "attachment_html", name, f"HTML attachment (often a local credential-harvest form): {name}"))
        if len(parts) > 2 and parts[-2] in {"pdf", "docx", "doc", "xlsx", "jpg", "png"} and ext in {"pdf", "html", "htm", "exe", "scr", "zip"}:
            out.append(ev("lexical", "attachment_double_ext", name, f"Double file extension: {name}"))
    return out
