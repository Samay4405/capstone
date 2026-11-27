"""Offline evidence from authentication headers (SPF/DKIM/DMARC as recorded by the receiving MTA) and sender fields."""
from __future__ import annotations
from ...knowledge import W
from ..extract import registered_domain as rd
from .base import ev


def run(p, ctx):
    if not p.has_headers:
        return []
    out = []
    if not p.from_domain:
        out.append(ev("headers", "empty_from_domain", p.from_addr or "<empty>", "Sender address has no domain"))
    if p.spf == p.dkim == p.dmarc == "unknown":
        out.append(ev("headers", "spf_none", None, "No SPF/DKIM/DMARC results were recorded by the receiving server", 0.0, available=False))
    for name, val in (("spf", p.spf), ("dkim", p.dkim), ("dmarc", p.dmarc)):
        if val == "unknown":
            continue
        key = f"{name}_{val}"
        out.append(ev("headers", key if key in W else f"{name}_none", val,
                      f"{name.upper()} result recorded by the receiving server: {val}"))
    frm = rd(p.from_domain)
    if p.dkim == "pass" and frm and any(rd(d) == frm for d in p.dkim_domains):
        out.append(ev("headers", "dkim_aligned", frm, f"DKIM signature domain aligns with the From domain ({frm})"))
    if p.return_path_domain and frm and rd(p.return_path_domain) != frm and "dkim_aligned" not in [e.signal for e in out]:
        out.append(ev("headers", "returnpath_mismatch", p.return_path_domain,
                      f"Return-Path domain {rd(p.return_path_domain)} differs from From domain {frm} and DKIM is not aligned"))
    if p.reply_to_domain and frm and rd(p.reply_to_domain) != frm:
        out.append(ev("headers", "replyto_mismatch", p.reply_to_domain,
                      f"Reply-To domain {rd(p.reply_to_domain)} differs from From domain {frm}"))
    return out
