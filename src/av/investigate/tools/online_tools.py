"""Online OSINT evidence. All clients are injectable; every failure degrades to available=False (never to a guess)."""
from __future__ import annotations
import datetime as dt
import os
from ..extract import registered_domain as rd
from .base import ev


class DnsPythonResolver:
    def __init__(self, timeout=4.0):
        import dns.resolver
        self._r = dns.resolver.Resolver()
        self._r.lifetime = timeout

    def txt(self, name):
        import dns.exception
        import dns.resolver
        try:
            return ["".join(s.decode() for s in r.strings) for r in self._r.resolve(name, "TXT")]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException:
            return None

    def has_mx(self, name):
        import dns.exception
        import dns.resolver
        try:
            return len(list(self._r.resolve(name, "MX"))) > 0
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return False
        except dns.exception.DNSException:
            return None


class PythonWhois:
    def age_days(self, domain):
        try:
            import whois
            c = whois.whois(domain).creation_date
            c = c[0] if isinstance(c, list) else c
            return (dt.datetime.now() - c.replace(tzinfo=None)).days if c else None
        except Exception:
            return None


class VirusTotalIntel:
    """Needs VT_API_KEY (free key: virustotal.com). Public API is rate-limited to 4 requests/minute."""
    def lookup(self, domain):
        key = os.environ.get("VT_API_KEY")
        if not key:
            return [ev("intel", "vt_malicious", None, "VirusTotal not queried (no VT_API_KEY)", 0.0, available=False)]
        try:
            import requests
            r = requests.get(f"https://www.virustotal.com/api/v3/domains/{domain}", headers={"x-apikey": key}, timeout=10)
            r.raise_for_status()
            st = r.json()["data"]["attributes"]["last_analysis_stats"]
            bad = st.get("malicious", 0) + st.get("suspicious", 0)
            if bad:
                return [ev("intel", "vt_malicious", bad, f"VirusTotal: {bad} engines flag {domain}")]
            return [ev("intel", "vt_clean", 0, f"VirusTotal: 0 engines flag {domain}")]
        except Exception as e:
            return [ev("intel", "vt_malicious", None, f"VirusTotal lookup failed ({type(e).__name__})", 0.0, available=False)]


class UrlhausIntel:
    """Needs URLHAUS_AUTH_KEY (free abuse.ch Auth-Key). Note: URLhaus lists malware-distribution URLs, not only phishing."""
    def lookup(self, domain):
        key = os.environ.get("URLHAUS_AUTH_KEY")
        if not key:
            return [ev("intel", "urlhaus_hit", None, "URLhaus not queried (no URLHAUS_AUTH_KEY)", 0.0, available=False)]
        try:
            import requests
            r = requests.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": domain}, headers={"Auth-Key": key}, timeout=10)
            r.raise_for_status()
            j = r.json()
            if j.get("query_status") == "ok" and j.get("url_count", 0) not in (0, "0"):
                return [ev("intel", "urlhaus_hit", j.get("url_count"), f"URLhaus lists {j.get('url_count')} malicious URLs on {domain}")]
            return []
        except Exception as e:
            return [ev("intel", "urlhaus_hit", None, f"URLhaus lookup failed ({type(e).__name__})", 0.0, available=False)]


def run(p, ctx):
    out = []
    frm = rd(p.from_domain)
    link_domains = sorted({rd(l.host) for l in p.links if l.host})[:5]
    # local blocklist (works offline: OpenPhish / Phishing.Database snapshot)
    for d in ([frm] if frm else []) + link_domains:
        if d in ctx.blocklist or any(l.host in ctx.blocklist for l in p.links if rd(l.host) == d):
            out.append(ev("intel", "blocklist_hit", d, f"{d} appears in the local phishing blocklist"))
    if not ctx.online:
        return out
    if frm and ctx.resolver:
        spf = ctx.resolver.txt(frm)
        if spf is None:
            out.append(ev("dns", "dns_no_spf", None, f"DNS lookup for {frm} failed", 0.0, available=False))
        elif not any(t.lower().startswith("v=spf1") for t in spf):
            out.append(ev("dns", "dns_no_spf", frm, f"{frm} publishes no SPF record"))
        dm = ctx.resolver.txt("_dmarc." + frm)
        if dm is not None:
            rec = next((t for t in dm if t.lower().startswith("v=dmarc1")), "")
            if "p=reject" in rec.replace(" ", "").lower():
                out.append(ev("dns", "dns_dmarc_reject", frm, f"{frm} publishes DMARC p=reject"))
            elif not rec or "p=none" in rec.replace(" ", "").lower():
                out.append(ev("dns", "dns_dmarc_none", frm, f"{frm} has no enforcing DMARC policy"))
        mx = ctx.resolver.has_mx(frm)
        if mx is False:
            out.append(ev("dns", "dns_no_mx", frm, f"{frm} has no MX records (cannot receive replies)"))
    if ctx.whois:
        for d in ([frm] if frm else []) + link_domains[:2]:
            age = ctx.whois.age_days(d)
            if age is None:
                out.append(ev("whois", "domain_age_lt30", None, f"WHOIS age for {d} unavailable", 0.0, available=False))
                continue
            sig = "domain_age_lt30" if age < 30 else "domain_age_lt180" if age < 180 else "domain_age_lt365" if age < 365 else "domain_age_gt5y" if age > 1825 else None
            if sig:
                out.append(ev("whois", sig, age, f"{d} was registered {age} days ago"))
    for client in ctx.intel:
        for d in ([frm] if frm else []) + link_domains[:2]:
            out.extend(client.lookup(d))
    return out
