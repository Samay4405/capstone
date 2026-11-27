from av.investigate.evidence import collect_evidence
from av.investigate.extract import parse_text
from av.investigate.tools.base import ToolContext, ev
from tests import fixtures as F


class FakeResolver:
    def __init__(self, txt=None, mx=True): self._txt, self._mx = txt or {}, mx
    def txt(self, name): return self._txt.get(name, [])
    def has_mx(self, name): return self._mx


class FakeWhois:
    def __init__(self, days): self.days = days
    def age_days(self, d): return self.days


class FakeIntel:
    def lookup(self, d): return [ev("intel", "vt_malicious", 7, f"VT flags {d}")]


def sigs(ctx, raw=F.PHISH_STORAGE):
    return {e.signal for e in collect_evidence(parse_text(raw), ctx)}


def test_offline_by_default_makes_no_online_evidence():
    assert not ({"dns_no_spf", "domain_age_lt30"} & sigs(ToolContext(online=False)))


def test_dns_no_spf_and_no_mx():
    ctx = ToolContext(online=True, resolver=FakeResolver(mx=False))
    assert {"dns_no_spf", "dns_no_mx", "dns_dmarc_none"} <= sigs(ctx)


def test_dmarc_reject_is_reassuring():
    ctx = ToolContext(online=True, resolver=FakeResolver({"_dmarc.fukushimaaction.example": ["v=DMARC1; p=reject"], "fukushimaaction.example": ["v=spf1 -all"]}))
    s = sigs(ctx); assert "dns_dmarc_reject" in s and "dns_no_spf" not in s


def test_young_domain():
    assert "domain_age_lt30" in sigs(ToolContext(online=True, whois=FakeWhois(9)))


def test_failed_lookup_is_unavailable_not_evidence():
    class Broken(FakeResolver):
        def txt(self, n): return None
    ev_ = collect_evidence(parse_text(F.PHISH_STORAGE), ToolContext(online=True, resolver=Broken()))
    bad = [e for e in ev_ if e.source == "dns"]
    assert bad and all(not e.available and e.weight == 0 for e in bad)


def test_blocklist_hit_works_offline():
    assert "blocklist_hit" in sigs(ToolContext(blocklist={"fukushimaaction.example"}))


def test_intel_client_evidence_included():
    assert "vt_malicious" in sigs(ToolContext(online=True, intel=[FakeIntel()]))
