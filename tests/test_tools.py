"""Unit tests for the offline evidence tools. Each parametrised row is one test case in the report's test-plan table."""
import pytest
from av.investigate.evidence import collect_evidence, risk_score, verdict_from_risk
from av.investigate.extract import parse_text
from av.schemas import PHISHING, LEGITIMATE
from tests import fixtures as F

CASES = [
    ("TC01", "Brand display-name spoof", F.PHISH_DOCUSIGN, "brand_display_mismatch"),
    ("TC02", "Victim address base64-encoded in link", F.PHISH_DOCUSIGN, "link_personalized"),
    ("TC03", "Recipient address in URL fragment", F.PHISH_STORAGE, "link_personalized"),
    ("TC04", "Free-hosting platform link", F.PHISH_FREEHOST, "link_free_hosting"),
    ("TC05", "Recipient-org impersonation in display name", F.PHISH_FREEHOST, "impersonates_recipient_domain"),
    ("TC06", "SPF softfail recorded", F.PHISH_FREEHOST, "spf_softfail"),
    ("TC07", "HTML attachment", F.PHISH_ATTACH, "attachment_html"),
    ("TC08", "Double file extension", F.PHISH_ATTACH, "attachment_double_ext"),
    ("TC09", "Link text shows a different host than href", F.MISMATCH_LINK, "link_text_href_mismatch"),
    ("TC10", "Raw-IP link host", F.MISMATCH_LINK, "link_ip_host"),
    ("TC11", "Reply-To differs from From", F.MISMATCH_LINK, "replyto_mismatch"),
    ("TC12", "Lookalike brand domain", F.MISMATCH_LINK, "brand_domain_lookalike"),
    ("TC13", "DKIM aligned with From (legit)", F.LEGIT_NETFLIX, "dkim_aligned"),
    ("TC14", "All links match sender domain (legit)", F.LEGIT_NETFLIX, "links_match_sender"),
]


@pytest.mark.parametrize("tc,desc,raw,signal", CASES, ids=[c[0] for c in CASES])
def test_signal_fires(tc, desc, raw, signal):
    sigs = {e.signal for e in collect_evidence(parse_text(raw))}
    assert signal in sigs


def test_legit_not_flagged_for_brand():
    sigs = {e.signal for e in collect_evidence(parse_text(F.LEGIT_NETFLIX))}
    assert "brand_display_mismatch" not in sigs and "link_free_hosting" not in sigs


def test_old_mail_without_auth_headers_gets_no_header_penalty():
    ev = collect_evidence(parse_text(F.OLD_NO_AUTH))
    assert all(e.weight == 0 for e in ev if e.source == "headers")
    assert any(not e.available for e in ev)


@pytest.mark.parametrize("raw,exp", [(F.PHISH_DOCUSIGN, PHISHING), (F.PHISH_FREEHOST, PHISHING), (F.MISMATCH_LINK, PHISHING),
                                     (F.LEGIT_NETFLIX, LEGITIMATE)])
def test_risk_verdicts(raw, exp):
    assert verdict_from_risk(risk_score(collect_evidence(parse_text(raw)))) == exp


def test_ids_unique_and_stable():
    ev = collect_evidence(parse_text(F.PHISH_ATTACH))
    assert [e.id for e in ev] == [f"E{i:02d}" for i in range(1, len(ev) + 1)]


def test_ablation_disables_tool_family():
    ev = collect_evidence(parse_text(F.PHISH_DOCUSIGN), disabled={"lexical"})
    assert all(e.source != "lexical" for e in ev)
