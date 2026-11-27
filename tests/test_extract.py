import pytest
from av.investigate.extract import parse_text, registered_domain, from_body_only
from tests import fixtures as F


@pytest.mark.parametrize("host,exp", [("a.b.example.com", "example.com"), ("x.co.uk", "x.co.uk"), ("m.shop.co.in", "shop.co.in"), ("localhost", "localhost")])
def test_registered_domain(host, exp):
    assert registered_domain(host) == exp


def test_headers_and_auth_parsed():
    p = parse_text(F.LEGIT_NETFLIX)
    assert (p.spf, p.dkim, p.dmarc, p.dmarc_policy) == ("pass", "pass", "pass", "reject")
    assert "account.netflix.com" in p.dkim_domains and p.return_path_domain == "us-west-2.amazonses.com"
    assert p.from_display == "Netflix" and p.from_domain == "account.netflix.com"


def test_unknown_auth_when_absent():
    p = parse_text(F.OLD_NO_AUTH)
    assert p.spf == p.dkim == p.dmarc == "unknown"


def test_links_and_attachments():
    p = parse_text(F.PHISH_ATTACH)
    assert "Undelivered_report_details.html" in p.attachments and "Invoice.docx.pdf" in p.attachments
    q = parse_text(F.MISMATCH_LINK)
    assert q.links[0].host == "203.0.113.9" and q.links[0].text.startswith("https://www.paypal.com")


def test_body_only_has_no_headers():
    p = from_body_only("Visit http://evil.example/login now")
    assert not p.has_headers and p.links[0].host == "evil.example"
