"""Small synthetic messages that mimic patterns seen in the Nazario 2025 corpus (no real addresses beyond the corpus's own)."""
PHISH_DOCUSIGN = '''From: "DocuSign via Monkey" <no-reply@meltasventures.example>
To: jose@monkey.org
Subject: Complete via DocuSign: Signature required
Authentication-Results: mx.monkey.org; dkim=pass header.d=meltasventures.example; spf=pass smtp.mailfrom=meltasventures.example; dmarc=pass (policy=quarantine) header.from=meltasventures.example
Content-Type: text/html

<p>Hi jose, you have a document to sign.</p>
<a href="https://tamerlotfy-lms.example/0.html?id=1#am9zZUBtb25rZXkub3Jn">REVIEW DOCUMENTS</a>'''

PHISH_STORAGE = '''From: "monkey.org Storage" <support@fukushimaaction.example>
To: jose@monkey.org
Subject: Storage Full Notice - Action Required
Authentication-Results: mx.monkey.org; dkim=pass header.d=fukushimaaction.example; spf=pass; dmarc=pass (policy=none) header.from=fukushimaaction.example
Content-Type: text/html

<a href="Https://myfewo.example/help/#jose@monkey.org">Use free storage</a>'''

PHISH_FREEHOST = '''From: "monkey.org ADMIN" <admin@somewhere.example>
To: jose@monkey.org
Subject: Vacation plan
Authentication-Results: mx.monkey.org; spf=softfail; dkim=none; dmarc=none
Content-Type: text/html

<a href="https://coffee-certain-steed.glitch.me#jose@monkey.org">Vacation/Annual Leave Plan</a>'''

PHISH_ATTACH = '''From: "Email Server Administrator" <admin@uac.example>
To: jose@monkey.org
Subject: Undelivered Mails For monkey.org
Authentication-Results: mx.monkey.org; spf=pass; dkim=pass header.d=uac.example; dmarc=none
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="B"

--B
Content-Type: text/plain

You have 15 undelivered mails.
--B
Content-Type: text/html; name="Undelivered_report_details.html"
Content-Disposition: attachment; filename="Undelivered_report_details.html"

<html>form</html>
--B
Content-Type: application/pdf; name="Invoice.docx.pdf"
Content-Disposition: attachment; filename="Invoice.docx.pdf"

x
--B--
'''

LEGIT_NETFLIX = '''From: "Netflix" <info@account.netflix.com>
To: jose@monkey.org
Subject: Price update coming soon
Authentication-Results: mx.monkey.org; dkim=pass header.d=account.netflix.com; dkim=pass header.d=amazonses.com; spf=pass smtp.mailfrom=amazonses.com; dmarc=pass (policy=reject) header.from=netflix.com
Return-Path: <bounce@us-west-2.amazonses.com>
Content-Type: text/html

<a href="https://www.netflix.com/YourAccount">Account</a> <a href="https://help.netflix.com/en">Help</a>'''

OLD_NO_AUTH = '''From: sender@lists.example.org
To: list@lists.example.org
Subject: [Linux] kernel question
Content-Type: text/plain

Has anyone tried this patch? See http://lists.example.org/archive/123'''

MISMATCH_LINK = '''From: "PayPal Support" <service@paypa1-secure.example>
To: jose@monkey.org
Subject: Verify your account
Reply-To: collect@other.example
Authentication-Results: mx; spf=fail; dkim=none; dmarc=fail
Content-Type: text/html

<a href="http://203.0.113.9/login">https://www.paypal.com/verify</a>'''
