"""Static knowledge + tunable weights. Everything heuristic lives here so it can be reported and ablated."""

# brand keyword -> registered domains that legitimately send for it
BRAND_DOMAINS = {
    "docusign": {"docusign.com", "docusign.net"},
    "paypal": {"paypal.com", "paypal.de", "paypal.co.uk"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "office365.com", "outlook.com", "live.com", "msn.com"},
    "outlook": {"outlook.com", "microsoft.com", "office.com", "live.com"},
    "office365": {"microsoft.com", "office.com", "office365.com", "microsoftonline.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com", "jpmorganchase.com", "jpmchase.com"},
    "vanguard": {"vanguard.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazon.ca"},
    "apple": {"apple.com", "icloud.com", "me.com"},
    "google": {"google.com", "gmail.com", "googlemail.com", "youtube.com"},
    "dhl": {"dhl.com", "dhl.de"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "linkedin": {"linkedin.com"},
    "facebook": {"facebook.com", "facebookmail.com", "meta.com"},
    "instagram": {"instagram.com", "facebookmail.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "zoom": {"zoom.us"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "hsbc": {"hsbc.com", "hsbc.co.uk"},
    "sbi": {"sbi.co.in", "onlinesbi.com"},
    "hdfc": {"hdfcbank.com", "hdfcbank.net"},
    "icici": {"icicibank.com"},
}

FREEMAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "web.de"}

# Platforms that anyone can host a page on: very common for credential-harvesting pages
FREE_HOSTING_SUFFIXES = (
    "glitch.me", "replit.app", "repl.co", "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app",
    "firebaseapp.com", "github.io", "herokuapp.com", "weebly.com", "wixsite.com", "000webhostapp.com",
    "b-cdn.net", "trycloudflare.com", "ipfs.io", "dweb.link", "blogspot.com", "sites.google.com",
    "amazonaws.com", "blob.core.windows.net", "digitaloceanspaces.com", "r2.dev", "surge.sh",
)
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "t.ly"}
MULTIPART_TLDS = {"co.uk", "org.uk", "ac.uk", "gov.uk", "co.in", "org.in", "gov.in", "ac.in", "co.nz", "org.nz", "com.au",
                  "net.au", "org.au", "com.br", "com.cn", "co.jp", "co.za", "com.mx", "com.tr", "com.sg", "com.ru"}
RISKY_ATTACHMENT_EXT = {"html", "htm", "shtml", "svg", "xhtml"}
EXEC_EXT = {"exe", "scr", "js", "vbs", "bat", "cmd", "jar", "msi", "iso", "lnk", "hta"}

# Weights were lowered for returnpath_mismatch / link_insecure_http / links_differ_from_sender after scripts/eval_investigate.py
# showed they fire as often on legitimate mailing-list mail as on phishing (non-discriminative). Auth PASS weights are small
# because 88% of 2025 phishing passes SPF or DKIM (attackers authenticate their own domains).
# signal -> weight. Positive = suspicious. These are expert priors, NOT learned; the paper reports them as such
# and ablates them (see scripts/eval_investigate.py).
W = {
    "spf_fail": 0.6, "spf_softfail": 0.4, "spf_none": 0.2, "spf_pass": -0.05,
    "dkim_fail": 0.5, "dkim_none": 0.25, "dkim_pass": -0.05, "dkim_aligned": -0.1,
    "dmarc_fail": 0.6, "dmarc_none": 0.1, "dmarc_pass": -0.1,
    "returnpath_mismatch": 0.1, "replyto_mismatch": 0.3, "empty_from_domain": 0.6,
    "brand_display_mismatch": 0.7, "brand_domain_lookalike": 0.6, "impersonates_recipient_domain": 0.45,
    "freemail_brand_display": 0.4,
    "link_text_href_mismatch": 0.6, "link_personalized": 0.5, "link_free_hosting": 0.5, "link_ip_host": 0.6,
    "link_punycode": 0.4, "link_shortener": 0.3, "link_insecure_http": 0.05,
    "links_match_sender": -0.2, "links_differ_from_sender": 0.1,
    "attachment_html": 0.5, "attachment_double_ext": 0.5, "attachment_exec": 0.7,
    "dns_no_spf": 0.3, "dns_no_mx": 0.3, "dns_dmarc_reject": -0.2, "dns_dmarc_none": 0.15,
    "domain_age_lt30": 0.8, "domain_age_lt180": 0.5, "domain_age_lt365": 0.2, "domain_age_gt5y": -0.3,
    "blocklist_hit": 0.9, "urlhaus_hit": 0.9, "vt_malicious": 0.8, "vt_clean": -0.1,
}

# risk = sigmoid(K * sum(weights) - B); verdict thresholds
K, B = 1.6, 0.6
T_PHISH, T_LEGIT = 0.70, 0.35
