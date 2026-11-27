| Test Case No | Description | Input | Desired Output | Result |
|---|---|---|---|---|
| TC01 | Brand display-name spoof | synthetic email fixture (TC01) | evidence signal `brand_display_mismatch` is produced | PASS |
| TC02 | Victim address base64-encoded in link | synthetic email fixture (TC02) | evidence signal `link_personalized` is produced | PASS |
| TC03 | Recipient address in URL fragment | synthetic email fixture (TC03) | evidence signal `link_personalized` is produced | PASS |
| TC04 | Free-hosting platform link | synthetic email fixture (TC04) | evidence signal `link_free_hosting` is produced | PASS |
| TC05 | Recipient-org impersonation in display name | synthetic email fixture (TC05) | evidence signal `impersonates_recipient_domain` is produced | PASS |
| TC06 | SPF softfail recorded | synthetic email fixture (TC06) | evidence signal `spf_softfail` is produced | PASS |
| TC07 | HTML attachment | synthetic email fixture (TC07) | evidence signal `attachment_html` is produced | PASS |
| TC08 | Double file extension | synthetic email fixture (TC08) | evidence signal `attachment_double_ext` is produced | PASS |
| TC09 | Link text shows a different host than href | synthetic email fixture (TC09) | evidence signal `link_text_href_mismatch` is produced | PASS |
| TC10 | Raw-IP link host | synthetic email fixture (TC10) | evidence signal `link_ip_host` is produced | PASS |
| TC11 | Reply-To differs from From | synthetic email fixture (TC11) | evidence signal `replyto_mismatch` is produced | PASS |
| TC12 | Lookalike brand domain | synthetic email fixture (TC12) | evidence signal `brand_domain_lookalike` is produced | PASS |
| TC13 | DKIM aligned with From (legit) | synthetic email fixture (TC13) | evidence signal `dkim_aligned` is produced | PASS |
| TC14 | All links match sender domain (legit) | synthetic email fixture (TC14) | evidence signal `links_match_sender` is produced | PASS |
| TC15 | ablation disables tool family | see tests/ | assertion holds | PASS |
| TC16 | authenticated phishing is uncertain and escalates to unmask | see tests/ | assertion holds | PASS |
| TC17 | blocklist hit works offline | see tests/ | assertion holds | PASS |
| TC18 | body only has no headers | see tests/ | assertion holds | PASS |
| TC19 | body only input still runs | see tests/ | assertion holds | PASS |
| TC20 | dmarc reject is reassuring | see tests/ | assertion holds | PASS |
| TC21 | dns no spf and no mx | see tests/ | assertion holds | PASS |
| TC22 | end to end phishing triggers unmask stub | see tests/ | assertion holds | PASS |
| TC23 | failed lookup is unavailable not evidence | see tests/ | assertion holds | PASS |
| TC24 | garbage llm output degrades | see tests/ | assertion holds | PASS |
| TC25 | headers and auth parsed | see tests/ | assertion holds | PASS |
| TC26 | health and analyze | see tests/ | assertion holds | PASS |
| TC27 | ids unique and stable | see tests/ | assertion holds | PASS |
| TC28 | intel client evidence included | see tests/ | assertion holds | PASS |
| TC29 | invalid citations are dropped and logged | see tests/ | assertion holds | PASS |
| TC30 | judge with no valid citation falls back to rules | see tests/ | assertion holds | PASS |
| TC31 | legit does not trigger unmask | see tests/ | assertion holds | PASS |
| TC32 | legit not flagged for brand | see tests/ | assertion holds | PASS |
| TC33 | links and attachments | see tests/ | assertion holds | PASS |
| TC34 | llm errors degrade to rules not crash | see tests/ | assertion holds | PASS |
| TC35 | low detector score skips investigate when gated | see tests/ | assertion holds | PASS |
| TC36 | offline by default makes no online evidence | see tests/ | assertion holds | PASS |
| TC37 | offline runs and is deterministic | see tests/ | assertion holds | PASS |
| TC38 | old mail without auth headers gets no header penalty | see tests/ | assertion holds | PASS |
| TC39 | redteam harness counts | see tests/ | assertion holds | PASS |
| TC40 | registered domain[a.b.example.com-example.com] | see tests/ | assertion holds | PASS |
| TC41 | registered domain[localhost-localhost] | see tests/ | assertion holds | PASS |
| TC42 | registered domain[m.shop.co.in-shop.co.in] | see tests/ | assertion holds | PASS |
| TC43 | registered domain[x.co.uk-x.co.uk] | see tests/ | assertion holds | PASS |
| TC44 | reports render | see tests/ | assertion holds | PASS |
| TC45 | risk verdicts[raw0-phishing] | see tests/ | assertion holds | PASS |
| TC46 | risk verdicts[raw1-phishing] | see tests/ | assertion holds | PASS |
| TC47 | risk verdicts[raw2-phishing] | see tests/ | assertion holds | PASS |
| TC48 | risk verdicts[raw3-legitimate] | see tests/ | assertion holds | PASS |
| TC49 | tfidf detector roundtrip | see tests/ | assertion holds | PASS |
| TC50 | unavailable evidence is never cited | see tests/ | assertion holds | PASS |
| TC51 | unknown auth when absent | see tests/ | assertion holds | PASS |
| TC52 | young domain | see tests/ | assertion holds | PASS |

Total: 52/52 passed
