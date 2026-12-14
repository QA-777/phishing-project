# PhishTriage Report — 03_phish_bec.eml
- **Verdict:** Suspicious | **Score:** 33/100 | **Time:** 47.62s
- **Subject:** Rp | **From:** Ms.Yuliia `<00001795@ipresspublicas[.]gob[.]pe>`
- **Auth:** SPF=`pass`, DKIM=`none`, DMARC=`bestguesspass`
- **ATT&CK:** T1566 — Phishing (BEC / Freemail Reply-To Redirection)
- **Recommended Action:** Hold/quarantine and verify sender out-of-band.

## Findings (Score Breakdown)
| Indicator | Weight | Evidence |
|---|---|---|
| `DKIM_FAIL_OR_NONE` | +5 | dkim=none |
| `FROM_REPLYTO_MISMATCH` | +8 | ipresspublicas[.]gob[.]pe != gmail[.]com |
| `BEC_FREEMAIL_REPLYTO` | +20 | Reply-To redirects to gmail[.]com |

## Extracted IOCs (Defanged)
- **Domains (2):** `gmail[.]com`, `ipresspublicas[.]gob[.]pe`
- **Public IPs (2):** `154[.]6[.]94[.]13`, `190[.]119[.]129[.]184`
- **Attachments:** None

## Passive Safety Audit (`EgressGuard`)
- rdap (rdap.org) -> ok
- virustotal (www.virustotal.com) -> ok
- urlscan (urlscan.io) -> ok
- rdap (rdap.org) -> http_404
- virustotal (www.virustotal.com) -> ok
- urlscan (urlscan.io) -> ok
- virustotal (www.virustotal.com) -> ok
- virustotal (www.virustotal.com) -> ok
