# PhishTriage Report — 02_phish_attach.eml
- **Verdict:** Likely malicious | **Score:** 64/100 | **Time:** 62.98s
- **Subject:** Your payment could be returned as ... | **From:** Get Your YETI Beach Lounge Wagon #87 `<indiamoveasone@procam[.]in>`
- **Auth:** SPF=`pass`, DKIM=`pass`, DMARC=`pass`
- **ATT&CK:** T1566.002 — Spearphishing Link, T1566.001 — Spearphishing Attachment
- **Recommended Action:** Confirm phishing, purge from mailboxes, block sender/IOCs, check user clicks/credentials.

## Findings (Score Breakdown)
| Indicator | Weight | Evidence |
|---|---|---|
| `ALIGNMENT_FAIL` | +10 | from=procam[.]in vs spf=us-west-2[.]amazonses[.]com |
| `FROM_REPLYTO_MISMATCH` | +8 | procam[.]in != listmanage1[.]com |
| `FROM_RETURNPATH_MISMATCH` | +6 | procam[.]in != us-west-2[.]amazonses[.]com |
| `URL_TEXT_MISMATCH` | +15 | hxxp[:]//23nbpth9[.]r[.]us-west-2[.]awstrack[.]me/L0/%2F/1/0101019d4b1479a3-269efb56-d4f9-41b1-9f2d-ff3f851d0d4a-000000/FGkGvJNuQ9NnBLscqmDDXQyATiQ=473 |
| `VT_MALICIOUS_FILE` | +25 | phishing@pot.pdf: 1 engines |

## Extracted IOCs (Defanged)
- **Domains (5):** `23nbpth9[.]r[.]us-west-2[.]awstrack[.]me`, `listmanage1[.]com`, `procam[.]in`, `us-west-2[.]amazonses[.]com`, `www[.]njm[.]com`
- **Public IPs (1):** `54[.]240[.]57[.]30`
- **Attachments (SHA256):** `phishing@pot.pdf` (`3351250345e4b65b...`)

## Passive Safety Audit (`EgressGuard`)
- rdap (rdap.org) -> http_404
- virustotal (www.virustotal.com) -> ok
- urlscan (urlscan.io) -> ok
- rdap (rdap.org) -> ok
- virustotal (www.virustotal.com) -> ok
- urlscan (urlscan.io) -> ok
- rdap (rdap.org) -> ok
- virustotal (www.virustotal.com) -> ok
- urlscan (urlscan.io) -> ok
- virustotal (www.virustotal.com) -> ok
- virustotal (www.virustotal.com) -> ok
