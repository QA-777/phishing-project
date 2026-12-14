# PhishTriage Report — 01_phish_cred.eml
- **Verdict:** Suspicious | **Score:** 58/100 | **Time:** 63.34s
- **Subject:** YOUR UNCLAIMED FUND!!!  | **From:** Edwin Castro `<edwincastro@es-architect[.]com>`
- **Auth:** SPF=`none`, DKIM=`none`, DMARC=`none`
- **ATT&CK:** T1566.002 — Spearphishing Link, T1566 — Phishing (BEC / Freemail Reply-To Redirection)
- **Recommended Action:** Hold/quarantine and verify sender out-of-band.

## Findings (Score Breakdown)
| Indicator | Weight | Evidence |
|---|---|---|
| `DKIM_FAIL_OR_NONE` | +5 | dkim=none |
| `NO_VALID_AUTH` | +15 | spf=none, dkim!=pass, dmarc=none |
| `FROM_REPLYTO_MISMATCH` | +8 | es-architect[.]com != aliyun[.]com |
| `BEC_FREEMAIL_REPLYTO` | +20 | Reply-To redirects to aliyun[.]com |
| `SUBJECT_LURE` | +10 | Matched 'UNCLAIMED FUND' with unauthenticated/mismatched headers |

## Extracted IOCs (Defanged)
- **Domains (3):** `aliyun[.]com`, `es-architect[.]com`, `www[.]guinnessworldrecords[.]com`
- **Public IPs (2):** `147[.]78[.]103[.]229`, `70[.]32[.]122[.]70`
- **Attachments:** None

## Passive Safety Audit (`EgressGuard`)
- rdap (rdap.org) -> ok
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
