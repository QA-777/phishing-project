# PhishTriage Report — 04_phish_local.eml
- **Verdict:** Suspicious | **Score:** 30/100 | **Time:** 63.91s
- **Subject:** rodrigo-f-p ⭐ 4.7/5 Rating: OKX Web3 Extension on Chrome Web Store | **From:** OKX Extension `<hpaymonitorplatform@handpay[.]com[.]cn>`
- **Auth:** SPF=`none`, DKIM=`fail`, DMARC=`none`
- **ATT&CK:** T1566.002 — Spearphishing Link
- **Recommended Action:** Hold/quarantine and verify sender out-of-band.

## Findings (Score Breakdown)
| Indicator | Weight | Evidence |
|---|---|---|
| `DKIM_FAIL_OR_NONE` | +5 | dkim=fail |
| `NO_VALID_AUTH` | +15 | spf=none, dkim!=pass, dmarc=none |
| `SENDER_ABUSED_TLD` | +10 | handpay[.]com[.]cn |

## Extracted IOCs (Defanged)
- **Domains (2):** `chromewebstore[.]google[.]com`, `handpay[.]com[.]cn`
- **Public IPs (5):** `15[.]21[.]181[.]10`, `15[.]21[.]181[.]6`, `15[.]21[.]202[.]9`, `180[.]168[.]61[.]82`, `5[.]188[.]28[.]177`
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
- virustotal (www.virustotal.com) -> ok
