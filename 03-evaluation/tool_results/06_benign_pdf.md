# PhishTriage Report — 06_benign_pdf.eml
- **Verdict:** Low risk | **Score:** 0/100 | **Time:** 48.23s
- **Subject:** تأكيد طلبك للمنتج "Spotify Premium" / Your order confirmation for "Spotify Premium" | **From:** Spotify `<no-reply@spotify[.]com>`
- **Auth:** SPF=`pass`, DKIM=`pass`, DMARC=`pass`
- **ATT&CK:** None mapped
- **Recommended Action:** Low risk — close as benign after quick review.

## Findings (Score Breakdown)
| Indicator | Weight | Evidence |
|---|---|---|

## Extracted IOCs (Defanged)
- **Domains (6):** `aro[.]scdn[.]co`, `aro[.]spotify[.]s3[.]amazonaws[.]com`, `em[.]spotify[.]com`, `spotify[.]com`, `wl[.]spotify[.]com`, `www[.]w3[.]org`
- **Public IPs (1):** `208[.]117[.]51[.]103`
- **Attachments (SHA256):** `35c2ec95-573d-438b-95a9-6d0a1c5c1280.pdf` (`815f1a703c558bb6...`)

## Passive Safety Audit (`EgressGuard`)
- rdap (rdap.org) -> http_404
- virustotal (www.virustotal.com) -> ok
- urlscan (urlscan.io) -> ok
- rdap (rdap.org) -> ok
- virustotal (www.virustotal.com) -> ok
- urlscan (urlscan.io) -> ok
- rdap (rdap.org) -> cache_hit
- virustotal (www.virustotal.com) -> cache_hit
- urlscan (urlscan.io) -> cache_hit
- virustotal (www.virustotal.com) -> ok
- virustotal (www.virustotal.com) -> http_404
