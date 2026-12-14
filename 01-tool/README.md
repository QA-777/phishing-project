# PhishTriage — Passive Automated Phishing Triage Tool

Built for **Cybersecurity Diploma — Project 5 (Phishing Investigation & Email Threat Analysis)**.
Single-file Python CLI (`phishtriage.py`, 442 lines) automating 7 passive SOC triage checks on `.eml` files.

## Safety Design (Passive by Default)
- **EgressGuard:** HTTPS-only; refuses any connection to hosts/IPs extracted from the email.
- **Lookup-only:** Attachments are hashed (SHA256) and queried on VirusTotal—never executed or uploaded.
- **Secrets hygiene:** API keys live only in `.env` (git-ignored).

## Quick Start
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Offline unit tests
python3 -m unittest test_phishtriage.py -v

# Analyze one .eml file (live APIs)
python3 phishtriage.py ../02-samples/02_phish_attach.eml --out out

# Batch analyze a folder (writes per-email .md reports + summary.csv)
python3 phishtriage.py ../02-samples --out ../03-evaluation/tool_results

# Offline mode (zero internet / zero API keys)
python3 phishtriage.py ../02-samples/02_phish_attach.eml --offline --out out
```
