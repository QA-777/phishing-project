# PhishTriage — Passive Automated Phishing Triage Tool (v1.2)

A lightweight, passive Python CLI built for **Tier-1 SOC analysts** to automate initial phishing email triage (`.eml` files) into explainable, one-page Markdown reports with defanged IOCs, MITRE ATT&CK mappings, and an inline `EgressGuard` audit log.

**Team:** Qasem Abu AlQasem · Abdelrhman Banysalamih · Momen Masa'deh  
**Supervisor:** Eng. Hafsa Alshamailah  
**Track:** Cybersecurity Diploma — Phishing Investigation & Email Threat Analysis

---

## Key Evaluation Results (v1.2)

| Metric | Result |
| :--- | :--- |
| **Classification Accuracy (M3)** | **6 / 6 (100%)** — 0 False Positives, 0 False Negatives |
| **Benign Control Score (M4)** | **0 / 100** on both regional benign emails (Samsung Levant Arabic + Spotify PDF) |
| **Analyst Time Saved (M1)** | **93.0% faster (14.4×)** — 13m 24s manual avg → 55.9s automated live avg |
| **Automated Checks (M2)** | **7 / 7** passive SOC checks in a single command |
| **Passive Safety Verification (M5)** | Enforced by `EgressGuard` + verified by **6/6 offline unit tests in 0.006s** |

### Live 6-Email Benchmark Summary

| Sample | Category | Auth (SPF / DKIM / DMARC) | Score | Verdict |
| :--- | :--- | :--- | :---: | :--- |
| `01_phish_cred.eml` | Credential Lure | `none / none / none` | **58/100** | Suspicious |
| `02_phish_attach.eml` | Authenticated ESP + PDF | `pass / pass / pass` | **64/100** | Likely malicious |
| `03_phish_bec.eml` | Compromised-Account BEC | `pass / none / bestguesspass` | **33/100** | Suspicious |
| `04_phish_local.eml` | Brand Phishing | `none / fail / none` | **30/100** | Suspicious |
| `05_benign_newsletter.eml` | Benign (Arabic Newsletter) | `pass / pass / pass` | **0/100** | Low risk |
| `06_benign_pdf.eml` | Benign (PDF Receipt) | `pass / pass / pass` | **0/100** | Low risk |

---

## Passive-by-Design Security (`EgressGuard`)

- **Strict Host Allowlisting:** `EgressGuard` enforces HTTPS-only requests and blocks any outbound connection to domains or IPs extracted from the email—allowing only passive threat-intel APIs (`rdap.org`, `virustotal.com`, `urlscan.io`, `abuseipdb.com`).
- **Hash-Only Attachment Inspection:** Attachments are hashed locally (`SHA-256`) and queried by hash only—never executed or uploaded to public sandboxes.
- **Defanged IOCs & Audit Trail:** All URLs, domains, and IPs are defanged (`hxxp[:]//`, `[.]`) in reports, and every report includes an inline `EgressGuard` audit log.
- **Offline Support:** Full local header, authentication, link, brand, and heuristic analysis works without internet via `--offline`.

---

## Repository Structure

```text
phishing-project/
├── 00-admin/            # Project scope and idea definition (idea.md)
├── 01-tool/             # PhishTriage v1.2 CLI, offline tests, requirements, .env.example
├── 02-samples/          # Dataset metadata & SHA-256 hashes (samples.csv; raw .eml excluded)
├── 03-evaluation/       # M1 stopwatch baseline (manual_times.csv) & v1.2 tool_results/
├── 04-environment/      # Lab OS, Python, and tool versions (E-ENV-01_versions.txt)
└── 05-report/           # SOC Tier-1 Response Playbook (Appendix_D_Playbook.md)
```

> **Security & Privacy Note:** Private API keys (`.env`), virtual environments (`.venv/`), local caches, and raw malicious `.eml` files are intentionally excluded via `.gitignore`.

---

## Quick Start

```bash
cd 01-tool
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1. Configure your API keys (optional — needed only for live threat-intel lookups)
cp .env.example .env

# 2. Run the 6 offline safety & regression unit tests
python3 -m unittest test_phishtriage.py -v

# 3. Triage a single email or an entire folder
python3 phishtriage.py path/to/email.eml --out out
python3 phishtriage.py path/to/folder --out out

# 4. Run fully offline (zero internet / zero API keys) or bypass local cache
python3 phishtriage.py path/to/email.eml --offline --out out
python3 phishtriage.py path/to/email.eml --no-cache --out out
```

---

## Dataset Attribution

Phishing `.eml` test samples were sourced from the public [`rf-peixoto/phishing_pot`](https://github.com/rf-peixoto/phishing_pot) dataset (not redistributed in this repository). Benign control samples were sanitized regional emails (Samsung Electronics Levant and Spotify).
