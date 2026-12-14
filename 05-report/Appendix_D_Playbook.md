# Appendix C — One-Page Phishing Incident Response Playbook

**Trigger:** User reports a suspicious email via the "Report Phishing" button, or the email gateway raises an alert.

## 1. Automated Triage (First 2 Minutes)
1. Export the reported message as a raw `.eml` file inside the isolated analysis VM (never open in a mail client).
2. Run: `python3 phishtriage.py <reported.eml> --out triage_out`
3. Review the one-page `.md` report: verify verdict, risk score, authentication results, defanged IOCs, and ATT&CK hints.
4. **Analyst Decision:** Confirm phishing (`Likely malicious` / confirmed `Suspicious`) or close as benign (`Low risk` verified).

## 2. Containment by User Interaction
- **Branch A — Link Clicked Only (No Credentials Entered):**
  - Block the URL and domain at web proxy/DNS filter.
  - Check proxy and EDR logs for any secondary downloads or redirects.
  - Send brief awareness feedback to the user.
- **Branch B — Credentials Entered (or Compromised Account Suspected):**
  - Force immediate password reset and revoke all active sessions/refresh tokens.
  - Audit MFA devices, mailbox forwarding rules, inbox rules, and OAuth app grants.
  - Review sign-in logs for impossible travel or anomalous IPs.
- **Branch C — Attachment Opened / Executed:**
  - Isolate the endpoint immediately via EDR/network switch.
  - Collect volatile artifacts and hunt across all endpoints for the attachment SHA256 hash and contacted IOCs.
  - Reimage the workstation if persistence or malware execution is confirmed.

## 3. Eradication, Purge & Recovery
- Search and purge the phishing message from **all** user mailboxes (by Message-ID, Subject, and sender).
- Block verified sender domains, IPs, URLs, and attachment hashes on the Secure Email Gateway and firewall.

## 4. Reporting & Lessons Learned
- Log the incident ticket with defanged IOCs, MITRE ATT&CK techniques, and timeline (Time to Report / Time to Contain).
- Report external phishing infrastructure to abuse contacts (Google Safe Browsing, APWG, impersonated brand).
- Update PhishTriage thresholds/brand lists and user awareness training based on any new evasion techniques observed.
