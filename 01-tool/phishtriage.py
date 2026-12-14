#!/usr/bin/env python3
"""
PhishTriage (v1.2) — Passive Automated Phishing Triage Tool
Covers 7 checks:
  1. Email headers & authentication (SPF, DKIM, DMARC, alignment, mismatches)
  2. IOC extraction & defanging (URLs, domains, IPs, attachment SHA256)
  3. Domain intelligence (RDAP age, VirusTotal, urlscan Search)
  4. IP reputation (VirusTotal, AbuseIPDB)
  5. Attachment analysis (VirusTotal SHA256 hash lookup only — no upload)
  6. Link & brand deception (lookalikes, text!=URL, shorteners, IP literals)
  7. Explainable heuristic scoring (0-100) + ATT&CK hints + recommended actions
"""

from __future__ import annotations

import argparse
import csv
import email
import hashlib
import ipaddress
import json
import os
import re
import time
from datetime import datetime, timezone
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
from urllib.parse import urlparse

import requests

# --- Config & Constants ---
PROVIDER_HOSTS = {"www.virustotal.com", "api.abuseipdb.com", "urlscan.io", "rdap.org"}
BRANDS = [
    "microsoft", "outlook", "paypal", "apple", "google", "amazon", "dhl",
    "fedex", "aramex", "netflix", "linkedin", "arabbank", "zain", "umniah",
]
# Legitimate cloud/CDN/ESP relay infrastructure (excluded from lookalike & noisy 1-engine VT domain hits)
TRUSTED_CDN = {
    "amazonaws.com", "amazonses.com", "awstrack.me", "cloudfront.net",
    "googleusercontent.com", "sendgrid.net", "sendgrid.info",
    "mandrillapp.com", "mailgun.org", "mailchimp.com", "mcsv.net",
    "list-manage.com", "rsgsv.net", "sparkpostmail.com", "postmarkapp.com",
}
FREEMAIL = {
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com",
    "proton.me", "protonmail.com", "icloud.com", "aol.com", "gmx.com",
    "yandex.com", "mail.ru", "zoho.com", "aliyun.com", "163.com", "qq.com",
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly"}
ABUSED_TLDS = {"tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "icu", "ru", "cn"}
MULTI_TLDS = {"co.uk", "com.au", "com.jo", "edu.jo", "gov.jo", "com.br", "com.cn", "gob.pe"}

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z0-9_-]+)", re.I)
PROP_RE = re.compile(r"\b(smtp\.mailfrom|header\.d|header\.from)\s*=\s*([^\s;()]+)", re.I)
LURE_RE = re.compile(
    r"(unclaimed\s+fund|account\s+suspended|verify\s+your\s+account|"
    r"urgent\s+action|wire\s+transfer|password\s+expir|claim\s+your\s+prize|"
    r"inheritance|lottery|!!!)",
    re.I,
)


def load_env(path: Path = Path(".env")) -> None:
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if "=" in line and not line.strip().startswith("#"):
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


# --- 2. Helpers: Defanging, Domain & IP Utilities ---
def defang(val: str) -> str:
    if not val:
        return ""
    s = re.sub(r"^http(s?)://", r"hxxp\1[:]//", val, flags=re.I)
    return s.replace(".", "[.]")


def reg_domain(host: str) -> str:
    h = host.strip().lower().strip(".")
    if not h or IP_RE.fullmatch(h):
        return h
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    return ".".join(parts[-3:]) if ".".join(parts[-2:]) in MULTI_TLDS else ".".join(parts[-2:])


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# --- 1. Email Headers & Authentication ---
def parse_email(eml_path: Path) -> Dict[str, Any]:
    raw = eml_path.read_bytes()
    msg = email.message_from_bytes(raw, policy=policy.default)
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_addr = parseaddr(str(msg.get("Reply-To", "")))
    _, ret_addr = parseaddr(str(msg.get("Return-Path", "")))

    def dom(addr: str) -> str:
        return addr.rsplit("@", 1)[-1].strip("> ").lower() if "@" in addr else ""

    auth = {"spf": ("none", ""), "dkim": "none", "dmarc": "none"}
    for hdr in msg.get_all("Authentication-Results", []):
        for seg in " ".join(str(hdr).split()).split(";"):
            m = AUTH_RE.search(seg)
            if not m:
                continue
            mech, res = m.group(1).lower(), m.group(2).lower()
            props = {k.lower(): v.strip('"<>') for k, v in PROP_RE.findall(seg)}
            if mech == "spf" and auth["spf"][0] == "none":
                mf = props.get("smtp.mailfrom", "")
                auth["spf"] = (res, dom(mf) if "@" in mf else mf.lower())
            elif mech == "dkim" and auth["dkim"] != "pass":
                auth["dkim"] = res
            elif mech == "dmarc" and auth["dmarc"] == "none":
                auth["dmarc"] = res

    ips: Set[str] = set()
    for hdr in msg.get_all("Received", []) + [str(msg.get("X-Originating-IP", ""))]:
        for ip in IP_RE.findall(str(hdr)):
            if is_public_ip(ip):
                ips.add(ip)

    text_body, html_body, attachments = [], [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ct = (part.get_content_type() or "").lower()
        fname = part.get_filename()
        if fname:
            data = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": fname,
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            })
        elif ct == "text/plain":
            text_body.append(part.get_content() if hasattr(part, "get_content") else "")
        elif ct == "text/html":
            html_body.append(part.get_content() if hasattr(part, "get_content") else "")

    return {
        "file": eml_path.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "subject": str(msg.get("Subject", "")),
        "from_name": from_name.strip(),
        "from_addr": from_addr.lower(),
        "from_domain": dom(from_addr),
        "reply_to": reply_addr.lower(),
        "reply_domain": dom(reply_addr),
        "return_path": ret_addr.lower(),
        "return_domain": dom(ret_addr),
        "auth": auth,
        "ips": sorted(ips),
        "text": "\n".join(text_body),
        "html": "\n".join(html_body),
        "attachments": attachments,
    }


# --- 2 & 6. IOC Extraction + Link & Brand Deception ---
class AnchorParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: List[Tuple[str, str]] = []
        self._href, self._txt, self._in_a = "", [], False

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            self._in_a, self._txt = True, []
            self._href = dict(attrs).get("href") or ""

    def handle_data(self, data: str) -> None:
        if self._in_a:
            self._txt.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_a:
            if self._href.lower().startswith(("http://", "https://")):
                self.links.append((self._href.strip(), " ".join("".join(self._txt).split())))
            self._in_a = False


def extract_and_check_links(em: Dict[str, Any]) -> Dict[str, Any]:
    parser = AnchorParser()
    try:
        parser.feed(em["html"])
    except Exception:
        pass

    urls, seen_u, domains = [], set(), set()
    for d in (em["from_domain"], em["reply_domain"], em["return_domain"]):
        if d:
            domains.add(d)

    raw_links = list(parser.links) + [(u.rstrip(".,;)"), "") for u in URL_RE.findall(em["text"] + " " + em["html"])]
    for url, text in raw_links:
        if url in seen_u:
            continue
        seen_u.add(url)
        host = (urlparse(url).hostname or "").lower()
        reg = reg_domain(host)
        flags = []
        if IP_RE.fullmatch(host):
            flags.append("URL_IP_LITERAL")
        elif host:
            domains.add(host)
            if reg in SHORTENERS:
                flags.append("URL_SHORTENER")
        if text:
            m = URL_RE.search(text)
            if m and reg_domain(urlparse(m.group(0)).hostname or "") != reg:
                flags.append("URL_TEXT_MISMATCH")
        urls.append({"url": url, "defanged": defang(url), "host": host, "flags": flags})

    # Lookalike brand checks (skip trusted CDN/cloud/ESP relay hosts)
    lookalikes = []
    homoglyph = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})
    for host in sorted(domains):
        reg = reg_domain(host)
        if reg in TRUSTED_CDN or IP_RE.fullmatch(host):
            continue
        sld = reg.split(".")[0]
        sub = host[: -len(reg)].rstrip(".") if host != reg else ""
        for b in BRANDS:
            if sld == b:
                continue
            if b in sub:
                lookalikes.append((host, "subdomain_trick", b))
            elif b in sld:
                lookalikes.append((host, "combosquat", b))
            elif sld.replace("rn", "m").translate(homoglyph) == b:
                lookalikes.append((host, "homoglyph", b))

    return {"urls": urls, "domains": sorted(domains), "lookalikes": lookalikes}


# --- 3, 4, 5. Passive Intel Client (EgressGuard + Cache + Rate Limit) ---
class PassiveIntel:
    def __init__(
        self,
        email_hosts: Set[str],
        cache_dir: Path = Path(".phishtriage_cache"),
        offline: bool = False,
        use_cache: bool = True,
    ):
        self.email_hosts = {h.lower() for h in email_hosts}
        self.cache_dir = cache_dir
        self.offline = offline
        self.use_cache = use_cache
        self.cache_dir.mkdir(exist_ok=True)
        self.vt_key = os.environ.get("VT_API_KEY", "").strip()
        self.ab_key = os.environ.get("ABUSEIPDB_API_KEY", "").strip()
        self.last_vt = 0.0
        self.log: List[str] = []

    def _get(self, provider: str, url: str, headers: Dict[str, str] | None = None, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        if self.offline:
            return {"status": "offline"}
        # EgressGuard: HTTPS-only + block any host found in the email
        p = urlparse(url)
        host = (p.hostname or "").lower()
        if p.scheme != "https" or (host in self.email_hosts and host not in PROVIDER_HOSTS):
            self.log.append(f"BLOCKED {provider}: {host}")
            return {"status": "blocked"}

        ckey = hashlib.sha256(f"{provider}:{url}:{params}".encode()).hexdigest()
        cfile = self.cache_dir / f"{ckey}.json"
        if self.use_cache and cfile.is_file() and time.time() - cfile.stat().st_mtime < 86400:
            self.log.append(f"{provider} ({host}) -> cache_hit")
            return json.loads(cfile.read_text(encoding="utf-8"))

        if provider == "virustotal":
            wait = 15.5 - (time.monotonic() - self.last_vt)
            if wait > 0:
                time.sleep(wait)
            self.last_vt = time.monotonic()

        try:
            r = requests.get(url, headers=headers, params=params, timeout=15)
            out = {"status": "ok", "body": r.json()} if r.status_code == 200 else {"status": f"http_{r.status_code}"}
            if r.status_code in (200, 404):
                cfile.write_text(json.dumps(out), encoding="utf-8")
            self.log.append(f"{provider} ({host}) -> {out['status']}")
            return out
        except Exception as exc:
            self.log.append(f"{provider} error: {exc}")
            return {"status": "error"}

    def domain_rdap_age(self, domain: str) -> int | None:
        res = self._get("rdap", f"https://rdap.org/domain/{domain}")
        for ev in res.get("body", {}).get("events", []):
            if ev.get("eventAction") == "registration":
                dt = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return max(0, (datetime.now(timezone.utc) - dt).days)
        return None

    def vt_lookup(self, kind: str, value: str) -> int | None:
        if not self.vt_key:
            return None
        res = self._get("virustotal", f"https://www.virustotal.com/api/v3/{kind}/{value}", headers={"x-apikey": self.vt_key})
        if res.get("status") != "ok":
            return None
        return int(res["body"].get("data", {}).get("attributes", {}).get("last_analysis_stats", {}).get("malicious", 0))

    def urlscan_malicious(self, domain: str) -> int:
        res = self._get("urlscan", "https://urlscan.io/api/v1/search/", params={"q": f"domain:{domain}", "size": 5})
        return sum(1 for x in res.get("body", {}).get("results", []) if x.get("verdicts", {}).get("overall", {}).get("malicious"))

    def abuseipdb_score(self, ip: str) -> int | None:
        if not self.ab_key:
            return None
        res = self._get("abuseipdb", "https://api.abuseipdb.com/api/v2/check",
                        headers={"Key": self.ab_key, "Accept": "application/json"},
                        params={"ipAddress": ip, "maxAgeInDays": 90})
        return int(res["body"]["data"]["abuseConfidenceScore"]) if res.get("status") == "ok" else None


# --- 7. Explainable Scoring + ATT&CK + Report ---
def analyze_file(eml_path: Path, out_dir: Path, offline: bool = False, use_cache: bool = True) -> Dict[str, Any]:
    t0 = time.perf_counter()
    em = parse_email(eml_path)
    ext = extract_and_check_links(em)
    intel = PassiveIntel(set(ext["domains"]) | set(em["ips"]), offline=offline, use_cache=use_cache)

    findings: List[Tuple[str, int, str]] = []  # (indicator, weight, evidence)
    spf_res, spf_dom = em["auth"]["spf"]
    dkim_res, dmarc_res = em["auth"]["dkim"], em["auth"]["dmarc"]
    from_reg = reg_domain(em["from_domain"])
    bec_detected = False

    # Check 1: Auth & Header mismatches
    if spf_res == "fail":
        findings.append(("SPF_FAIL", 15, "spf=fail"))
    elif spf_res == "softfail":
        findings.append(("SPF_SOFTFAIL", 8, "spf=softfail"))
    if dkim_res in ("fail", "none"):
        findings.append(("DKIM_FAIL_OR_NONE", 5, f"dkim={dkim_res}"))
    if dmarc_res == "fail":
        findings.append(("DMARC_FAIL", 15, "dmarc=fail"))
    if spf_res == "none" and dmarc_res == "none" and dkim_res != "pass":
        findings.append(("NO_VALID_AUTH", 15, "spf=none, dkim!=pass, dmarc=none"))
    if spf_res == "pass" and spf_dom and reg_domain(spf_dom) != from_reg:
        findings.append(("ALIGNMENT_FAIL", 10, f"from={defang(from_reg)} vs spf={defang(spf_dom)}"))
    if em["reply_domain"] and reg_domain(em["reply_domain"]) != from_reg:
        findings.append(("FROM_REPLYTO_MISMATCH", 8, f"{defang(from_reg)} != {defang(em['reply_domain'])}"))
        if from_reg not in FREEMAIL and reg_domain(em["reply_domain"]) in FREEMAIL:
            bec_detected = True
            findings.append(("BEC_FREEMAIL_REPLYTO", 20, f"Reply-To redirects to {defang(em['reply_domain'])}"))
    if em["return_domain"] and reg_domain(em["return_domain"]) != from_reg:
        findings.append(("FROM_RETURNPATH_MISMATCH", 6, f"{defang(from_reg)} != {defang(em['return_domain'])}"))
    if em["from_domain"] and em["from_domain"].rsplit(".", 1)[-1] in ABUSED_TLDS:
        findings.append(("SENDER_ABUSED_TLD", 10, defang(em["from_domain"])))

    # Gated social-engineering subject lure (only fires when auth/header anomaly already exists)
    if findings and LURE_RE.search(em["subject"]):
        m_lure = LURE_RE.search(em["subject"])
        findings.append(("SUBJECT_LURE", 10, f"Matched '{m_lure.group(0)}' with unauthenticated/mismatched headers"))

    # Check 6: Link & Brand Deception
    for host, kind, brand in ext["lookalikes"]:
        findings.append((f"LOOKALIKE_{kind.upper()}", 15, f"{defang(host)} targets {brand}"))
    for u in ext["urls"]:
        for fl in u["flags"]:
            findings.append((fl, 15 if fl == "URL_TEXT_MISMATCH" else 10, u["defanged"]))

    # Check 3: Domain Intelligence (max 5 unique registered domains; skip shared CDN/ESP relays for noisy VT hits)
    seen_reg: Set[str] = set()
    for d in ext["domains"]:
        r = reg_domain(d)
        if r in seen_reg or r in TRUSTED_CDN or len(seen_reg) >= 5:
            continue
        seen_reg.add(r)
        age = intel.domain_rdap_age(r)
        if age is not None and age < 30:
            findings.append(("NEW_DOMAIN", 15, f"{defang(r)} age={age}d"))
        vt_d = intel.vt_lookup("domains", r)
        if vt_d and vt_d >= 1:
            findings.append(("VT_MALICIOUS_DOMAIN", 25 if vt_d >= 3 else 12, f"{defang(r)}: {vt_d} engines"))
        us_m = intel.urlscan_malicious(r)
        if us_m > 0:
            findings.append(("URLSCAN_MALICIOUS", 20, f"{defang(r)}: {us_m} hits"))

    # Check 4: IP Reputation (max 3 public IPs)
    for ip in em["ips"][:3]:
        vt_i = intel.vt_lookup("ip_addresses", ip)
        if vt_i and vt_i >= 1:
            findings.append(("VT_MALICIOUS_IP", 20 if vt_i >= 3 else 10, f"{defang(ip)}: {vt_i} engines"))
        ab = intel.abuseipdb_score(ip)
        if ab and ab >= 25:
            findings.append(("ABUSEIPDB_HIT", 20 if ab >= 75 else 10, f"{defang(ip)}: {ab}%"))

    # Check 5: Attachment Hash Lookup (lookup-only, never uploads)
    strong_att = False
    for att in em["attachments"]:
        vt_f = intel.vt_lookup("files", att["sha256"])
        if vt_f and vt_f >= 1:
            if vt_f >= 5:
                strong_att = True
            findings.append(("VT_MALICIOUS_FILE", 40 if vt_f >= 5 else 25, f"{att['filename']}: {vt_f} engines"))

    # Check 7: Final Score, Verdict, ATT&CK, Actions
    score = min(100, sum(w for _, w, _ in findings))
    verdict = "Likely malicious" if (strong_att or score >= 60) else ("Suspicious" if score >= 30 else "Low risk")

    attack = []
    if score >= 30 or strong_att:
        if ext["urls"]:
            attack.append("T1566.002 — Spearphishing Link")
        if em["attachments"]:
            attack.append("T1566.001 — Spearphishing Attachment")
        if ext["lookalikes"]:
            attack.append("T1583.001 — Acquire Infrastructure: Domains / T1656 Impersonation")
        if bec_detected:
            attack.append("T1566 — Phishing (BEC / Freemail Reply-To Redirection)")

    action = (
        "Confirm phishing, purge from mailboxes, block sender/IOCs, check user clicks/credentials."
        if verdict == "Likely malicious"
        else ("Hold/quarantine and verify sender out-of-band." if verdict == "Suspicious" else "Low risk — close as benign after quick review.")
    )

    elapsed = round(time.perf_counter() - t0, 2)
    out_dir.mkdir(parents=True, exist_ok=True)
    md = [
        f"# PhishTriage Report — {em['file']}",
        f"- **Verdict:** {verdict} | **Score:** {score}/100 | **Time:** {elapsed}s",
        f"- **Subject:** {em['subject']} | **From:** {em['from_name']} `<{defang(em['from_addr'])}>`",
        f"- **Auth:** SPF=`{spf_res}`, DKIM=`{dkim_res}`, DMARC=`{dmarc_res}`",
        f"- **ATT&CK:** {', '.join(attack) or 'None mapped'}",
        f"- **Recommended Action:** {action}",
        "\n## Findings (Score Breakdown)",
        "| Indicator | Weight | Evidence |", "|---|---|---|",
    ] + [f"| `{fid}` | +{w} | {ev} |" for fid, w, ev in findings]

    md.append("\n## Extracted IOCs (Defanged)")
    md.append(f"- **Domains ({len(ext['domains'])}):** " + (", ".join(f"`{defang(d)}`" for d in ext["domains"][:10]) or "None"))
    md.append(f"- **Public IPs ({len(em['ips'])}):** " + (", ".join(f"`{defang(ip)}`" for ip in em["ips"][:10]) or "None"))
    if em["attachments"]:
        md.append("- **Attachments (SHA256):** " + ", ".join(f"`{a['filename']}` (`{a['sha256'][:16]}...`)" for a in em["attachments"]))
    else:
        md.append("- **Attachments:** None")

    md.append("\n## Passive Safety Audit (`EgressGuard`)")
    if offline:
        md.append("- Offline mode enabled: 0 outbound network requests.")
    elif intel.log:
        md.extend([f"- {entry}" for entry in intel.log])
    else:
        md.append("- 0 outbound network requests.")

    (out_dir / f"{eml_path.stem}.md").write_text("\n".join(md) + "\n", encoding="utf-8")

    return {"file": em["file"], "verdict": verdict, "score": score, "findings": len(findings), "seconds": elapsed}


def main() -> None:
    load_env()
    p = argparse.ArgumentParser(description="PhishTriage v1.2 — Passive Phishing Triage Tool")
    p.add_argument("target", type=Path, help="Single .eml file or folder of .eml files")
    p.add_argument("--out", type=Path, default=Path("out"), help="Output directory")
    p.add_argument("--offline", action="store_true", help="Skip live API lookups")
    p.add_argument("--no-cache", action="store_true", help="Bypass 24h local API cache")
    args = p.parse_args()

    files = [args.target] if args.target.is_file() else sorted(args.target.glob("*.eml"))
    rows = []
    for f in files:
        r = analyze_file(f, args.out, offline=args.offline, use_cache=not args.no_cache)
        rows.append(r)
        print(f"{r['file']:28s} | {r['verdict']:16s} | score={r['score']:3d} | {r['seconds']}s")

    if len(rows) > 1:
        with (args.out / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["file", "verdict", "score", "findings", "seconds"])
            w.writeheader()
            w.writerows(rows)


if __name__ == "__main__":
    main()