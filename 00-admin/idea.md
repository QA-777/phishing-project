# Project Idea: PhishTriage — Automated Phishing Triage Tool
Official Topic: Project 5 — Phishing Investigation & Email Threat Analysis

## 1. The Problem
SOC analysts spend significant time manually investigating every suspicious email across multiple disconnected services (headers, SPF/DKIM/DMARC, domain age, IP reputation, URL checks, and attachment hashes). This manual workflow is slow, repetitive, and inconsistent across analysts, causing triage bottlenecks during phishing campaigns.

## 2. The Solution
PhishTriage is a passive Python command-line tool that accepts a suspicious `.eml` file, automates 7 core triage checks, and generates a one-page explainable report containing a risk score (0-100), verdict, confidence level, defanged IOCs, MITRE ATT&CK hints, and recommended actions. The analyst reviews the report and keeps the final decision.

## 3. The 7 Automated Checks
1. Email headers & authentication (SPF, DKIM, DMARC, alignment, From/Reply-To/Return-Path mismatches)
2. IOC extraction & defanging (URLs, domains, IPs, attachment hashes)
3. Domain intelligence (RDAP age, Google DoH DNS, VirusTotal, urlscan Search)
4. IP reputation (AbuseIPDB, VirusTotal)
5. Attachment analysis (hash lookup first + local static checks; upload OFF by default and consent-gated)
6. Link & brand deception (lookalike domains, display text vs. actual URL, shorteners, IP literals)
7. Explainable heuristic scoring (0-100) + ATT&CK hints + recommended actions

## 4. Success Metrics (Measured in Evaluation)
- M1: >= 60% reduction in analyst attention time (manual stopwatch baseline vs. tool report review)
- M2: 7/7 checks automated
- M3: >= 5/6 verdict agreement with manual labels
- M4: 2/2 benign control emails scored < 30 (Low risk)
- M5: Proven passive safety via tcpdump/Wireshark capture (zero connections to email hosts, zero default uploads)

## 5. Scope Boundaries (What PhishTriage Will NOT Do)
- Never visits URLs or actively scans external hosts (enforced by EgressGuard)
- Never executes or extracts attachments
- No machine learning / black-box scoring
- No live mail-server integration (proposed as future work)
- No QR code or image OCR analysis
