#!/usr/bin/env python3
"""Offline unit & regression tests for PhishTriage v1.2."""

import tempfile
import unittest
from pathlib import Path

import phishtriage as pt


class TestPhishTriageV12(unittest.TestCase):
    def test_defang_and_reg_domain(self):
        self.assertEqual(pt.defang("https://evil.example.com/login"), "hxxps[:]//evil[.]example[.]com/login")
        self.assertEqual(pt.reg_domain("us-west-2.amazonses.com"), "amazonses.com")
        self.assertEqual(pt.reg_domain("mail.handpay.com.cn"), "handpay.com.cn")

    def test_egress_guard_blocks_email_hosts_and_http(self):
        with tempfile.TemporaryDirectory() as td:
            intel = pt.PassiveIntel({"attacker.example", "198.51.100.10"}, cache_dir=Path(td), offline=False)
            self.assertEqual(intel._get("test", "https://attacker.example/payload")["status"], "blocked")
            self.assertEqual(intel._get("test", "http://www.virustotal.com/api/v3/domains/test")["status"], "blocked")
            self.assertTrue(any("BLOCKED" in entry for entry in intel.log))

    def test_amazonses_not_flagged_as_lookalike(self):
        em = {
            "from_domain": "procam.in",
            "reply_domain": "listmanage1.com",
            "return_domain": "us-west-2.amazonses.com",
            "text": "",
            "html": '<a href="https://23nbpth9.r.us-west-2.awstrack.me/L0/test">https://real-yeti.com/claim</a>',
        }
        ext = pt.extract_and_check_links(em)
        self.assertEqual(ext["lookalikes"], [], "Legitimate Amazon SES/AWS relay must not trigger lookalike")
        self.assertIn("URL_TEXT_MISMATCH", ext["urls"][0]["flags"])

    def test_real_lookalike_still_caught(self):
        em = {
            "from_domain": "amazon-billing-verify.xyz",
            "reply_domain": "",
            "return_domain": "",
            "text": "",
            "html": "",
        }
        ext = pt.extract_and_check_links(em)
        self.assertTrue(any(kind == "combosquat" and brand == "amazon" for _, kind, brand in ext["lookalikes"]))

    def test_aliyun_freemail_and_subject_lure_fix_c01_false_negative(self):
        raw_eml = (
            "From: Edwin Castro <edwincastro@es-architect.com>\r\n"
            "Reply-To: edwin@aliyun.com\r\n"
            "Subject: YOUR UNCLAIMED FUND!!!\r\n"
            "Authentication-Results: mx.example.com; spf=none; dkim=none; dmarc=none\r\n"
            "\r\n"
            "Please reply to claim your funds.\r\n"
        )
        with tempfile.TemporaryDirectory() as td:
            eml = Path(td) / "01_phish_cred.eml"
            eml.write_text(raw_eml, encoding="utf-8")
            out = Path(td) / "out"
            res = pt.analyze_file(eml, out, offline=True)
            self.assertEqual(res["verdict"], "Suspicious")
            self.assertGreaterEqual(res["score"], 48)
            md_text = (out / "01_phish_cred.md").read_text(encoding="utf-8")
            self.assertIn("BEC_FREEMAIL_REPLYTO", md_text)
            self.assertIn("SUBJECT_LURE", md_text)
            self.assertIn("T1566 — Phishing (BEC / Freemail Reply-To Redirection)", md_text)

    def test_benign_authenticated_email_stays_zero(self):
        raw_eml = (
            "From: Spotify <no-reply@spotify.com>\r\n"
            "Return-Path: <no-reply@spotify.com>\r\n"
            "Subject: Your order confirmation for Spotify Premium\r\n"
            "Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=spotify.com; dkim=pass; dmarc=pass\r\n"
            "\r\n"
            "Thank you for your order.\r\n"
        )
        with tempfile.TemporaryDirectory() as td:
            eml = Path(td) / "06_benign.eml"
            eml.write_text(raw_eml, encoding="utf-8")
            out = Path(td) / "out"
            res = pt.analyze_file(eml, out, offline=True)
            self.assertEqual(res["score"], 0)
            self.assertEqual(res["verdict"], "Low risk")


if __name__ == "__main__":
    unittest.main()