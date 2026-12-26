# ==========================================================
# BrokenLinkChecker (BLC)
# Developed by Ben Timothy
# GitHub    : https://github.com/BenTimothyM
# Portfolio : https://nneb.is-a.dev
# ==========================================================

"""Runnable self-checks: python tests/test_blc.py"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from blc import config, reporter, scanner, social  # noqa: E402


class _FakeResponse:
    def __init__(self, status=200, url="", body="", headers=None):
        self.status_code = status
        self.url = url
        self.encoding = "utf-8"
        self.headers = headers or {}
        self._body = body.encode("utf-8")

    def iter_content(self, chunk_size=8192, decode_unicode=False):
        yield self._body

    def close(self):
        pass


class _FakeSession:
    def __init__(self, response):
        self.response = response

    def get(self, url, **kwargs):
        return self.response


def _patch_resolver(func):
    original = social._resolve_host
    social._resolve_host = lambda host: (True, "")
    return original


class SocialTests(unittest.TestCase):
    def test_normalize_and_dedupe(self):
        self.assertEqual(
            social.normalize(
                "HTTPS://WWW.Facebook.com/MyPage/?utm_source=x&fbclid=y#frag"
            ),
            "https://www.facebook.com/MyPage",
        )
        links = social.unique_normalized(
            [
                "https://x.com/acme/",
                "http://X.com/acme",
                "https://twitter.com/acme?utm_medium=z",
                "https://x.com/acme",
            ]
        )
        self.assertEqual(
            links, ["https://x.com/acme", "http://x.com/acme", "https://twitter.com/acme"]
        )

    def test_extract_dedupes_socials(self):
        html = """
        <a href="https://twitter.com/acme/?utm_source=news">Twitter</a>
        <a href="https://twitter.com/acme#top">Twitter again</a>
        <a href="//facebook.com/acmepage">FB</a>
        <a href="https://example.com/about">internal</a>
        """
        links = social.extract(html, "https://example.com")
        self.assertEqual(
            links, ["https://twitter.com/acme", "https://facebook.com/acmepage"]
        )

    def test_bot_protection_is_unverified(self):
        original = _patch_resolver(social._resolve_host)
        try:
            for code in (403, 429):
                status, detail = social.validate(
                    "https://www.instagram.com/acme",
                    _FakeSession(_FakeResponse(code, "https://www.instagram.com/acme")),
                    10,
                )
                self.assertEqual(status, social.STATUS_UNVERIFIED)
                self.assertIn("BOT_PROTECTION", detail)
        finally:
            social._resolve_host = original

    def test_login_wall_is_unverified(self):
        original = _patch_resolver(social._resolve_host)
        try:
            response = _FakeResponse(
                200,
                "https://www.instagram.com/accounts/login/",
                "<html><body>Log in to continue</body></html>",
            )
            status, detail = social.validate(
                "https://www.instagram.com/acme", _FakeSession(response), 10
            )
            self.assertEqual(status, social.STATUS_UNVERIFIED)
            self.assertIn("LOGIN_WALL", detail)
        finally:
            social._resolve_host = original

    def test_not_found_body_is_invalid(self):
        original = _patch_resolver(social._resolve_host)
        try:
            response = _FakeResponse(
                200,
                "https://www.instagram.com/ghost",
                "<html><body>Sorry, this page isn't available.</body></html>",
            )
            status, detail = social.validate(
                "https://www.instagram.com/ghost", _FakeSession(response), 10
            )
            self.assertEqual(status, social.STATUS_INVALID)
            self.assertIn("PROFILE_NOT_FOUND", detail)
        finally:
            social._resolve_host = original

    def test_404_is_invalid(self):
        original = _patch_resolver(social._resolve_host)
        try:
            response = _FakeResponse(404, "https://x.com/ghost")
            status, detail = social.validate(
                "https://x.com/ghost", _FakeSession(response), 10
            )
            self.assertEqual(status, social.STATUS_INVALID)
            self.assertIn("HTTP 404", detail)
        finally:
            social._resolve_host = original

    def test_valid_profile(self):
        original = _patch_resolver(social._resolve_host)
        try:
            response = _FakeResponse(
                200, "https://github.com/ben", "<html><body>Ben profile</body></html>"
            )
            status, detail = social.validate(
                "https://github.com/ben", _FakeSession(response), 10
            )
            self.assertEqual(status, social.STATUS_VALID)
            self.assertIn("HTTP 200", detail)
        finally:
            social._resolve_host = original


class ReporterFilterTests(unittest.TestCase):
    def test_report_only_records_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.txt")
            rep = reporter.Reporter(path)
            rep.banner()
            rep.progress(1, 2, "https://clean.tld")
            rep.target_clean()
            rep.target_unreachable("https://dead.tld", "DNS_ERROR")
            rep.issue(
                "https://site.tld",
                scanner.LinkIssue(
                    url="https://cdn.x/old.js",
                    context="<script src>",
                    risk=config.RISK_CRITICAL,
                    detail="DNS_ERROR (NXDOMAIN)",
                ),
            )
            rep.issue(
                "https://site.tld",
                scanner.LinkIssue(
                    url="https://old.vendor/cb",
                    context="<form action>",
                    risk=config.RISK_MEDIUM_HIGH,
                    detail="HTTP 404",
                ),
            )
            rep.summary(2, 3, 2, 0.5)
            rep.close()

            with open(path, encoding="utf-8") as handle:
                content = handle.read()

            self.assertNotIn("[INFO]", content)
            self.assertNotIn("[WARN]", content)
            self.assertNotIn("Scanning:", content)
            self.assertIn("[CRITICAL] <script src>", content)
            self.assertIn("[MEDIUM] <form action>", content)
            self.assertIn("FINAL SUMMARY", content)
            self.assertIn("  CRITICAL             : 1", content)
            self.assertIn("  MEDIUM               : 1", content)
            self.assertIn("Targets scanned        : 2", content)


if __name__ == "__main__":
    unittest.main(verbosity=2)
