"""Unit tests for passive_controls parsing (no network).

Run: python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from passive_controls import parse_set_cookie, summarize  # noqa: E402


class ParseSetCookieTest(unittest.TestCase):
    def test_no_cookie_header(self):
        self.assertEqual(parse_set_cookie({"Server": "nginx"}), [])

    def test_cookie_flags_parsed(self):
        cookies = parse_set_cookie({"set-cookie": "session=abc; Path=/; HttpOnly; Secure; SameSite=Lax"})
        self.assertEqual(len(cookies), 1)
        self.assertEqual(cookies[0]["name"], "session")
        self.assertTrue(cookies[0]["httponly"])
        self.assertTrue(cookies[0]["secure"])
        self.assertEqual(cookies[0]["samesite"], "Lax")

    def test_cookie_without_flags(self):
        cookies = parse_set_cookie({"Set-Cookie": "token=xyz; Path=/"})
        self.assertFalse(cookies[0]["httponly"])
        self.assertFalse(cookies[0]["secure"])
        self.assertIsNone(cookies[0]["samesite"])

    def test_summarize_case_insensitive_headers(self):
        record = {
            "label": "t", "url": "http://127.0.0.1:3000", "status_code": 200,
            "server": "nginx", "missing_expected": [], "body_sha256": "abc",
            "headers": {"Content-Security-Policy": "default-src 'self'", "Server": "nginx"},
        }
        s = summarize(record)
        self.assertEqual(s["csp"], "default-src 'self'")
        self.assertFalse(s["hsts_present"])
        self.assertEqual(s["cookies"], [])


if __name__ == "__main__":
    unittest.main()
