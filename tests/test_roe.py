"""RoE perimeter tests: the gatekeeper must refuse anything outside the local lab.

Run: python -m unittest discover -s tests -v
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from roe import RoEViolation, is_allowed_host, validate_target  # noqa: E402


class RoePerimeterTest(unittest.TestCase):
    def test_loopback_hosts_allowed(self):
        for host in ("127.0.0.1", "localhost", "::1"):
            self.assertTrue(is_allowed_host(host), host)

    def test_host_only_subnet_allowed_q5(self):
        # Q5 confirmed (oui): 192.168.56.0/24 stays in scope per AGENTS.md/topology.
        self.assertTrue(is_allowed_host("192.168.56.10"))
        self.assertEqual(
            validate_target("http://192.168.56.10:3000/"),
            "http://192.168.56.10:3000/",
        )
        self.assertFalse(is_allowed_host("192.168.57.10"))

    def test_public_ip_refused(self):
        self.assertFalse(is_allowed_host("8.8.8.8"))
        with self.assertRaises(RoEViolation):
            validate_target("http://8.8.8.8:3000/")

    def test_dns_name_refused(self):
        self.assertFalse(is_allowed_host("example.com"))
        with self.assertRaises(RoEViolation):
            validate_target("http://example.com:3000/")

    def test_other_port_refused(self):
        with self.assertRaises(RoEViolation):
            validate_target("http://127.0.0.1:8080/")

    def test_path_traversal_refused(self):
        with self.assertRaises(RoEViolation):
            validate_target("http://127.0.0.1:3000/../etc/passwd")

    def test_credentials_refused(self):
        with self.assertRaises(RoEViolation):
            validate_target("http://user:pass@127.0.0.1:3000/")

    def test_scheme_refused(self):
        with self.assertRaises(RoEViolation):
            validate_target("ftp://127.0.0.1:3000/")

    def test_target_normalized(self):
        self.assertEqual(validate_target("http://127.0.0.1:3000"), "http://127.0.0.1:3000/")


if __name__ == "__main__":
    unittest.main()
