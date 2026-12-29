#!/usr/bin/env python3
import unittest
from scripts.sanitize_inputs import scrub_text


class TestSanitizeInputs(unittest.TestCase):
    def test_redacts_api_keys_and_tokens(self):
        raw = (
            "aws=AKIAIOSFODNN7EXAMPLE "
            "anthropic=sk-ant-api03-abcdefghijklmnopqrstuvwxyz "
            "gh=ghp_1234567890abcdefghijklmnopqrstuvwxyz"
        )
        cleaned, stats = scrub_text(raw)
        self.assertIn("[REDACTED_AWS_KEY]", cleaned)
        self.assertIn("[REDACTED_API_KEY]", cleaned)
        self.assertIn("[REDACTED_GH_TOKEN]", cleaned)
        self.assertEqual(stats["aws_access_key"], 1)
        self.assertEqual(stats["anthropic_or_openai_key"], 1)
        self.assertEqual(stats["github_pat"], 1)

    def test_redacts_rfc1918_and_internal_hosts_only(self):
        raw = "prod=10.24.18.42 lan=192.168.1.50 host=gw-01.corp loop=127.0.0.1 pub=8.8.8.8"
        cleaned, stats = scrub_text(raw)
        self.assertEqual(cleaned.count("[REDACTED_INTERNAL_IP]"), 2)
        self.assertIn("[REDACTED_INTERNAL_HOST]", cleaned)
        self.assertIn("127.0.0.1", cleaned)
        self.assertIn("8.8.8.8", cleaned)
        self.assertEqual(stats["rfc1918_ipv4"], 2)
        self.assertEqual(stats["internal_fqdn"], 1)

    def test_redacts_pem_private_key(self):
        raw = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc123secret\n-----END OPENSSH PRIVATE KEY-----"
        cleaned, stats = scrub_text(raw)
        self.assertEqual(cleaned, "[REDACTED_PRIVATE_KEY]")
        self.assertEqual(stats["private_key_block"], 1)


if __name__ == "__main__":
    unittest.main()
