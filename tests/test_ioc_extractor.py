import unittest
from pathlib import Path

from ioc_extractor import extract_iocs

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_apk_scam_messy.log"
RAW_FIELD_TOKENS = (
    "raw.text",
    "raw.line",
    "raw.timestamp",
    "raw.healthd",
    "raw.host",
    "raw.lease",
    "raw.info",
    "raw.ts",
)


class IocExtractorNoiseTests(unittest.TestCase):
    def test_messy_apk_log_never_emits_raw_fields_as_domains(self):
        bundle = extract_iocs(FIXTURE.read_text(encoding="utf-8"))
        self.assertFalse(any(domain.startswith("raw.") for domain in bundle.domains))
        for token in RAW_FIELD_TOKENS:
            self.assertNotIn(token, bundle.domains)
        self.assertFalse(any(domain.endswith(".apk") for domain in bundle.domains))

        self.assertIn("com.scam.pay", bundle.apk_packages)
        self.assertNotIn("com.scam.pay", bundle.domains)
        self.assertIn("evil-scam.tk", bundle.domains)
        self.assertIn("scam-app.firebaseio.com", bundle.domains)
        self.assertIn("com.scam.host", bundle.domains)
        self.assertNotIn("com.scam.host", bundle.apk_packages)
        self.assertEqual(bundle.ips, ["198.51.100.7", "203.0.113.45"])

    def test_invalid_tlds_and_internal_paths_are_rejected(self):
        bundle = extract_iocs("foo.notatld raw.info raw.host raw.lease raw.text raw.ts")
        self.assertEqual(bundle.domains, [])
        self.assertEqual(bundle.apk_packages, [])

    def test_android_packages_and_apk_files_are_separated_from_domains(self):
        bundle = extract_iocs(
            "package:com.scam.pay com.scam.pay/.MainActivity org.fake.tool "
            "com.fake.tool.apk payload.apk https://com.scam.host/install"
        )
        self.assertIn("com.scam.pay", bundle.apk_packages)
        self.assertIn("org.fake.tool", bundle.apk_packages)
        self.assertIn("com.fake.tool", bundle.apk_packages)
        self.assertNotIn("com.scam.pay", bundle.domains)
        self.assertNotIn("org.fake.tool", bundle.domains)
        self.assertNotIn("com.fake.tool", bundle.domains)
        self.assertIn("com.scam.host", bundle.domains)
        self.assertNotIn("com.scam.host", bundle.apk_packages)
        self.assertFalse(any(domain.endswith(".apk") for domain in bundle.domains))

    def test_valid_hostname_structure_is_required(self):
        bundle = extract_iocs(
            "evil.tk sub.example.test demo-project.firebaseio.com "
            "-bad.example.test bad-.example.test"
        )
        self.assertIn("evil.tk", bundle.domains)
        self.assertIn("sub.example.test", bundle.domains)
        self.assertIn("demo-project.firebaseio.com", bundle.domains)
        self.assertFalse(any(domain.startswith("-") or "-." in domain for domain in bundle.domains))


if __name__ == "__main__":
    unittest.main()
