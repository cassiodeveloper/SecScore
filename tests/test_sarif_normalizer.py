from __future__ import annotations

import unittest
from pathlib import Path

import yaml

from secscore.core.engine import EngineInput, run_engine
from secscore.normalizers.sarif import (
    _cvss_to_severity,
    _infer_domain,
    map_severity,
    normalize_sarif,
)


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
POLICY_DEFAULT = ROOT / "policy" / "policy-default.yml"


def _only(findings_envelope):
    findings = findings_envelope["findings"]
    assert len(findings) == 1, f"expected one finding, got {len(findings)}"
    return findings[0]


class DomainInferenceTests(unittest.TestCase):
    def test_secret_tag_wins_over_everything(self):
        self.assertEqual(_infer_domain("Trivy", ["secret", "package"], None), "secret")

    def test_iac_tag(self):
        self.assertEqual(_infer_domain("unknown", ["terraform"], None), "iac")

    def test_container_tag(self):
        self.assertEqual(_infer_domain("Trivy", ["os-package"], None), "container")

    def test_sca_tag(self):
        self.assertEqual(_infer_domain("Trivy", ["vulnerable-dependency"], None), "sca")

    def test_tool_name_fallback(self):
        self.assertEqual(_infer_domain("gitleaks", [], None), "secret")
        self.assertEqual(_infer_domain("Checkov", [], None), "iac")

    def test_default_is_sast(self):
        self.assertEqual(_infer_domain("SecScore Test Scanner", [], None), "sast")

    def test_explicit_domain_is_respected(self):
        self.assertEqual(_infer_domain("gitleaks", ["secret"], "container"), "container")

    def test_explicit_domain_must_be_known(self):
        # Bogus explicit value falls through to tag/name inference.
        self.assertEqual(_infer_domain("gitleaks", [], "bogus"), "secret")


class SeverityMappingTests(unittest.TestCase):
    def test_cvss_bands(self):
        self.assertEqual(_cvss_to_severity("9.1"), "critical")
        self.assertEqual(_cvss_to_severity("7.0"), "high")
        self.assertEqual(_cvss_to_severity("4.0"), "medium")
        self.assertEqual(_cvss_to_severity("0.5"), "low")
        self.assertEqual(_cvss_to_severity("0"), "info")
        self.assertIsNone(_cvss_to_severity("not-a-number"))
        self.assertIsNone(_cvss_to_severity(None))

    def test_explicit_severity_beats_cvss_and_level(self):
        self.assertEqual(map_severity("note", "critical", "1.0"), "critical")

    def test_cvss_beats_level(self):
        self.assertEqual(map_severity("note", "", "8.5"), "high")

    def test_level_fallback_unchanged(self):
        self.assertEqual(map_severity("error"), "high")
        self.assertEqual(map_severity("warning"), "medium")
        self.assertEqual(map_severity("note"), "low")


class SarifEnrichmentTests(unittest.TestCase):
    def test_secret_finding_is_classified_and_tagged(self):
        finding = _only(normalize_sarif(str(FIXTURES / "secret.sarif")))
        self.assertEqual(finding["domain"], "secret")
        self.assertIn("secret", [t.lower() for t in finding["metadata"]["tags"]])
        self.assertEqual(finding["metadata"]["rule_id"], "aws-access-token")
        self.assertEqual(finding["severity"], "high")
        self.assertTrue(finding["fingerprint"])

    def test_sca_finding_maps_cvss_confidence_fix_and_fingerprint(self):
        finding = _only(normalize_sarif(str(FIXTURES / "sca.sarif")))
        self.assertEqual(finding["domain"], "sca")
        self.assertEqual(finding["severity"], "high")  # from security-severity 8.5
        self.assertEqual(finding["confidence"], "high")
        self.assertTrue(finding["fix_available"])
        # SARIF partialFingerprints must be preferred over a derived hash.
        self.assertEqual(
            finding["fingerprint"], "primaryLocationLineHash:abc123def456"
        )

    def test_generic_scanner_still_defaults_to_sast(self):
        finding = _only(normalize_sarif(str(FIXTURES / "fail.sarif")))
        self.assertEqual(finding["domain"], "sast")

    def test_derived_fingerprint_is_deterministic(self):
        a = _only(normalize_sarif(str(FIXTURES / "fail.sarif")))
        b = _only(normalize_sarif(str(FIXTURES / "fail.sarif")))
        self.assertEqual(a["fingerprint"], b["fingerprint"])


class HardFailNowFiresTests(unittest.TestCase):
    """Regression guard: domain/tag-based hard_fails were dead on SARIF input."""

    def _engine(self, fixture_name):
        policy = yaml.safe_load(POLICY_DEFAULT.read_text(encoding="utf-8"))
        findings = normalize_sarif(str(FIXTURES / fixture_name))
        return run_engine(EngineInput(findings=findings, policy=policy))

    def test_secret_leak_triggers_fail_with_default_policy(self):
        result = self._engine("secret.sarif")
        self.assertEqual(result.decision, "FAIL")
        self.assertTrue(
            any(hf.rule_id == "SECRET_LEAK" for hf in result.hard_fails),
            f"SECRET_LEAK did not fire; hard_fails={[h.rule_id for h in result.hard_fails]}",
        )


if __name__ == "__main__":
    unittest.main()
