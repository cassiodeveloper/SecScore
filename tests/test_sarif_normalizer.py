from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import yaml

from secscore.core.engine import EngineInput, run_engine
from secscore.normalizers.sarif import (
    _compute_fingerprint,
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


    def test_tags_are_not_matched_by_substring(self):
        for tag in (
            "CWE-150: Improper Neutralization of Escape, Meta, or Control Sequences",
            "CWE-522: Insufficiently Protected Credentials",
            "csrf-token",
        ):
            with self.subTest(tag=tag):
                self.assertEqual(_infer_domain("Semgrep OSS", [tag], None), "sast")

    def test_compound_secret_and_plural_tags(self):
        self.assertEqual(_infer_domain("unknown", ["hardcoded-secret"], None), "secret")
        self.assertEqual(_infer_domain("unknown", ["credentials"], None), "secret")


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
        self.assertRegex(finding["fingerprint"], r"^sarif-partial-v1:[0-9a-f]{64}$")
        self.assertEqual(
            finding["fingerprint"],
            _only(normalize_sarif(str(FIXTURES / "sca.sarif")))["fingerprint"],
        )

    def test_partial_fingerprint_is_bound_to_finding_identity(self):
        result = {"partialFingerprints": {"sample": "component"}}
        identity = ("Scanner", "rule", "a.txt", 3)
        fingerprint = _compute_fingerprint(result, *identity)
        for index, replacement in enumerate(("Other Scanner", "other-rule", "b.txt", 4)):
            with self.subTest(field=index):
                other = list(identity)
                other[index] = replacement
                self.assertNotEqual(fingerprint, _compute_fingerprint(result, *other))

    def test_partial_fingerprint_distinguishes_columns(self):
        def at_column(column):
            return {
                "partialFingerprints": {"sample": "component"},
                "locations": [{"physicalLocation": {"region": {"startColumn": column}}}],
            }

        identity = ("Scanner", "rule", "a.txt", 3)
        self.assertNotEqual(
            _compute_fingerprint(at_column(1), *identity),
            _compute_fingerprint(at_column(2), *identity),
        )

    def test_full_fingerprint_keeps_existing_format_and_precedence(self):
        result = {
            "fingerprints": {"stable": "example"},
            "partialFingerprints": {"sample": "component"},
        }
        self.assertEqual(
            _compute_fingerprint(result, "Scanner", "rule", "a.txt", 3),
            "stable:example",
        )

    def test_empty_partial_components_use_the_existing_derived_fingerprint(self):
        identity = ("Scanner", "rule", "a.txt", 3)
        self.assertEqual(
            _compute_fingerprint({"partialFingerprints": {"sample": ""}}, *identity),
            _compute_fingerprint({}, *identity),
        )

    def test_policy_uses_the_current_partial_fingerprint(self):
        policy = yaml.safe_load(POLICY_DEFAULT.read_text(encoding="utf-8"))
        findings = normalize_sarif(str(FIXTURES / "sca.sarif"))
        finding = _only(findings)
        policy["suppressions"] = {"deny_fingerprints": [finding["fingerprint"]]}
        result = run_engine(EngineInput(findings=findings, policy=policy))
        self.assertEqual(result.findings_new, [])

        policy["suppressions"] = {"deny_fingerprints": ["primaryLocationLineHash:abc123def456"]}
        result = run_engine(EngineInput(findings=findings, policy=policy))
        self.assertEqual(result.findings_new, [finding])

    def test_generic_scanner_still_defaults_to_sast(self):
        finding = _only(normalize_sarif(str(FIXTURES / "fail.sarif")))
        self.assertEqual(finding["domain"], "sast")

    def test_derived_fingerprint_is_deterministic(self):
        a = _only(normalize_sarif(str(FIXTURES / "fail.sarif")))
        b = _only(normalize_sarif(str(FIXTURES / "fail.sarif")))
        self.assertEqual(a["fingerprint"], b["fingerprint"])


class GateRegressionTests(unittest.TestCase):
    """Findings that blocked in v0.5.0 must not pass because of enrichment."""

    def _run(self, tool, rule_props=None, props=None, level="error"):
        sarif = {
            "version": "2.1.0",
            "runs": [{
                "tool": {"driver": {
                    "name": tool,
                    "rules": [{"id": "R1", "properties": rule_props or {}}],
                }},
                "results": [{
                    "ruleId": "R1", "level": level, "message": {"text": "x"},
                    "properties": props or {},
                }],
            }],
        }
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "scan.sarif"
            path.write_text(json.dumps(sarif), encoding="utf-8")
            findings = normalize_sarif(str(path))
        policy = yaml.safe_load(POLICY_DEFAULT.read_text(encoding="utf-8"))
        return _only(findings), run_engine(EngineInput(findings=findings, policy=policy))

    def test_high_sca_without_runtime_metadata_still_fails(self):
        for tool, tags in (("grype", []), ("Trivy", ["vulnerable-dependency"])):
            with self.subTest(tool=tool):
                finding, result = self._run(tool, {"tags": tags})
                self.assertEqual(finding["domain"], "sca")
                self.assertEqual(result.decision, "FAIL")

    def test_high_iac_still_fails(self):
        finding, result = self._run("checkov")
        self.assertEqual((finding["domain"], finding["severity"]), ("iac", "high"))
        self.assertEqual([hf.rule_id for hf in result.hard_fails], ["IAC_CRITICAL"])
        self.assertEqual(result.decision, "FAIL")

    def test_explicit_non_runtime_dependency_is_respected(self):
        finding, result = self._run("grype", props={"runtime": False})
        self.assertFalse(finding["metadata"]["runtime"])
        self.assertEqual(result.hard_fails, [])

    def test_escape_cwe_does_not_bypass_sast_gate(self):
        tag = "CWE-150: Improper Neutralization of Escape, Meta, or Control Sequences"
        _, result = self._run("Semgrep OSS", {"tags": [tag]})
        self.assertEqual(result.decision, "FAIL")

    def test_rule_level_security_severity_is_honored(self):
        finding, _ = self._run("CodeQL", {"security-severity": "9.8"}, level="warning")
        self.assertEqual(finding["severity"], "critical")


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
