from __future__ import annotations

import importlib
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import yaml

from secscore.cli.main import main
from secscore.core.engine import EngineInput, run_engine
from secscore.normalizers.checkmarx import normalize


ROOT = Path(__file__).resolve().parents[1]
POLICY_PR = ROOT / "policy" / "policy-pr.yml"


def _cx_result(idx: int, severity: str = "HIGH") -> dict:
    return {
        "resultHash": f"hash-{idx}",
        "queryID": 1000 + idx,
        "queryName": "SQL_Injection",
        "severity": severity,
        "cweID": 89,
        "languageName": "Python",
        "nodes": [{"fileName": "/app/db.py", "line": 10 + idx}],
    }


class CheckmarxImportTests(unittest.TestCase):
    def test_provider_module_imports(self):
        # Regression: since v0.3.0 the normalizer module imported itself and
        # had no normalize(), so every --provider checkmarx run crashed.
        module = importlib.import_module("secscore.adapters.checkmarx_provider")
        self.assertTrue(callable(module.fetch_findings))

    def test_normalizer_does_not_import_itself(self):
        source = (ROOT / "secscore" / "normalizers" / "checkmarx.py").read_text(encoding="utf-8")
        self.assertNotIn("secscore.normalizers.checkmarx", source)


class CheckmarxNormalizeTests(unittest.TestCase):
    def test_maps_fields_and_marks_findings_as_new(self):
        findings = normalize({"results": [_cx_result(1, "CRITICAL")]})

        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["domain"], "sast")
        self.assertEqual(f["asset"], {"path": "/app/db.py", "line": 11})
        self.assertEqual(f["fingerprint"], "hash-1")
        self.assertEqual(f["metadata"]["rule_id"], "1001")
        self.assertEqual(f["metadata"]["cwe"], 89)
        self.assertTrue(f["is_new"])

    def test_handles_missing_nodes_and_empty_payload(self):
        self.assertEqual(normalize({}), [])
        self.assertEqual(normalize(None), [])
        finding = normalize({"results": [{"resultHash": "x", "severity": "LOW"}]})[0]
        self.assertEqual(finding["asset"], {"path": None, "line": None})

    def test_critical_checkmarx_finding_fails_the_gate(self):
        # Without is_new the engine skipped every Checkmarx finding and
        # returned PASS / 100. A critical SAST finding must FAIL.
        policy = yaml.safe_load(POLICY_PR.read_text(encoding="utf-8"))
        findings = normalize({"results": [_cx_result(1, "CRITICAL")]})

        result = run_engine(EngineInput(findings=findings, policy=policy))

        self.assertEqual(result.decision, "FAIL")
        self.assertLess(result.score, 100)


class CheckmarxPaginationTests(unittest.TestCase):
    def _response(self, results, total):
        resp = MagicMock()
        resp.raise_for_status.return_value = None
        resp.json.return_value = {"results": results, "totalCount": total}
        return resp

    def test_get_results_follows_all_pages(self):
        from secscore.adapters import checkmarx_provider

        page_size = checkmarx_provider._PAGE_SIZE
        total = page_size * 2 + 5
        all_results = [_cx_result(i) for i in range(total)]
        pages = [
            self._response(all_results[i : i + page_size], total)
            for i in range(0, total, page_size)
        ]

        with patch.object(checkmarx_provider.requests, "get", side_effect=pages) as get:
            data = checkmarx_provider.get_results("https://cx.example", "tok", "scan-1")

        self.assertEqual(len(data["results"]), total)
        self.assertEqual(get.call_count, 3)
        offsets = [c.kwargs["params"]["offset"] for c in get.call_args_list]
        self.assertEqual(offsets, [0, page_size, page_size * 2])

    def test_get_results_stops_on_empty_page_without_total(self):
        from secscore.adapters import checkmarx_provider

        pages = [self._response([_cx_result(1)], None), self._response([], None)]
        with patch.object(checkmarx_provider.requests, "get", side_effect=pages):
            data = checkmarx_provider.get_results("https://cx.example", "tok", "scan-1")

        self.assertEqual(len(data["results"]), 1)


class CheckmarxCliTests(unittest.TestCase):
    def test_cli_provider_checkmarx_fails_on_critical(self):
        out_md = "tmp-cx-pr.md"
        out_json = "tmp-cx-result.json"
        argv = [
            "secscore", "pr",
            "--provider", "checkmarx",
            "--checkmarx-project", "demo",
            "--checkmarx-base-url", "https://eu.ast.checkmarx.net",
            "--checkmarx-token", "refresh",
            "--checkmarx-tenant", "tenant",
            "--policy", str(POLICY_PR),
            "--no-diff-aware",
            "--out", out_md,
            "--json-out", out_json,
        ]
        findings = normalize({"results": [_cx_result(1, "CRITICAL")]})
        try:
            with (
                patch.object(sys, "argv", argv),
                patch("secscore.cli.main.render_terminal", return_value=None),
                patch(
                    "secscore.adapters.checkmarx_provider.fetch_findings",
                    return_value=findings,
                ),
            ):
                self.assertEqual(main(), 2)
        finally:
            for name in (out_md, out_json):
                if os.path.exists(name):
                    os.remove(name)


if __name__ == "__main__":
    unittest.main()
