import json


def normalize(data):
    """Convert a Checkmarx One ``/api/sast-results`` payload into SecScore findings.

    Every finding is marked ``is_new`` (same as the SARIF normalizer) so the
    engine evaluates it. Without that flag the engine would ignore all
    Checkmarx findings and the gate would PASS with score 100.
    """

    findings = []

    for r in (data or {}).get("results", []) or []:

        nodes = r.get("nodes") or []
        node = nodes[0] if nodes else None

        result_hash = r.get("resultHash")
        query_id = r.get("queryID")

        finding = {
            "id": result_hash,
            "title": r.get("queryName"),
            "severity": str(r.get("severity") or "").strip().lower(),
            "domain": "sast",
            "asset": {
                "path": node.get("fileName") if node else None,
                "line": node.get("line") if node else None,
            },
            "metadata": {
                "tool": "Checkmarx",
                "rule_id": str(query_id) if query_id is not None else None,
                "cwe": r.get("cweID"),
                "cvss": r.get("cvssScore"),
                "language": r.get("languageName"),
            },
            "is_new": True,
        }

        if result_hash:
            finding["fingerprint"] = str(result_hash)

        findings.append(finding)

    return findings


def normalize_file(input_file, output_file):
    """Debug helper: normalize a saved Checkmarx JSON file."""

    with open(input_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump({"findings": normalize(data)}, f, indent=2)


if __name__ == "__main__":

    import sys

    if len(sys.argv) != 3:
        print("Usage: checkmarx.py input.json output.json")
        sys.exit(1)

    normalize_file(sys.argv[1], sys.argv[2])
