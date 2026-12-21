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
