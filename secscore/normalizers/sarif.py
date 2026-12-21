"""
secscore/normalizers/sarif.py

Normaliza um ou mais arquivos SARIF para o formato interno de findings.

O normalizador enriquece cada finding com o suficiente para que a policy
funcione de verdade sobre SARIF (o input principal do SecScore):

* ``domain`` inferido do scanner e das tags da regra (sast, sca, container,
  iac, secret) — destrava os hard_fails por domínio da policy padrão.
* ``metadata.rule_id`` e ``metadata.tags`` — alinham as supressões
  (``deny_rule_ids``) e as regras baseadas em tags (ex.: SECRET_LEAK).
* ``fingerprint`` determinístico — habilita dedup e ``deny_fingerprints``.
* ``confidence`` e ``fix_available`` quando o scanner os fornece — alimentam
  os multiplicadores de score.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Union


# Domínios internos reconhecidos pela engine/policy.
_KNOWN_DOMAINS = {"sast", "sca", "container", "iac", "secret"}

# Palavras-chave em tags de regra -> domínio. Ordem de precedência importa:
# uma finding de secret dentro de um scanner multi-domínio (ex.: Trivy) deve
# ser classificada como secret antes de cair em sca/container.
_SECRET_KEYWORDS = ("secret", "credential", "token")
_IAC_KEYWORDS = (
    "iac", "terraform", "cloudformation", "kubernetes", "k8s",
    "dockerfile", "helm", "infrastructure",
)
_CONTAINER_KEYWORDS = ("container", "image", "os-package", "os-packages")
_SCA_KEYWORDS = (
    "sca", "dependency", "dependencies", "library", "package",
    "supply-chain", "vulnerable-dependency",
)

# Fallback por nome do scanner quando as tags não são conclusivas.
# Trivy é intencionalmente omitido: é multi-domínio e resolvido via tags.
_TOOL_DOMAIN = {
    "gitleaks": "secret",
    "trufflehog": "secret",
    "detect-secrets": "secret",
    "checkov": "iac",
    "tfsec": "iac",
    "terrascan": "iac",
    "kics": "iac",
    "grype": "sca",
    "osv-scanner": "sca",
    "dependency-check": "sca",
    "semgrep": "sast",
    "codeql": "sast",
    "bandit": "sast",
}


def _resolve_sarif_path(path: str) -> Path:
    base_dir = Path.cwd().resolve()
    raw_path = Path(str(path).strip()).expanduser()
    candidate = raw_path if raw_path.is_absolute() else base_dir / raw_path
    resolved = candidate.resolve(strict=True)

    try:
        resolved.relative_to(base_dir)
    except ValueError as exc:
        raise ValueError(f"SARIF path must resolve inside the current workspace: {base_dir}") from exc

    return resolved


def normalize_sarif(path: Union[str, List[str]]) -> dict:
    """
    Aceita um único path (str) ou uma lista de paths (List[str]).
    Faz o merge de todos os runs/results em um único envelope de findings,
    deduplicando por (ruleId, asset_path, asset_line) para evitar
    duplicatas quando o mesmo achado aparece em dois SARIFs diferentes.
    """
    paths = [path] if isinstance(path, str) else path

    all_findings = []
    seen_keys = set()

    for p in paths:
        findings = _parse_single(p)
        for f in findings:
            # Chave de dedup: ruleId + path + line
            dedup_key = (
                f.get("id"),
                (f.get("asset") or {}).get("path"),
                (f.get("asset") or {}).get("line"),
            )
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)
            all_findings.append(f)

    return {"findings": all_findings}


def _parse_single(path: str) -> list:
    """Parseia um único arquivo SARIF e retorna lista de findings."""
    sarif_path = _resolve_sarif_path(path)
    data = json.loads(sarif_path.read_text(encoding="utf-8"))
    findings = []

    for run in data.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool_name = driver.get("name", "unknown")
        rule_index = _build_rule_index(driver)

        for result in run.get("results", []):
            rule_id = result.get("ruleId")
            props = result.get("properties", {}) or {}
            rule_props = rule_index.get(rule_id, {})

            location = None
            if result.get("locations"):
                location = result["locations"][0].get("physicalLocation", {})

            asset_path = None
            asset_line = None

            if location:
                artifact = location.get("artifactLocation", {})
                region = location.get("region", {})
                asset_path = artifact.get("uri")
                asset_line = region.get("startLine")

            severity = map_severity(
                level=result.get("level", ""),
                props_severity=props.get("severity", ""),
                # CodeQL e outros publicam o CVSS na regra, não no resultado.
                security_severity=props.get(
                    "security-severity", rule_props.get("security-severity")
                ),
            )

            tags = _collect_tags(props, rule_props)
            domain = _infer_domain(
                tool_name=tool_name,
                tags=tags,
                explicit=props.get("domain") or rule_props.get("domain"),
            )
            # SECRET_LEAK casa por tag, não por domínio: garante a tag "secret"
            # quando o domínio foi resolvido como secret (ex.: via nome do tool).
            if domain == "secret" and not _has_secret_tag(tags):
                tags.append("secret")

            finding: Dict[str, Any] = {
                "id": rule_id,
                "title": result.get("message", {}).get("text"),
                "severity": severity,
                "domain": domain,
                "fingerprint": _compute_fingerprint(
                    result, tool_name, rule_id, asset_path, asset_line
                ),
                "asset": {
                    "path": asset_path,
                    "line": asset_line,
                },
                "metadata": {
                    "tool": tool_name,
                    "rule_id": rule_id,
                    "tags": tags,
                },
                "fix_available": _detect_fix_available(result, props),
                "is_new": True,
            }

            if domain == "sca":
                # SARIF não informa escopo de dependência. Sem informação
                # explícita, assume runtime: o gate deve falhar fechado.
                runtime = props.get("runtime", rule_props.get("runtime"))
                finding["metadata"]["runtime"] = (
                    runtime if isinstance(runtime, bool) else True
                )

            confidence = _map_confidence(props)
            if confidence is not None:
                finding["confidence"] = confidence

            findings.append(finding)

    return findings


def _build_rule_index(driver: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Indexa properties das regras por ruleId (tags costumam ficar na regra)."""
    index: Dict[str, Dict[str, Any]] = {}
    for rule in driver.get("rules", []) or []:
        rule_id = rule.get("id")
        if rule_id is None:
            continue
        index[rule_id] = rule.get("properties", {}) or {}
    return index


def _collect_tags(props: Dict[str, Any], rule_props: Dict[str, Any]) -> List[str]:
    tags: List[str] = []
    for source in (props.get("tags"), rule_props.get("tags")):
        if isinstance(source, (list, tuple)):
            tags.extend(str(t) for t in source)
        elif isinstance(source, str) and source.strip():
            tags.append(source.strip())
    # Dedup preservando ordem.
    seen = set()
    unique = []
    for tag in tags:
        key = tag.lower()
        if key not in seen:
            seen.add(key)
            unique.append(tag)
    return unique


def _has_secret_tag(tags: List[str]) -> bool:
    lowered = {t.lower() for t in tags}
    return any(k in lowered for k in _SECRET_KEYWORDS)


def _infer_domain(tool_name: str, tags: List[str], explicit: Optional[str]) -> str:
    """Resolve o domínio: explícito > tags > nome do scanner > 'sast'."""
    if explicit:
        normalized = str(explicit).strip().lower()
        if normalized in _KNOWN_DOMAINS:
            return normalized

    lowered_tags = [t.lower() for t in tags]

    # Tag inteira, nunca substring: "Escape" contém "sca" e
    # "CWE-522: Insufficiently Protected Credentials" contém "credential".
    def _tags_match(keywords) -> bool:
        return any(tag in keywords or tag.rstrip("s") in keywords for tag in lowered_tags)

    has_secret_word = any(
        word in ("secret", "secrets")
        for tag in lowered_tags
        if not tag.startswith(("cwe", "owasp"))
        for word in re.split(r"[^a-z0-9]+", tag)
    )
    if has_secret_word or _tags_match(_SECRET_KEYWORDS):
        return "secret"
    if _tags_match(_IAC_KEYWORDS):
        return "iac"
    if _tags_match(_CONTAINER_KEYWORDS):
        return "container"
    if _tags_match(_SCA_KEYWORDS):
        return "sca"

    name = (tool_name or "").strip().lower()
    for key, domain in _TOOL_DOMAIN.items():
        if key in name:
            return domain

    return "sast"


def _map_confidence(props: Dict[str, Any]) -> Optional[str]:
    """Mapeia confidence quando o scanner fornece; senão None (=> 'unknown')."""
    raw = str(props.get("confidence", "")).strip().lower()
    if raw in ("high", "medium", "low"):
        return raw
    return None


def _detect_fix_available(result: Dict[str, Any], props: Dict[str, Any]) -> bool:
    if result.get("fixes"):
        return True
    for key in ("fix_available", "fixedVersion", "fixed_version", "FixedVersion"):
        value = props.get(key)
        if isinstance(value, bool) and value:
            return True
        if isinstance(value, str) and value.strip():
            return True
    return False


def _compute_fingerprint(
    result: Dict[str, Any],
    tool_name: str,
    rule_id: Optional[str],
    asset_path: Optional[str],
    asset_line: Optional[int],
) -> str:
    """Preserva fingerprints completos e inclui contexto nos hashes parciais."""
    full = result.get("fingerprints")
    if isinstance(full, dict) and full:
        chosen = sorted(full)[0]
        return f"{chosen}:{full[chosen]}"

    partial = result.get("partialFingerprints")
    if isinstance(partial, dict):
        components = {
            key: value for key, value in partial.items()
            if isinstance(value, str) and value.strip()
        }
        if components:
            locations = result.get("locations") or []
            primary = locations[0] if locations else {}
            physical = primary.get("physicalLocation") or {}
            artifact = physical.get("artifactLocation") or {}
            region = physical.get("region") or {}
            identity = (
                tool_name,
                rule_id if rule_id is not None else result.get("ruleIndex"),
                asset_path,
                artifact.get("uriBaseId"),
                artifact.get("index") if asset_path is None else None,
                asset_line,
                region.get("startColumn"),
                region.get("endLine"),
                region.get("endColumn"),
                region.get("charOffset"),
                region.get("byteOffset"),
                primary.get("logicalLocations") if asset_path is None else None,
                components,
            )
            basis = json.dumps(identity, sort_keys=True, separators=(",", ":"))
            return "sarif-partial-v1:" + hashlib.sha256(basis.encode("utf-8")).hexdigest()

    basis = "|".join(
        str(part) for part in (tool_name, rule_id, asset_path, asset_line)
    )
    return hashlib.sha1(basis.encode("utf-8")).hexdigest()


def _cvss_to_severity(value: Any) -> Optional[str]:
    """Converte um score CVSS (security-severity do SARIF) para nível interno."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None

    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def map_severity(level: str, props_severity: str = "", security_severity: Any = None) -> str:
    """
    Mapeia para os níveis internos do SecScore: critical, high, medium, low, info.

    Prioridade:
      1. properties.severity          (valores explícitos emitidos pelo scanner)
      2. properties.security-severity  (score CVSS, ex.: CodeQL/Semgrep)
      3. level do SARIF                (error / warning / note)
    """
    normalized = (props_severity or "").lower().strip()
    if normalized in ("critical", "high", "medium", "low", "info"):
        return normalized

    cvss_severity = _cvss_to_severity(security_severity)
    if cvss_severity is not None:
        return cvss_severity

    normalized_level = (level or "").lower().strip()

    if normalized_level == "error":
        return "high"
    if normalized_level == "warning":
        return "medium"
    if normalized_level == "note":
        return "low"

    return "low"
