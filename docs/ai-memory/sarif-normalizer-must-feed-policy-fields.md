# Lição: a policy só funciona se o normalizador SARIF preencher os campos que ela usa

Resumo: hard_fails/supressões da policy dependem de `domain`, `metadata.rule_id`,
`metadata.tags` e `fingerprint` — que o SARIF não traz nativamente. Se o
normalizador não derivar esses campos, as regras viram no-op silencioso.

## Contexto (2026-07-07, Tier 1)
A `policy-default.yml` tem regras ricas (SCA/CONTAINER/IAC por `domain`,
SECRET_LEAK por `metadata.tags_any`, supressão por `deny_rule_ids` e
`deny_fingerprints`). O antigo `sarif.py` fixava `domain="sast"`, só punha
`metadata.tool`, e não gerava `fingerprint`. Resultado: com input SARIF (o
caminho principal), várias dessas regras **nunca disparavam** — pior que não
existir, porque parecem ativas.

## O que foi feito
`secscore/normalizers/sarif.py` passou a:
- inferir `domain` por precedência **explícito > tags > nome do tool > sast**
  (ver `_infer_domain`, `_TOOL_DOMAIN`, `_*_KEYWORDS`);
- injetar a tag `secret` quando o domínio resolve para secret (SECRET_LEAK casa
  por tag, não por domínio);
- emitir `metadata.rule_id` e `metadata.tags`;
- gerar `fingerprint` (preferindo `fingerprints`/`partialFingerprints` do SARIF,
  senão `sha1(tool|rule_id|path|line)`);
- mapear `security-severity` (CVSS) em `map_severity` e popular
  `confidence`/`fix_available` quando o scanner fornece.

Fixtures novas: `tests/fixtures/secret.sarif`, `tests/fixtures/sca.sarif`.
Testes: `tests/test_sarif_normalizer.py` (inclui regressão de que SECRET_LEAK
dispara FAIL com a policy padrão).

## Por que importa
Ao adicionar/editar hard_fails ou supressões na policy, verifique se o
normalizador do input em uso realmente popula o campo que a regra consome —
senão a regra não vale. Vale para futuros normalizadores (Checkmarx, etc.).

## Ainda não coberto (Tier 1 parou aqui)
- `SCA_RUNTIME` exige `metadata.runtime: true`, que o SARIF não fornece — segue
  dependente de metadata específica do scanner.
- `metadata.cve/package/image` (usados no relatório) não são extraídos do SARIF.
- `is_new` continua sendo "linha alterada" (diff-aware), não baseline real.
  Ver [[reporting-config-ignored-in-pr-comment]] para o histórico de gaps.
