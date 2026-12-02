# Lição: falha de render no terminal pode mascarar o exit code da decisão

Resumo: `render_terminal` roda DEPOIS de escrever o JSON e ANTES do
`return EXIT[decision]`. Se ele estourar, o processo sai com 1 (exceção não
tratada) em vez do exit code correto (PASS=0/REVIEW=1/FAIL=2).

## Reprodução (2026-07-07)
No Windows, com stdout redirecionado para arquivo (cp1252), imprimir os emojis
(⛔ `⛔` etc.) via Rich estoura `UnicodeEncodeError` no renderer legado.
Consequência observada: decisão FAIL, `secscore-result.json` correto com
`"decision":"FAIL"`, mas exit code = **1**, não 2.

## Escopo real do risco
- Runners Linux da GitHub Action (UTF-8) **não** são afetados — a action bloqueia
  corretamente. É Windows-local + stdout não-UTF-8.
- Ainda assim é fragilidade: um erro cosmético de terminal não deveria trocar o
  exit code, do qual `action.yml` depende (`if exit_code == '2'`).

## Correção sugerida (não aplicada — fora do escopo do Tier 1)
Envolver `render_terminal(...)` em try/except em `main()` (logar warning e seguir),
ou forçar UTF-8/`errors="replace"` no Console. Garantir que
`return EXIT[result.decision]` sempre execute. Adicionar teste de exit code.
