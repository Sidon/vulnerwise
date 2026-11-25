# Relatório do vulnerwise

## Seções do Markdown

| Seção | Conteúdo |
|---|---|
| Aviso de modo degradado | Aparece no topo quando uma fonte obrigatória (OSV.dev, CISA KEV) ficou indisponível, parcial ou só com cache expirado. |
| Resumo de risco | Risco geral, contagem de dependências (diretas/transitivas, fixadas/flutuantes/desconhecidas), confirmadas, indeterminadas, exploração ativa, uso provável, padrões inseguros (Bandit) e manifestos lidos. |
| Vulnerabilidades em versões fixadas | Uma linha por par pacote × vulnerabilidade, ordenada por risco, depois KEV, depois CVSS. Seguida de "Detalhes" com resumo da fonte, motivo da avaliação, motivos do risco, data da consulta e links. |
| Dependências sem versão determinada | Uma linha por dependência com faixa (`>=`, `~=`, `^` do Poetry) ou sem versão: quantos advisories a faixa admite, maior CVSS, quantos na KEV e piso sugerido. |
| Como corrigir | Versão alvo por pacote e comandos para pip, poetry e uv; marca o gerenciador detectado (`poetry.lock`, `uv.lock`). |
| Padrões inseguros no código (Bandit) | Só com `--bandit`. Severidade alta e média em tabela; baixas apenas contadas. Não altera o risco das dependências. |
| Fontes consultadas | Situação e data de cada fonte. |
| Limitações e avisos | Limitações fixas e avisos da leitura dos manifestos (linhas inválidas, `-c`, dependências dinâmicas). |

## Classificação da versão

- **fixada**: `==1.2.3`, `===1.2.3`, versão de lock file ou `pip freeze`, versão nua do Poetry (`"1.2.3"`).
- **flutuante**: `>=`, `~=`, `<`, `==1.*`, `^`/`~` do Poetry.
- **desconhecida**: sem versão, `*`, URL, git, caminho local, editável.

Precedência por diretório: `pip freeze` > lock > declaração. Do arquivo declarado herdam-se a marcação de dependência direta e o grupo (dev, opcional).

## Status de cada achado

- **afetado**: a versão fixada está no intervalo afetado publicado pela fonte.
- **não afetado**: a versão está fora dos intervalos publicados, ou a faixa flutuante não alcança nenhuma versão afetada publicada. Só aparece como contagem ("Fora do intervalo afetado").
- **indeterminado**: versão flutuante cuja faixa admite versões afetadas, versão desconhecida, ou fonte sem intervalo publicado.

## Risco

O CVSS publicado e a classificação desta análise ficam separados.

- Nível de cada achado afetado: faixa qualitativa da maior nota CVSS entre as fontes (9,0+ Crítico, 7,0+ Alto, 4,0+ Médio, abaixo Baixo). Presença na CISA KEV eleva a Crítico. Sem CVSS: Indeterminado.
- † na coluna CVSS: as fontes divergem na severidade; foi adotada a maior.
- Risco geral: o achado confirmado mais grave. Sem achado confirmado, mas com dependência indeterminada ou fonte degradada: Indeterminado. Só com análise completa: "Nenhuma vulnerabilidade confirmada".
- KEV: "Sim" (no catálogo), "não consta" (fora do catálogo, o que não prova ausência de exploração), "?" (KEV não consultada).
- Uso: "provável (arquivo:linha)" quando o pacote é importado; "import não encontrado"; "não importado diretamente" para transitivas; "—" quando não verificado.

## JSON (`--format json`, `schema_version` "1")

| Campo | Conteúdo |
|---|---|
| `overall_risk` | `critical`, `high`, `medium`, `low`, `indeterminate`, `none` |
| `degraded` | `true` se alguma fonte obrigatória falhou |
| `counts` | `packages`, `findings`, `affected`, `unresolved_packages`, `not_affected` |
| `packages[]` | `name`, `spec`, `pin` (`pinned`/`floating`/`unknown`), `version`, `direct`, `group`, `evidence` |
| `findings[]` | `package`, `id`, `aliases`, `cves`, `summary`, `status` (`affected`/`indeterminate`), `reason`, `fixed_version`, `cvss[]`, `risk` (`level`, `reasons`, `cvss`), `kev` (`listed`/`not_listed`/`unknown`), `usage` (`probable`/`not_found`/`unknown`), `usage_evidence`, `references`, `sources[]` (`name`, `url`, `retrieved_at`, `from_cache`) |
| `unresolved[]` | `package`, `reason`, `max_cvss`, `kev_count`, `suggested_floor` e a lista completa de `findings` |
| `remediation` | `upgrades[]` (`package`, `current`, `target`, `direct`, `fixes`, `without_fix`) e `commands` (`pip`, `poetry`, `uv`) |
| `code_issues[]` | `file`, `line`, `rule`, `title`, `severity`, `confidence`, `text`, `cwe`, `url` |
| `sources[]` | `name`, `state` (`ok`, `cached`, `stale`, `partial`, `unavailable`, `skipped`), `detail`, `url`, `retrieved_at`, `required`, `degraded` |
| `warnings`, `limitations` | Avisos de leitura e limitações fixas |
