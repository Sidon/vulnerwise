# Fontes, cache e modo offline

## Fontes

| Fonte | Papel | Obrigatória | Endpoint |
|---|---|---|---|
| OSV.dev | Fonte principal. Agrega a PyPA Advisory Database (PYSEC) e os GitHub Security Advisories (GHSA). Consulta em lote (`/v1/querybatch`) e detalhes por ID (`/v1/vulns/{id}`). | sim | https://api.osv.dev/v1 |
| CISA KEV | Exploração ativa conhecida, por CVE. | sim | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| NVD | Nota CVSS quando o OSV não traz nota calculável (por exemplo, só CVSS 4.0). Consultado apenas para achados de versões fixadas sem nota. | não | https://services.nvd.nist.gov/rest/json/cves/2.0 |
| pip-audit | Complemento, só se estiver no PATH e só para versões fixadas. | não | executável local |
| Uso no código | Varredura de imports com `ast`. | não | local |
| Bandit | Padrões inseguros, só com `--bandit` e se estiver no PATH. | não | executável local |

Uma fonte obrigatória que falha torna o relatório degradado e impede a conclusão "nenhuma vulnerabilidade confirmada". Uma fonte complementar que falha aparece como limitação.

Registros de fontes diferentes que compartilham um ID (CVE, GHSA, PYSEC) são unificados num só achado. O ID exibido segue a prioridade CVE > GHSA > PYSEC; os demais viram aliases. Intervalos afetados são somados (postura conservadora) e todas as notas CVSS são mantidas.

CVSS 3.0/3.1 é calculado a partir do vetor publicado pelo OSV, segundo a especificação FIRST. CVSS 4.0 só tem nota quando o NVD a publica.

## NVD e limite de taxa

Sem chave, o NVD aceita 5 requisições a cada 30 s: a CLI espera 6,5 s entre consultas e consulta no máximo 10 CVEs por execução; as demais aparecem como "não consultadas pelo limite de taxa". Com `NVD_API_KEY` no ambiente, o intervalo cai para 0,7 s e o limite sobe para 100. `--no-nvd` desliga a consulta.

## Cache

Diretório: `VULNERWISE_CACHE_DIR`, senão `$XDG_CACHE_HOME/vulnerwise`, senão `~/.cache/vulnerwise`. Opção `--cache-dir` sobrepõe.

| Dado | Validade |
|---|---|
| Consulta OSV por pacote/versão | 6 h |
| Registro OSV completo | 7 dias, invalidado quando o OSV informa nova data `modified` |
| Catálogo KEV | 24 h |
| CVSS do NVD | 24 h |

Política de cada busca:

1. cache dentro da validade: usa o cache ("cache válido");
2. senão consulta a rede e grava ("consultada");
3. rede falhou e há cache vencido: usa o cache ("cache expirado (sem rede)", modo degradado);
4. rede falhou e não há cache: "indisponível".

A data exibida para cada fonte é a da consulta original, também quando o dado vem do cache.

## Modo offline

`--offline` não acessa a rede: usa apenas o cache, pula o pip-audit e marca como indisponível tudo o que não estiver em cache. Para preparar uma auditoria offline, rode a mesma auditoria uma vez com rede.
