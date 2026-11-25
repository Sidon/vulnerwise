---
name: vulnerwise
description: 'Auditar vulnerabilidades conhecidas (CVE, GHSA, PYSEC) nas dependências de um projeto Python, com versão corrigida, CVSS, CISA KEV e comandos de correção para pip, poetry e uv. Use when: "minhas dependências Python têm CVE?", auditar requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, setup.py ou saída de pip freeze, verificar vulnerabilidades do poetry.lock, checar se um pacote Python instalado é vulnerável, ou procurar padrões inseguros no código com Bandit.'
argument-hint: 'Caminho do projeto ou manifesto (opcional: --freeze-file, --offline, --bandit)'
---

# Auditoria de vulnerabilidades em dependências Python

Responde se as dependências do projeto têm vulnerabilidades conhecidas, qual o risco e qual correção é sustentada por evidências. A análise é defensiva e determinística: a CLI `vulnerwise` coleta, avalia e escreve o relatório; o seu papel é executá-la, ler o resultado e comunicá-lo com fidelidade.

## Procedimento

### 1. Definir o alvo

Use o caminho do argumento ou, sem argumento, o diretório do projeto atual. A CLI encontra sozinha `requirements*.txt`, `pyproject.toml` (PEP 621, Poetry, uv), `poetry.lock`, `uv.lock`, `Pipfile.lock`, `setup.cfg` e `setup.py` (lido com `ast`, nunca executado).

Se o usuário colar a saída de `pip freeze`, grave-a num arquivo temporário e passe `--freeze-file <arquivo>`. Versões do `pip freeze` prevalecem sobre lock e declaração.

### 2. Executar a CLI

```bash
PYTHONPATH="${CLAUDE_SKILL_DIR}/scripts" uv run --no-project --python ">=3.11" --with "packaging>=23" \
  python -m vulnerwise audit <caminho> --format md -o <arquivo-temporário>.md
```

Sem `uv`: `PYTHONPATH="${CLAUDE_SKILL_DIR}/scripts" python3 -m vulnerwise audit ...` (exige Python 3.11+ e `packaging` instalado).

Opções conforme o pedido:

- `--format json`: quando o usuário quer saída para máquina ou você precisa de todos os achados agrupados;
- `--bandit`: quando pedirem padrões inseguros no código (eval, pickle, yaml.load, `shell=True`, segredos);
- `--offline`: sem rede, ou quando o usuário pedir; usa apenas o cache;
- `--no-usage`: projeto grande em que a varredura de imports não interessa.

O código de saída é o primeiro resultado:

| Código | Significado | Próximo passo |
|---|---|---|
| 0 | Nenhuma vulnerabilidade confirmada, análise completa | Relatar, com as limitações |
| 1 | Há dependência afetada | Relatar achados e correção |
| 2 | Caminho inexistente ou nenhum manifesto | Pedir o caminho certo ou a saída de `pip freeze` |
| 3 | Nada confirmado, mas resultado incompleto | Relatar o que falta (versões flutuantes, fonte indisponível) |

### 3. Ler o relatório

Leia o arquivo gerado por inteiro antes de responder. Ele já traz resumo de risco, tabela ordenada por severidade, dependências sem versão determinada, comandos de correção, fontes com data e limitações. O significado de cada campo está em [reference/relatorio.md](reference/relatorio.md); consulte-o ao explicar um status, uma coluna ou o JSON.

### 4. Responder ao usuário

Responda em português, começando pela pergunta que ele fez, neste formato:

1. **Resumo**: risco geral, quantas vulnerabilidades confirmadas em quantos pacotes, exploração ativa conhecida (KEV) e se o relatório está em modo degradado.
2. **Achados**: os mais graves da tabela do relatório (pacote, versão, IDs, CVSS com fonte, KEV, versão corrigida, uso provável). Informe o total e onde está a lista completa.
3. **Indeterminados**: dependências com versão flutuante ou desconhecida e o que resolve (fixar versão, gerar lock, informar `pip freeze`).
4. **Correção**: a tabela "Como corrigir" e os comandos do gerenciador detectado no projeto (pip, poetry ou uv).
5. **Fontes e limites**: fontes consultadas com data e as limitações relevantes ao caso.

Cada afirmação sai do relatório: IDs, versões, notas CVSS, presença na KEV e versões corrigidas são copiados dele, com a fonte e a data da consulta. Para qualquer dado ausente, diga que a fonte não o publica. Um resultado sem achados é "nenhuma vulnerabilidade confirmada nas fontes consultadas", limitado às versões identificadas. Uma CVE fora da KEV "não consta no catálogo". "Uso provável" significa que o pacote é importado, não que a falha é explorável. Em modo degradado, nomeie a fonte indisponível e restrinja a conclusão.

### 5. Oferecer a correção

Apresente os comandos e aplique-os somente com confirmação do usuário. Depois de atualizar, reexecute a auditoria para confirmar: a versão alvo não é verificada contra advisories que não afetam a versão atual.

## Referências

- [reference/relatorio.md](reference/relatorio.md): seções do relatório, status, risco, campos do JSON.
- [reference/fontes.md](reference/fontes.md): ao explicar de onde vêm os dados, cache, modo offline, `NVD_API_KEY` ou uma fonte indisponível.
- [reference/limitacoes.md](reference/limitacoes.md): ao discutir confiabilidade, falsos positivos ou negativos, ou casos que a ferramenta não cobre.
