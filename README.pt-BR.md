# vulnerwise

[English](README.md)

Plugin do Claude Code que responde uma pergunta sobre um projeto Python, npm, Rust ou Go, ou um SBOM CycloneDX: **quais dependências têm vulnerabilidades conhecidas, qual o risco de cada uma e o que exatamente devo mudar?**

A resposta vem com evidência. Cada ID, nota CVSS, versão corrigida, indicação de exploração e nota EPSS vem de uma fonte identificada, com a data da consulta. Quando não é possível saber algo, o relatório diz isso:

- uma restrição flutuante como `requests>=2.0` fica **indeterminada** se a faixa admitir uma versão afetada, nunca "segura";
- uma CVE fora da CISA KEV "não consta no catálogo", o que não quer dizer "não explorada";
- se uma fonte obrigatória falhar, o relatório fica marcado como **degradado** e a conclusão é limitada.

O vulnerwise não tenta cobrir todos os formatos de lockfile; o [osv-scanner](https://github.com/google/osv-scanner) já faz isso, e o vulnerwise o usa, quando você o instalou, para ler os lock files que ele não lê sozinho. Ele é a camada que transforma dados de vulnerabilidade numa resposta que um agente pode dar sem exagerar. Objetivos e design em [docs/PROPOSAL.md](docs/PROPOSAL.md) (em inglês).

Estado: v0.3.0 publicada: projetos Python, npm, Cargo e Go, SBOMs CycloneDX, e lock files do yarn, pnpm, bun e pdm por meio de um osv-scanner opcional, instalado pelo usuário; busca heurística de imports em JavaScript, TypeScript e Go. Veja o [roadmap](docs/PROPOSAL.md#roadmap).

## Instalação

Requisitos: [Claude Code](https://claude.com/claude-code) (ou outro agente, veja [Outros agentes](#outros-agentes)) e [uv](https://docs.astral.sh/uv/) (ou Python 3.11+ com `packaging`). Não precisa de conta nem de chave de API.

No Claude Code:

```
/plugin marketplace add Sidon/vulnerwise
/plugin install vulnerwise@vulnerwise
```

Pelo terminal:

```bash
claude plugin marketplace add Sidon/vulnerwise
claude plugin install vulnerwise@vulnerwise
```

Para instalar a partir de um clone local, passe o caminho absoluto: `claude plugin marketplace add /caminho/para/vulnerwise`.

## Uso no Claude Code

Peça com as suas palavras, em qualquer idioma. Por exemplo:

- "Minhas dependências têm vulnerabilidades conhecidas?"
- "Audite `services/api/requirements.txt` e diga o que atualizar."
- "Esta é a saída do meu `pip freeze`. Tem algo afetado?"
- "Faça a auditoria offline."
- "Procure também padrões inseguros no código com o Bandit."

O Claude roda a CLI, lê o relatório inteiro e responde com o resumo de risco, os achados mais graves, as dependências indeterminadas, os comandos de atualização para o seu gerenciador de pacotes e as fontes com suas datas. Ele propõe as atualizações, mas só as aplica se você confirmar.

Para receber o relatório Markdown em português, peça explicitamente; a CLI usa `--lang pt-BR`. Os rótulos ficam em português, mas os motivos da avaliação e os avisos continuam em inglês.

## Outros agentes

O plugin também instala de forma nativa no GitHub Copilot CLI. Ele está listado no marketplace [Awesome Copilot](https://github.com/github/awesome-copilot):

```bash
copilot plugin install vulnerwise@awesome-copilot
```

Se o Copilot CLI ainda não conhece esse marketplace, adicione-o antes com `copilot plugin marketplace add github/awesome-copilot`. O Awesome Copilot fixa cada versão listada, então uma nova versão do vulnerwise chega lá um pouco depois. Para ter a versão mais recente na hora, use este repositório como marketplace, o mesmo do Claude Code:

```bash
copilot plugin marketplace add Sidon/vulnerwise
copilot plugin install vulnerwise@vulnerwise
```

No Google Antigravity:

```bash
agy plugin install https://github.com/Sidon/vulnerwise/tree/main/plugins/vulnerwise
```

O `plugins/vulnerwise/plugin.json` segue o formato aberto [Agent Plugins](https://agent-plugins.org), e a skill segue o [Agent Skills](https://agentskills.io), então qualquer agente que lê `SKILL.md` pode usá-la. No Codex, no Cursor e em outros, instale a skill com o [`skills`](https://github.com/vercel-labs/skills):

```bash
npx skills add Sidon/vulnerwise                            # neste projeto, para os agentes detectados
npx skills add Sidon/vulnerwise -g                         # no seu usuário, para todos os projetos
npx skills add Sidon/vulnerwise -a codex github-copilot    # só nos agentes escolhidos
```

Ou copie à mão a pasta `plugins/vulnerwise/skills/vulnerwise`, com as subpastas `scripts/` e `reference/`, para `.agents/skills/vulnerwise` de um projeto ou para `~/.agents/skills/vulnerwise`, que vale para todos os projetos.

Depois, peça como pediria no Claude Code. O agente precisa de permissão para rodar comandos no terminal e de acesso à rede para consultar as fontes (ou use `--offline` com o cache já preenchido).

| Agente | Instalação | Situação |
|---|---|---|
| GitHub Copilot CLI | plugin (marketplace) ou `npx skills` | Testado em 28/11/2026: instala, carrega a skill, roda a CLI e responde a partir do relatório |
| OpenAI Codex CLI | `npx skills` ou cópia | Testado em 26/11/2026: idem |
| Google Antigravity | plugin | Testado em 28/11/2026: idem (no modo interativo; o `agy -p` não consegue pedir a permissão para rodar comandos) |
| Cursor | `npx skills` ou cópia | Ainda não testado (lê `.agents/skills`) |

## Uso direto da CLI

A CLI precisa só da biblioteca padrão e do `packaging`. A partir de um clone deste repositório:

```bash
PYTHONPATH=plugins/vulnerwise/skills/vulnerwise/scripts uv run --no-project --python ">=3.11" \
  --with "packaging>=23" python -m vulnerwise audit caminho/do/projeto
```

| Opção | Efeito |
|---|---|
| `path` | Diretório do projeto ou um manifesto (padrão: `.`) |
| `--format md\|json` | Markdown (padrão) ou JSON |
| `--lang en\|pt-BR` | Idioma do relatório Markdown (padrão: `en`) |
| `-o ARQUIVO` | Grava o relatório num arquivo em vez da saída padrão |
| `--freeze-file ARQUIVO` | Audita a saída do `pip freeze`; `-` lê da entrada padrão |
| `--offline` | Não acessa a rede; usa só o cache |
| `--no-nvd` | Não consulta o NVD para notas CVSS ausentes |
| `--no-epss` | Não consulta o FIRST EPSS |
| `--no-pip-audit` | Não roda o pip-audit, mesmo se estiver instalado (ele só verifica pacotes PyPI) |
| `--no-usage` | Não procura imports no código (Python; JavaScript, TypeScript e Go, heurística) |
| `--no-osv-scanner` | Não roda o osv-scanner, mesmo se estiver instalado |
| `--bandit` | Roda o Bandit no código Python, se estiver instalado |
| `--cache-dir DIR` | Diretório do cache (padrão: `~/.cache/vulnerwise`) |

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | Nenhuma vulnerabilidade confirmada, e a análise está completa |
| 1 | Pelo menos uma dependência afetada |
| 2 | Erro de uso: caminho inexistente ou nenhum manifesto |
| 3 | Nada confirmado, mas o resultado está incompleto (versões indeterminadas, fonte degradada, ou lock files e dependências não analisados) |

O código 3 é proposital: na CI, trate-o como "não comprovado limpo", e não como sucesso.

## Exemplo

Trecho de uma execução real em [examples/vulnerable-project](examples/vulnerable-project) em 2026-11-25 (código de saída 1), com o relatório padrão em inglês. Os números mudam conforme as fontes são atualizadas.

```markdown
| Field | Result |
|---|---|
| Overall risk | **Critical** |
| Dependencies analyzed | 19 (9 direct; 10 transitive; 18 pinned, 1 floating, 0 unknown) |
| Confirmed vulnerabilities | 166 in 10 packages |
| Indeterminate | 0 in pinned versions; 1 dependency with no determined version |
| Known active exploitation | **Yes**: 1 in CISA KEV |
| Probable code usage | flask, jinja2, pillow, pyyaml, requests |
```

```markdown
| # | Risk | Package | Version | IDs | CVSS | KEV | EPSS | Fixed in | Status | Usage | Evidence |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Critical | pillow | 8.0.0 | CVE-2023-4863 (… GHSA-j7hp-h8jx-5ppr …) | 8.8 (v3.1, OSV.dev (GHSA)) | **Yes** | 0.528 (p99) | 10.0.1 | affected | probable (app.py:13) | requirements.txt:7 |
| 2 | Critical | django | 3.2.5 | CVE-2022-34265 (… GHSA-p64x-8rxx-wf6q …) | 9.8 (v3.1, OSV.dev (GHSA)) | not listed | 0.213 (p98) | 3.2.14 | affected | import not found | requirements.txt:8 |
```

Dentro de um nível de risco, a KEV vem primeiro, depois o percentil EPSS, depois o CVSS: a linha do django fica acima de outros achados 9.8 porque a probabilidade prevista de exploração é maior. O EPSS nunca altera o nível em si.

O relatório completo continua com todos os achados e seus detalhes, as dependências cuja versão não pôde ser determinada (aqui, `pytest>=6`, com um piso sugerido), uma tabela de correção com comandos para pip, poetry e uv, as fontes consultadas com suas datas e as limitações.

## O que é lido

- `requirements*.txt`, incluindo inclusões `-r` (arquivos de restrição `-c` geram aviso, mas não são auditados)
- `pyproject.toml`: PEP 621, grupos de dependência da PEP 735, Poetry e uv
- `poetry.lock`, `uv.lock`, `Pipfile.lock`
- `setup.cfg` e `setup.py`, este lido estaticamente com `ast` (nunca executado)
- saída do `pip freeze`
- npm: `package-lock.json` e `npm-shrinkwrap.json` (lockfile v1, v2 e v3, inclusive cópias aninhadas) e `package.json`
- Cargo: `Cargo.lock` e `Cargo.toml` (tabelas de dev, build e target, dependências renomeadas e de workspace; membros do workspace são cobertos pelo lock da raiz)
- Go: `go.mod` (`require`, `// indirect`, `replace` e `exclude`; o `go.sum` não é fonte de versões)
- SBOMs CycloneDX JSON (1.4 a 1.6), passados como caminho: `bom.json`, `*.bom.json`, `*sbom.json` ou `*.cdx.json`. O ecossistema de cada componente vem do seu purl (`pkg:pypi`, `pkg:npm`, `pkg:cargo`, `pkg:golang`); os demais componentes são listados como não analisados. Um SBOM recebe versões-alvo, mas não comandos, porque não diz qual gerenciador o gerou, nem busca de imports
- Com o [osv-scanner](https://github.com/google/osv-scanner) 2 instalado (opcional, veja abaixo): `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `pdm.lock` e `pylock.toml`, além dos lock files de Ruby, PHP, Gradle, .NET, Dart, Elixir, R, Conan e Haskell, cujos pacotes são listados como não analisados

### osv-scanner (opcional)

O vulnerwise nunca instala o osv-scanner. Se quiser que os lock files acima sejam lidos, instale-o você mesmo pelas [instruções oficiais](https://google.github.io/osv-scanner/installation/) (por exemplo `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`, ou `brew install osv-scanner`). O vulnerwise o procura no `PATH` e depois em `$GOBIN`, `$GOPATH/bin`, `~/go/bin` e nos diretórios do Homebrew, e usa só a versão 2.

Só a lista de pacotes dele é usada: as vulnerabilidades continuam sendo consultadas e avaliadas pelo vulnerwise, então o relatório é igual ao de qualquer outro lock file. O osv-scanner consulta o osv.dev por conta própria, por isso não roda com `--offline`; `--no-osv-scanner` o desliga. Sem ele, um `yarn.lock` aparece no resumo como não analisado (`yarn.lock (needs osv-scanner)`) e a auditoria termina com código 3. A tabela de fontes do relatório mostra a versão e o caminho usados. `examples/vulnerable-yarn` é um projeto para testar.

Em cada diretório e ecossistema, o `pip freeze` prevalece sobre o lock file, que prevalece sobre as declarações; um `package-lock.json` nunca se sobrepõe aos manifestos Python ao lado dele. Ambientes virtuais, `node_modules`, diretórios de build e diretórios marcados como cache, como o `target/` do Cargo, são ignorados. O uso provável é verificado para pacotes Python e, com uma busca heurística de imports em JavaScript, TypeScript e Go que o relatório identifica como tal, para pacotes npm e módulos Go; achados de Rust aparecem como "não verificado". `examples/vulnerable-node`, `examples/vulnerable-rust` e `examples/vulnerable-go` são projetos para testar, e `examples/vulnerable-sbom/bom.cdx.json` é um SBOM.

## Fontes, cache e modo offline

| Fonte | Para quê | Obrigatória |
|---|---|---|
| [OSV.dev](https://osv.dev) | Advisories (inclui os da PyPA e do GitHub) | sim |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Exploração ativa conhecida | sim |
| [FIRST EPSS](https://www.first.org/epss/) | Probabilidade prevista de exploração nos próximos 30 dias; ordena os achados, nunca altera o nível de risco | não |
| [NVD](https://nvd.nist.gov) | CVSS quando o OSV não traz nota utilizável | não |
| pip-audit, Bandit | Verificações extras, só se estiverem instalados | não |
| [osv-scanner](https://github.com/google/osv-scanner) | Lê lock files do yarn, pnpm, bun, pdm e outros, só se estiver instalado | não |

This product uses the NVD API but is not endorsed or certified by the NVD. (Aviso exigido pelos termos de uso do NVD; os relatórios o exibem sempre que o NVD é consultado.)

As respostas ficam em cache (consultas ao OSV por 6 h, registros do OSV por 7 dias, KEV, EPSS e NVD por 24 h). Se a rede falhar, é usado o cache vencido e o relatório fica marcado como degradado. Dados do cache mantêm a data da consulta original.

`--offline` usa só o cache. Para prepará-lo, rode a mesma auditoria uma vez com rede; sem cache, a execução offline sai degradada e com código 3.

As notas EPSS são da [FIRST](https://www.first.org/epss/).

Sem chave, o NVD aceita 5 requisições a cada 30 s, então a CLI consulta no máximo 10 CVEs por execução. Defina `NVD_API_KEY` ([peça uma](https://nvd.nist.gov/developers/request-an-api-key)) para subir esse limite para 100.

## Limitações

- Só PyPI, npm, crates.io e Go. Pacotes do sistema, imagens de contêiner, outros ecossistemas e outros índices não são avaliados; os pacotes de outros ecossistemas encontrados pelo osv-scanner são listados como não analisados.
- Sem lock file nem `pip freeze`, as dependências transitivas não são conhecidas.
- Marcadores de ambiente não são avaliados: a dependência é auditada mesmo que não se aplique à sua plataforma.
- O EPSS prevê a exploração de uma CVE em geral, não no seu projeto. Uma nota baixa não é evidência de que a falha não é explorada.
- "Uso provável" significa que o pacote é importado. Não prova que o código vulnerável é alcançável, e nunca altera o nível de risco.
- A versão corrigida sugerida não é verificada contra advisories que não afetam a versão atual. Rode a auditoria de novo depois de atualizar.

A lista completa está em [reference/limitations.md](plugins/vulnerwise/skills/vulnerwise/reference/limitations.md) e os campos do relatório em [reference/report.md](plugins/vulnerwise/skills/vulnerwise/reference/report.md) (em inglês).

## Desenvolvimento

```bash
uv run pytest                                        # offline; usa respostas reais gravadas
uv run ruff check . && uv run ruff format --check .
uv run mypy                                          # strict
claude plugin validate .
```

Só `plugins/vulnerwise/` é instalado; testes, exemplos e ferramentas ficam fora dele. As respostas reais gravadas para os testes são dados de terceiros; a origem e as licenças estão em [tests/fixtures/README.md](tests/fixtures/README.md) (em inglês). O [CLAUDE.md](CLAUDE.md) traz as regras de estrutura e comportamento, e o [docs/PLAN.md](docs/PLAN.md) o plano atual.

## Segurança

Para relatar uma vulnerabilidade no próprio vulnerwise, veja o [SECURITY.md](SECURITY.md) (em inglês). As mudanças estão no [CHANGELOG.md](CHANGELOG.md).

## Licença

[MIT](LICENSE). Os dados de teste gravados mantêm as próprias licenças; veja [tests/fixtures/README.md](tests/fixtures/README.md).
