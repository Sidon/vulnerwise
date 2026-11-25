# Projeto de exemplo vulnerável

Projeto para teste manual do vulnerwise. **Não instale as dependências nem execute o código.**

| Arquivo | O que exercita |
|---|---|
| `requirements.txt` | Versões fixadas antigas com vulnerabilidades publicadas (PyYAML 5.3, Jinja2 2.10, requests 2.25.0, urllib3 1.26.4, Pillow 8.0.0, Django 3.2.5) |
| `requirements-dev.txt` | Inclusão `-r` e uma faixa flutuante (`pytest>=6`), que deve sair como indeterminada |
| `service/pyproject.toml` + `service/uv.lock` | Subprojeto com lock gerado por `uv lock --exclude-newer 2021-06-01`: dependências transitivas e precedência do lock |
| `app.py` | Imports dos pacotes afetados ("uso provável") e padrões inseguros para o Bandit (yaml.load, pickle, `shell=True`, eval, token fixo) |

Resultado esperado (os números mudam conforme as fontes são atualizadas):

- risco geral **Crítico**, código de saída 1;
- Pillow 8.0.0 com CVE-2023-4863 presente na CISA KEV;
- PyYAML 5.3 com CVE-2020-1747 e CVE-2020-14343 (corrigidas em 5.3.1 e 5.4);
- dependências transitivas do `service/uv.lock` (werkzeug, urllib3, idna, certifi) auditadas;
- `pytest>=6` agrupado como indeterminado, com piso sugerido;
- com `--bandit`: uma ocorrência alta (`shell=True`) e médias para pickle, yaml.load e eval.

Teste offline: rode uma vez com rede e depois com `--offline`; sem cache, o relatório sai em modo degradado e com risco Indeterminado.
