# Limitações conhecidas

## Cobertura

- Só o ecossistema PyPI. Dependências de sistema, imagens de contêiner, extensões nativas empacotadas e pacotes de outros índices não são avaliados.
- Pacotes vindos de git, caminho local, URL ou instalação editável ficam com versão desconhecida: o número declarado não garante correspondência com um release publicado.
- Sem lock file nem `pip freeze`, não há dependências transitivas: só as declaradas são auditadas.
- `setup.py` é lido estaticamente; listas calculadas em tempo de execução não são lidas (há aviso). `pyproject.toml` com `dynamic = ["dependencies"]` também não.
- Arquivos de restrição (`-c constraints.txt`) não são auditados: não instalam pacotes.
- Marcadores de ambiente (`; python_version < "3.10"`, `sys_platform`) não são avaliados: a dependência é auditada mesmo que não se aplique à plataforma atual.
- Restrições do Poetry com `||` não têm equivalente PEP 440 e viram versão desconhecida.

## Avaliação

- Ausência de resultado não prova ausência de vulnerabilidades: vale só para as fontes consultadas, na data indicada, e para as versões identificadas.
- Versões flutuantes nunca viram "afetado" nem "seguro": a análise diz se a faixa admite versões afetadas. Exclusões `!=` são ignoradas (alarga a faixa, postura conservadora).
- A versão corrigida sugerida é a menor que sai dos intervalos afetados pelos achados atuais. Ela não é verificada contra advisories que não afetam a versão atual; reexecute a auditoria após atualizar.
- A unificação por aliases junta tudo o que compartilha algum ID. Quando uma fonte agrupa CVEs distintas sob um mesmo ID (o pip-audit faz isso em alguns registros PYSEC), elas viram um único achado; todos os IDs continuam listados.
- O nível de risco não considera exposição, autenticação, configuração ou pré-condições do advisory. Ele combina CVSS publicado e KEV; o contexto do projeto fica com quem lê o relatório.

## Uso provável e Bandit

- "Uso provável" detecta imports, inclusive `importlib.import_module` e `__import__` com nome literal. Não detecta uso por plugins, entry points, strings montadas em tempo de execução, nem chamada da função vulnerável. Dependências transitivas normalmente não são importadas pelo projeto, e isso não significa que não sejam usadas.
- O nome importável vem do ambiente virtual do projeto quando existe; sem ele, de uma tabela de casos conhecidos e do nome normalizado. Pacotes com nome de módulo incomum podem aparecer como "import não encontrado".
- O Bandit aponta padrões, não vulnerabilidades confirmadas: há falsos positivos e falsos negativos. Os achados dele não alteram o risco das dependências.
