# vulnerwise

Claude Code plugin that audits known vulnerabilities in project dependencies. Read [docs/PROPOSAL.md](docs/PROPOSAL.md) for the goals, principles, decisions and roadmap before planning new work.

## Commands

Run from the repo root:

```bash
uv run pytest                                   # offline tests, recorded API responses
uv run ruff check . && uv run ruff format --check .
uv run mypy                                     # strict
claude plugin validate .
```

Run the CLI as the skill does:

```bash
PYTHONPATH=plugins/vulnerwise/skills/vulnerwise/scripts uv run --no-project --python ">=3.11" \
  --with "packaging>=23" python -m vulnerwise audit examples/vulnerable-project
```

Test an install in an isolated config. `marketplace add .` is rejected, so give an absolute path:

```bash
CLAUDE_CONFIG_DIR=$(mktemp -d) sh -c 'claude plugin marketplace add "$PWD" && claude plugin install vulnerwise@vulnerwise'
```

## Layout rules

- Two plugin manifests describe the same plugin: `.claude-plugin/plugin.json` (Claude Code) and `plugin.json` (Agent Plugins 1.0, read by Copilot and Antigravity). Change both together; a test checks they agree with `__version__`.
- Only `plugins/vulnerwise/` is copied on install. Keep tests, examples, caches and virtualenvs outside it. Tool caches go to `.cache/`, and the root `conftest.py` disables bytecode writing.
- Hexagonal: `domain/` has no I/O and imports only the standard library and itself (no `packaging`; `tests/test_architecture.py` enforces it). Version grammars are adapters in `adapters/ecosystems/` behind `VersionScheme`/`EcosystemRules`. Adapters implement `ports/`, and `cli.py` is the only composition root.
- Runtime dependencies are the standard library plus `packaging`. Python 3.11+.
- Tests never touch the network. New sources get a fake transport plus a real response recorded into `tests/fixtures/`.

## Docstrings

Every module, public class, function and method has a Google-style docstring. Ruff (`D` rules, google convention) checks that they exist and are well formed; the content is on you:

- First line: what it does, in one sentence. Then why: the rule, invariant or evidence principle it protects.
- `Args:`, `Returns:` and `Raises:` give meaning, units and edge cases (`None`, empty, failure), not a repeat of the type hints. Add `Example:` to parsers and pure rules when it helps; examples run as doctests in `uv run pytest`, so keep them exact.
- Constructor arguments go in the class docstring, not in `__init__`.
- A source adapter names its endpoint, its limits, its cache TTL and the `SourceState` it returns on failure.
- A private helper gets a docstring when its logic is not obvious from the name.

## Behaviour rules

The evidence principles in docs/PROPOSAL.md are enforced by tests. Keep them:

- three statuses: a floating or unknown version is indeterminate;
- a failed required source makes the report degraded;
- cite the source and its original query date;
- KEV absence reads "not in the catalog";
- probable usage and EPSS never change the risk level; a low EPSS is never "not exploited".
