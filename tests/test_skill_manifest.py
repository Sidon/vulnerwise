"""SKILL.md must follow the open Agent Skills format, so other agents can load it.

The rules mirror the official ``skills-ref`` validator (agentskills.io): only the
six standard fields, ``name`` matching the folder, and the length limits.
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

import pytest

SKILL_DIR = Path(__file__).resolve().parents[1] / "plugins" / "vulnerwise" / "skills" / "vulnerwise"
SKILL_MD = SKILL_DIR / "SKILL.md"

ALLOWED_FIELDS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == "'":
        return raw[1:-1].replace("''", "'")
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1]
    return raw


def _frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    assert lines[0] == "---", "SKILL.md must start with a YAML frontmatter block"
    end = lines.index("---", 1)
    fields: dict[str, str] = {}
    for line in lines[1:end]:
        match = re.fullmatch(r"([a-z][a-z-]*):\s*(.*)", line)
        assert match, f"unsupported frontmatter line (keep it flat, one line per field): {line!r}"
        key, value = match.groups()
        assert key not in fields, f"duplicate field {key!r}"
        fields[key] = _unquote(value)
    return fields


@pytest.fixture(scope="module")
def fields() -> dict[str, str]:
    return _frontmatter(SKILL_MD.read_text(encoding="utf-8"))


def test_only_standard_fields(fields: dict[str, str]) -> None:
    # skills-ref rejects unknown fields; Claude-only ones (argument-hint) break other agents.
    assert set(fields) <= ALLOWED_FIELDS, sorted(set(fields) - ALLOWED_FIELDS)


def test_name_follows_the_standard(fields: dict[str, str]) -> None:
    name = unicodedata.normalize("NFKC", fields["name"])
    assert 1 <= len(name) <= 64
    assert re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", name), name
    assert name == SKILL_DIR.name


def test_description_and_compatibility_lengths(fields: dict[str, str]) -> None:
    assert 1 <= len(fields["description"]) <= 1024
    assert 1 <= len(fields.get("compatibility", "x")) <= 500
    assert fields.get("license") == "MIT"


def test_body_has_no_claude_only_paths() -> None:
    # ${CLAUDE_SKILL_DIR} may be named once as a hint, but never inside a command.
    body = SKILL_MD.read_text(encoding="utf-8").split("---", 2)[2]
    commands = "\n".join(re.findall(r"```(?:bash)?\n(.*?)```", body, re.DOTALL))
    commands += "\n".join(re.findall(r"`([^`\n]*-m vulnerwise[^`\n]*)`", body))
    assert "CLAUDE_SKILL_DIR" not in commands
    assert "<skill-dir>/scripts" in commands


def test_relative_links_exist() -> None:
    body = SKILL_MD.read_text(encoding="utf-8")
    for target in re.findall(r"\]\(([^)#:]+)\)", body):
        assert (SKILL_DIR / target).is_file(), target


def test_skill_md_is_short() -> None:
    # The standard recommends keeping SKILL.md under 500 lines.
    assert len(SKILL_MD.read_text(encoding="utf-8").splitlines()) < 500
