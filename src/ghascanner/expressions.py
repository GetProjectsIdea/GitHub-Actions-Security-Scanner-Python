"""Find ``${{ ... }}`` expressions and decide whether they carry attacker input."""

from __future__ import annotations

import re
from collections.abc import Iterator

EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_BRACKET = re.compile(r"\[\s*['\"]([A-Za-z0-9_\-]+)['\"]\s*\]")
_INDEX = re.compile(r"\[\s*(\d+|\*)\s*\]")

# Context values that anyone who can open an issue, a pull request or a
# comment can control. Based on GitHub Security Lab guidance on untrusted input.
_UNTRUSTED = [
    r"github\.event\.issue\.(title|body)",
    r"github\.event\.pull_request\.(title|body)",
    r"github\.event\.comment\.body",
    r"github\.event\.review\.body",
    r"github\.event\.review_comment\.body",
    r"github\.event\.discussion\.(title|body)",
    r"github\.event\.pages\.\*?\.?page_name",
    r"github\.event\.commits\.\*?\.?(message|author\.(email|name))",
    r"github\.event\.head_commit\.(message|author\.(email|name))",
    r"github\.event\.pull_request\.head\.(ref|label|repo\.default_branch)",
    r"github\.head_ref",
    r"github\.event\.workflow_run\.(head_branch|display_title)",
    r"github\.event\.workflow_run\.head_commit\.(message|author\.(email|name))",
    r"github\.event\.workflow_run\.pull_requests\.\*?\.?head\.ref",
    r"to_?json\(\s*github\.event\s*\)",
]
UNTRUSTED_RX = re.compile(r"(?<![\w.])(" + "|".join(_UNTRUSTED) + r")(?![\w])", re.I)

SECRETS_RX = re.compile(r"(?<![\w.])secrets\.[A-Za-z_][A-Za-z0-9_]*|secrets\[", re.I)
TOJSON_SECRETS_RX = re.compile(r"to_?json\(\s*secrets\s*\)", re.I)


def normalize(expr: str) -> str:
    """``github.event['issue'].title`` -> ``github.event.issue.title``; ``[0]`` -> ``.*``."""
    expr = _BRACKET.sub(r".\1", expr)
    expr = _INDEX.sub(".*", expr)
    return re.sub(r"\s+", " ", expr).strip()


def expressions(text: str) -> Iterator[tuple[int, str]]:
    """Yield (offset, normalized inner expression) for each ``${{ }}`` in text."""
    for m in EXPR.finditer(text):
        yield m.start(), normalize(m.group(1))


def untrusted_refs(expr: str) -> list[str]:
    """Return the attacker-controllable context paths used in an expression."""
    return [m.group(0) for m in UNTRUSTED_RX.finditer(normalize(expr))]


def uses_secrets(expr: str) -> bool:
    return bool(SECRETS_RX.search(expr) or TOJSON_SECRETS_RX.search(expr))
