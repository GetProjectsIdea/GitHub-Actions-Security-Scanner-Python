"""YAML loading with line numbers, tuned for GitHub Actions workflow files.

PyYAML follows YAML 1.1, where a bare ``on`` key is read as the boolean True.
GitHub Actions treats ``on`` as a string, so this loader only resolves
``true`` and ``false`` as booleans. Every mapping, list and string keeps the
1-based line where it starts so findings can point at the exact line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode


class GHALoader(yaml.SafeLoader):
    """SafeLoader that does not turn on/off/yes/no into booleans."""


GHALoader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:bool"]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}
GHALoader.add_implicit_resolver(
    "tag:yaml.org,2002:bool", re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$"), list("tTfF")
)


class YMap(dict):
    """A dict that remembers its own line and the line of each key."""

    line: int = 0

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.key_lines: dict = {}

    def key_line(self, key, default: int | None = None) -> int:
        return self.key_lines.get(key, default if default is not None else self.line)


class YList(list):
    line: int = 0


class YStr(str):
    """A string with the line where its content starts.

    ``block`` is True for literal (``|``) and folded (``>``) scalars, whose
    content starts on the line after the indicator.
    """

    line: int = 0
    block: bool = False

    def line_at(self, offset: int) -> int:
        """Line number of the character at ``offset`` (exact for literal blocks)."""
        return self.line + self.count("\n", 0, max(0, offset))


class YAMLError(ValueError):
    def __init__(self, message: str, line: int = 1):
        super().__init__(message)
        self.line = line


def _wrap_str(value: str, node: ScalarNode) -> YStr:
    s = YStr(value)
    s.block = node.style in ("|", ">")
    s.line = node.start_mark.line + 1 + (1 if s.block else 0)
    return s


_STD_TAGS = {"tag:yaml.org,2002:map", "tag:yaml.org,2002:seq"}


def _build(node, loader: GHALoader, seen: dict):
    if id(node) in seen:  # YAML aliases reuse nodes
        return seen[id(node)]
    if isinstance(node, (MappingNode, SequenceNode)) and node.tag not in _STD_TAGS:
        raise YAMLError(f"unsupported YAML tag {node.tag}", node.start_mark.line + 1)
    if isinstance(node, MappingNode):
        loader.flatten_mapping(node)  # resolves "<<" merge keys
        m = YMap()
        m.line = node.start_mark.line + 1
        seen[id(node)] = m
        for knode, vnode in node.value:
            key = _build(knode, loader, seen)
            if isinstance(key, (YMap, YList)):
                key = str(key)
            key = str(key) if isinstance(key, YStr) else key
            m[key] = _build(vnode, loader, seen)
            m.key_lines[key] = knode.start_mark.line + 1
        return m
    if isinstance(node, SequenceNode):
        lst = YList()
        lst.line = node.start_mark.line + 1
        seen[id(node)] = lst
        lst.extend(_build(v, loader, seen) for v in node.value)
        return lst
    value = loader.construct_object(node, deep=True)
    if isinstance(value, str):
        return _wrap_str(value, node)
    return value


def load_yaml(text: str):
    """Parse one YAML document into YMap/YList/YStr objects with line numbers."""
    loader = GHALoader(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        return _build(node, loader, {})
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark or exc.context_mark
        line = mark.line + 1 if mark else 1
        raise YAMLError(f"invalid YAML: {exc.problem or exc}", line) from None
    except yaml.YAMLError as exc:
        raise YAMLError(f"invalid YAML: {exc}") from None
    finally:
        loader.dispose()


@dataclass
class Document:
    """A parsed workflow or action file plus its raw lines (for suppressions)."""

    path: Path
    rel: str
    kind: str  # "workflow" or "action"
    data: object
    text: str
    lines: list[str] = field(default_factory=list)


def classify(path: Path) -> str:
    return "action" if path.name in ("action.yml", "action.yaml") else "workflow"
