"""Find workflow and action files, run the rules, apply suppressions and baselines."""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from .loader import Document, YAMLError, classify, load_yaml
from .model import SEV_RANK, Finding
from .rules import RULES, _f, run_rules

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", "dist", "build"}
SUPPRESS = re.compile(r"#\s*ghascan:\s*ignore(?:\[([A-Z0-9_,\s]+)\])?", re.I)


def is_workflow_path(p: Path) -> bool:
    parts = p.parts
    return p.suffix in (".yml", ".yaml") and len(parts) >= 3 and parts[-3] == ".github" and parts[-2] == "workflows"


def discover(target: Path) -> list[Path]:
    """Workflow files under any .github/workflows directory plus composite action.yml files."""
    if target.is_file():
        return [target]
    found = []
    for p in sorted(target.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(target).parts[:-1]) or not p.is_file():
            continue
        if is_workflow_path(p) or p.name in ("action.yml", "action.yaml"):
            found.append(p)
    return found


def _rel(p: Path, root: Path) -> str:
    try:
        return p.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def parse_file(path: Path, root: Path) -> tuple[Document, list[Finding]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    doc = Document(path=path, rel=_rel(path, root), kind=classify(path), data=None, text=text, lines=text.splitlines())
    try:
        doc.data = load_yaml(text)
    except YAMLError as exc:
        return doc, [_f(doc, "GHA000", exc.line, str(exc))]
    return doc, []


def suppressed(doc: Document, f: Finding) -> bool:
    """``# ghascan: ignore`` or ``# ghascan: ignore[GHA003]`` on the line or the line above."""
    for ln in (f.line, f.line - 1):
        if 1 <= ln <= len(doc.lines):
            m = SUPPRESS.search(doc.lines[ln - 1])
            if m and (not m.group(1) or f.rule in {x.strip().upper() for x in m.group(1).split(",")}):
                return True
    return False


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    suppressed: int = 0
    baselined: int = 0

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
        for f in self.findings:
            out[f.severity] += 1
        return out

    def worst(self) -> str | None:
        return max((f.severity for f in self.findings), key=SEV_RANK.get, default=None)


def load_baseline(path: Path) -> dict:
    data = json.loads(path.read_text())
    if not isinstance(data, dict) or "fingerprints" not in data:
        raise ValueError(f"{path} is not a ghascan baseline file")
    return data


def write_baseline(result: ScanResult, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {"tool": "ghascan", "version": 1, "fingerprints": sorted({f.fingerprint for f in result.findings}),
            "workflows": dict(sorted(result.hashes.items()))}
    path.write_text(json.dumps(data, indent=2) + "\n")


def scan(targets: list[Path], *, ignore: set[str] = frozenset(), min_severity: str = "info",
         baseline: dict | None = None, exclude: list[str] | tuple[str, ...] = ()) -> ScanResult:
    res = ScanResult()
    ignore = {i.upper() for i in ignore}
    for target in targets:
        root = target if target.is_dir() else (target.parents[2] if is_workflow_path(target.resolve()) else target.parent)
        for path in discover(target):
            if exclude and any(fnmatch.fnmatch(_rel(path, root), pat) for pat in exclude):
                continue
            doc, errs = parse_file(path, root)
            res.files.append(doc.rel)
            if doc.kind == "workflow":
                res.hashes[doc.rel] = file_hash(path)
            findings = errs or run_rules(doc)
            if baseline is not None and doc.kind == "workflow":
                known = baseline.get("workflows", {})
                if doc.rel not in known:
                    findings.append(_f(doc, "GHA012", 1, "workflow file is not in the baseline (new file)", evidence="new"))
                elif known[doc.rel] != res.hashes[doc.rel]:
                    findings.append(_f(doc, "GHA012", 1, "workflow file changed since the baseline was written",
                                       evidence="changed:" + res.hashes[doc.rel][:12]))
            for f in findings:
                if f.rule in ignore or SEV_RANK[f.severity] < SEV_RANK[min_severity]:
                    continue
                if suppressed(doc, f):
                    res.suppressed += 1
                    continue
                if baseline is not None and f.rule != "GHA012" and f.fingerprint in set(baseline.get("fingerprints", [])):
                    res.baselined += 1
                    continue
                res.findings.append(f)
    res.findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.file, f.line, f.rule))
    return res


__all__ = ["RULES", "ScanResult", "discover", "load_baseline", "scan", "write_baseline"]
