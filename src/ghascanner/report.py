"""Text, JSON, SARIF 2.1.0 and GitHub annotation output."""

from __future__ import annotations

import json

from . import __version__
from .model import SEV_RANK
from .rules import RULES
from .scanner import ScanResult

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[37m"}
RESET, BOLD, DIM, GREEN = "\033[0m", "\033[1m", "\033[2m", "\033[1;32m"
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def text_report(res: ScanResult, color: bool = False) -> str:
    c = (lambda code, s: f"{code}{s}{RESET}") if color else (lambda code, s: s)
    lines = [c(BOLD, f"ghascan {__version__}") + f"  scanned {len(res.files)} file(s)", ""]
    for f in res.findings:
        tag = c(COLORS[f.severity], f" {f.severity.upper():8} ")
        where = f"{f.file}:{f.line}"
        ctx = " ".join(x for x in (f"job={f.job}" if f.job else "", f"step={f.step}" if f.step else "") if x)
        lines.append(f"{tag} {c(BOLD, f.rule)} {where}  {c(DIM, ctx)}".rstrip())
        lines.append(f"           {f.message}")
        lines.append(c(DIM, f"           fix: {f.fix}"))
    counts = res.counts()
    if res.findings:
        lines.append("")
    summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"
    extra = []
    if res.suppressed:
        extra.append(f"{res.suppressed} suppressed")
    if res.baselined:
        extra.append(f"{res.baselined} in baseline")
    status = c(GREEN, "OK") if not res.findings else c(COLORS[res.worst()], "FINDINGS")
    lines.append(f"{status} {len(res.findings)} finding(s): {summary}" + (f" ({', '.join(extra)})" if extra else ""))
    return "\n".join(lines) + "\n"


def json_report(res: ScanResult) -> str:
    return json.dumps({"tool": "ghascan", "version": __version__, "files": res.files, "summary": res.counts(),
                       "suppressed": res.suppressed, "baselined": res.baselined,
                       "findings": [f.to_dict() for f in res.findings]}, indent=2) + "\n"


def sarif_report(res: ScanResult) -> str:
    used = sorted({f.rule for f in res.findings} | set(RULES))
    rules = [{
        "id": rid, "name": RULES[rid].title.replace(" ", ""),
        "shortDescription": {"text": RULES[rid].title},
        "fullDescription": {"text": RULES[rid].description},
        "help": {"text": RULES[rid].fix, "markdown": f"{RULES[rid].fix}\n\n[GitHub documentation]({RULES[rid].help_url})"},
        "helpUri": RULES[rid].help_url,
        "defaultConfiguration": {"level": SARIF_LEVEL[RULES[rid].severity]},
        "properties": {"tags": ["security", "github-actions", "ci-cd"],
                       "security-severity": SECURITY_SEVERITY[RULES[rid].severity]},
    } for rid in used]
    index = {rid: i for i, rid in enumerate(used)}
    results = [{
        "ruleId": f.rule, "ruleIndex": index[f.rule], "level": SARIF_LEVEL[f.severity],
        "message": {"text": f.message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                            "region": {"startLine": f.line}}}],
        "partialFingerprints": {"ghascan/v1": f.fingerprint},
        "properties": {"severity": f.severity, "security-severity": SECURITY_SEVERITY[f.severity],
                       **({"job": f.job} if f.job else {}), **({"step": f.step} if f.step else {})},
    } for f in res.findings]
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "ghascan", "version": __version__, "semanticVersion": __version__,
                            "informationUri": "https://github.com/GetProjectsIdea/GitHub-Actions-Security-Scanner-Python",
                            "rules": rules}},
        "results": results}]}
    return json.dumps(doc, indent=2) + "\n"


def github_report(res: ScanResult) -> str:
    """GitHub workflow commands, shown as annotations on the pull request diff."""
    out = []
    for f in res.findings:
        level = "error" if SEV_RANK[f.severity] >= SEV_RANK["high"] else "warning" if f.severity == "medium" else "notice"
        msg = f"{f.message}. Fix: {f.fix}".replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        out.append(f"::{level} file={f.file},line={f.line},title={f.rule} {f.severity}::{msg}")
    return "\n".join(out) + ("\n" if out else "")


FORMATS = {"json": json_report, "sarif": sarif_report, "github": github_report}
