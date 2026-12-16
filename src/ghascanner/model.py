"""Findings, severities and helpers that walk workflow and action structure."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field

from .loader import YList, YMap, YStr

SEVERITIES = ["info", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Events whose workflows run with secrets and a token that can write to the
# base repository while reacting to content from people without write access.
PRIVILEGED_EVENTS = {"pull_request_target", "workflow_run", "issue_comment", "issues", "discussion",
                     "discussion_comment", "pull_request_review", "pull_request_review_comment"}
# Events that can be started by people outside the repository (forks, comments).
EXTERNAL_EVENTS = PRIVILEGED_EVENTS | {"pull_request"}


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str
    fix: str = ""
    job: str = ""
    step: str = ""
    evidence: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        """Stable ID that ignores line numbers, so baselines survive edits."""
        raw = "|".join([self.rule, self.file, self.job, self.step, self.evidence or self.message])
        return hashlib.sha256(raw.encode()).hexdigest()[:20]

    def to_dict(self) -> dict:
        d = asdict(self)
        d.pop("extra")
        d["fingerprint"] = self.fingerprint
        return d


def as_map(value) -> YMap:
    return value if isinstance(value, YMap) else YMap()


def as_list(value) -> YList:
    return value if isinstance(value, YList) else YList()


def triggers(wf: YMap) -> set[str]:
    """Event names from the ``on`` key (string, list or mapping form)."""
    on = wf.get("on", wf.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


@dataclass
class Step:
    job_id: str
    index: int
    data: YMap

    @property
    def label(self) -> str:
        name = self.data.get("name") or self.data.get("uses") or self.data.get("id")
        return str(name) if name else f"step {self.index + 1}"

    @property
    def uses(self) -> str:
        u = self.data.get("uses")
        return u if isinstance(u, str) else ""

    @property
    def run(self) -> YStr | None:
        r = self.data.get("run")
        return r if isinstance(r, str) else None

    @property
    def with_(self) -> YMap:
        return as_map(self.data.get("with"))

    @property
    def line(self) -> int:
        return self.data.line

    def action_name(self) -> str:
        """``actions/checkout`` for ``actions/checkout@v4`` (lower case)."""
        return self.uses.split("@", 1)[0].lower()


def jobs(doc_data: YMap) -> list[tuple[str, YMap]]:
    return [(str(k), v) for k, v in as_map(doc_data.get("jobs")).items() if isinstance(v, YMap)]


def steps_of(job_id: str, job: YMap) -> list[Step]:
    return [Step(job_id, i, s) for i, s in enumerate(as_list(job.get("steps"))) if isinstance(s, YMap)]


def all_steps(doc_kind: str, data: YMap) -> list[Step]:
    if doc_kind == "action":
        runs = as_map(data.get("runs"))
        return steps_of("(composite)", runs) if str(runs.get("using", "")).lower() == "composite" else []
    out: list[Step] = []
    for jid, job in jobs(data):
        out.extend(steps_of(jid, job))
    return out
