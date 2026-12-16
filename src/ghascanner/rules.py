"""The ghascan rule set. Every rule is a pure function over one parsed file."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from .expressions import TOJSON_SECRETS_RX, expressions, untrusted_refs, uses_secrets
from .loader import Document, YMap, YStr
from .model import (
    EXTERNAL_EVENTS,
    PRIVILEGED_EVENTS,
    Finding,
    Step,
    all_steps,
    as_list,
    as_map,
    jobs,
    steps_of,
    triggers,
)

DOCS = "https://docs.github.com/en/actions/reference/security/secure-use"
PRT_DOCS = "https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target"
INJ_DOCS = "https://docs.github.com/en/actions/concepts/security/script-injections"
TOKEN_DOCS = "https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/controlling-permissions-for-github_token"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # default / maximum severity
    description: str
    fix: str
    help_url: str = DOCS


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("GHA000", "Workflow file could not be parsed", "medium",
         "The file is not valid YAML or is not a workflow/action mapping, so GitHub may ignore it and ghascan cannot check it.",
         "Fix the YAML syntax and run ghascan again."),
    Rule("GHA001", "Pwn request: privileged workflow checks out untrusted pull request code", "critical",
         "A pull_request_target, workflow_run or issue_comment workflow runs with secrets and a write token. "
         "Checking out the pull request head and then running anything from it lets a fork author run code with those secrets.",
         "Use the pull_request trigger for builds and tests, or split the job: build untrusted code without secrets, "
         "then handle results in a separate privileged workflow that never executes PR code.", PRT_DOCS),
    Rule("GHA002", "Script injection: untrusted input expanded inside a script", "critical",
         "${{ }} expressions are pasted into the script before the shell runs. An issue title, PR body, branch name or "
         "commit message containing shell syntax becomes code.",
         "Pass the value through an environment variable (env: TITLE: ${{ github.event.issue.title }}) and use \"$TITLE\" in the script.",
         INJ_DOCS),
    Rule("GHA003", "Action or reusable workflow not pinned to a full commit SHA", "high",
         "Tags and branches can be moved to new code by anyone who controls the action repository. "
         "Only a full 40-character commit SHA is immutable.",
         "Pin to the full commit SHA and keep the version in a comment: uses: actions/checkout@<40-char-sha> # v4.2.2"),
    Rule("GHA004", "Overly broad GITHUB_TOKEN permissions", "high",
         "write-all gives every step a token that can push code, create releases and change settings. "
         "Without a permissions block the token gets the repository default, which may be read and write.",
         "Add permissions: contents: read at the top of the workflow and grant extra scopes only to the jobs that need them.",
         TOKEN_DOCS),
    Rule("GHA005", "Secret printed to logs or dumped as a whole", "high",
         "Echoing a secret or serialising the whole secrets context with toJSON(secrets) puts credentials into logs or "
         "files. Masking is best-effort and breaks for encoded or split values.",
         "Never print secrets. Pass only the secret a step needs through env and never use toJSON(secrets)."),
    Rule("GHA006", "Possible secret exfiltration in a workflow step", "critical",
         "The step collects environment variables, runner memory or secrets and sends, encodes or uploads them, or it "
         "talks to a request-capture or tunnel service. This is the shape of secret-stealing workflows seen in real CI attacks.",
         "Treat as a security incident if you did not write it: disable the workflow, review who pushed it, rotate every "
         "secret the job could read and review audit logs."),
    Rule("GHA007", "actions/checkout leaves the token in .git/config", "low",
         "By default actions/checkout persists the GITHUB_TOKEN in the local git config, where later steps and uploaded "
         "artifacts can read it.",
         "Set with: persist-credentials: false unless a later step really needs to push."),
    Rule("GHA008", "Self-hosted runner reachable from pull requests", "medium",
         "Jobs triggered by pull requests or comments can run fork code on your self-hosted machine, which often keeps "
         "state and network access between jobs.",
         "Use GitHub-hosted or ephemeral runners for pull request jobs, or require approval for fork workflows."),
    Rule("GHA009", "secrets: inherit passed to an external reusable workflow", "medium",
         "secrets: inherit hands every repository and organisation secret to a workflow in another repository.",
         "Pass only the named secrets the called workflow needs."),
    Rule("GHA010", "ACTIONS_ALLOW_UNSECURE_COMMANDS enabled", "high",
         "This re-enables the deprecated set-env and add-path log commands, which let any text printed to the log change "
         "environment variables and PATH.",
         "Remove the variable and write to $GITHUB_ENV / $GITHUB_PATH files instead."),
    Rule("GHA011", "Privileged workflow writes dynamic data to GITHUB_ENV or GITHUB_PATH", "high",
         "In pull_request_target or workflow_run workflows, values from artifacts or PR data written to GITHUB_ENV or "
         "GITHUB_PATH can set variables such as LD_PRELOAD or BASH_ENV for later steps.",
         "Validate the data strictly, write it to a regular file or a step output, and never take variable names from untrusted input.",
         PRT_DOCS),
    Rule("GHA012", "New or changed workflow file compared with the baseline", "high",
         "A workflow that was not in the approved baseline appeared or changed. Attackers with a stolen token often add "
         "a new workflow on a throwaway branch to run their code with your secrets.",
         "Review the file and the commit that added it. If it is legitimate, refresh the baseline with --write-baseline."),
    Rule("GHA013", "Remote script piped straight into a shell", "medium",
         "curl | bash runs whatever the remote server returns today, with no pinning or integrity check.",
         "Download a pinned version, verify its checksum or signature, then run it."),
    Rule("GHA014", "High-risk trigger in use", "low",
         "pull_request_target and workflow_run run with secrets in reaction to untrusted activity. They are safe only "
         "when the workflow never executes untrusted code.",
         "Prefer pull_request. If you need the trigger, keep permissions minimal and never run PR code.", PRT_DOCS),
]}

FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
SHORT_SHA = re.compile(r"^[0-9a-f]{7,39}$")
VERSION_TAG = re.compile(r"^v?\d+(\.\d+){0,3}([-+.][0-9A-Za-z.\-]+)?$")
GITHUB_OWNED = ("actions/", "github/")

UNTRUSTED_REF = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|refs/pull/|github\.event\.pull_request\.number"
    r"|github\.event\.pull_request\.merge_commit_sha|github\.event\.workflow_run\.head_(sha|branch)"
    r"|github\.event\.issue\.number|head\.repo\.full_name|github\.event\.workflow_run\.head_repository",
    re.I,
)
FETCH_PR = re.compile(r"\bgh\s+pr\s+checkout\b|\bgit\s+fetch\b[^\n]*\bpull/|\bgit\s+(checkout|switch)\b[^\n]*\$\{\{[^}]*"
                      r"(head\.(sha|ref)|head_ref|head_sha)", re.I)
PRINT_CMD = re.compile(r"\b(echo|printf|print|cat|Write-Host|Write-Output|console\.log|puts)\b", re.I)
NET = re.compile(r"\b(curl|wget|nc|ncat|netcat|socat|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|"
                 r"requests\.(post|put|get)\(|urllib\.request|https?\.request\(|fetch\(", re.I)
ENCODE = re.compile(r"\b(base64|xxd|hexdump|openssl\s+enc|gzip\s*-c)\b", re.I)
ENV_DUMP = re.compile(
    r"\bprintenv\b|(^|[|;&(`]\s*|\$\()\s*env\s*($|[|>;)`])|\bset\s*\|\s*base64|/proc/[^\s'\"]*/(environ|mem|maps)\b|"
    r"Runner\.Worker|ACTIONS_ID_TOKEN_REQUEST_(TOKEN|URL)|ACTIONS_RUNTIME_TOKEN|to_?json\(\s*secrets\s*\)|"
    r"\bcat\s+[^\n|]*\.git/config|\bgit\s+config\s+[^\n]*--get-all\s+http\.|"
    r"os\.environ\.items\(\)|dict\(\s*os\.environ\s*\)|json\.dumps\(\s*(dict\()?os\.environ|JSON\.stringify\(\s*process\.env\s*\)",
    re.I | re.M,
)
EXFIL_HOSTS = re.compile(
    r"webhook\.site|requestbin|pipedream\.net|\bngrok(-free)?\.(io|app|dev)|\.lhr\.life|localhost\.run|"
    r"interact\.sh|\.oast\.(fun|me|site|live|pro|online)|burpcollaborator\.net|trycloudflare\.com|serveo\.net|"
    r"beeceptor\.com|hookbin\.com|requestcatcher\.com|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot",
    re.I,
)
TOKEN_VAR = re.compile(r"\$\{?[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PRIVATE_KEY|API_KEY|ACCESS_KEY)[A-Z0-9_]*\}?")
TRUSTED_HOSTS = re.compile(r"https?://([a-z0-9-]+\.)*(github\.com|githubusercontent\.com|ghcr\.io)(/|\s|$|['\"])", re.I)
ENV_FILE_WRITE = re.compile(r">>?\s*[\"']?\$\{?(GITHUB_ENV|GITHUB_PATH)\}?[\"']?", re.I)
DYNAMIC = re.compile(r"\$\(|`|\bcat\b|\$\{\{|\$[A-Za-z_]")
CURL_PIPE_SH = re.compile(r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(ba)?sh\s+<\(\s*(curl|wget)\b", re.I)
REDIRECT_TO_FILE = re.compile(r">\s*[\"']?[\w./${}-]+")


def _f(doc: Document, rule: str, line: int, message: str, severity: str | None = None, *, job: str = "",
       step: str = "", evidence: str = "", **extra) -> Finding:
    r = RULES[rule]
    return Finding(rule, severity or r.severity, doc.rel, max(1, int(line or 1)), message, r.fix, job, step, evidence, extra)


def _scripts(step: Step) -> list[tuple[str, YStr]]:
    """Inline code a step runs: run blocks and actions/github-script scripts."""
    out = []
    if step.run is not None:
        out.append(("run", step.run))
    if step.action_name() == "actions/github-script":
        script = step.with_.get("script")
        if isinstance(script, str):
            out.append(("script", script))
    return out


def _line(s, offset: int = 0) -> int:
    return s.line_at(offset) if isinstance(s, YStr) else 0


def _line_of(text: str, offset: int) -> tuple[int, str]:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    return start, text[start:end if end != -1 else len(text)]


# ---------------------------------------------------------------- rules

def rule_pwn_request(doc: Document, events: set[str]) -> list[Finding]:
    risky = events & {"pull_request_target", "workflow_run", "issue_comment"}
    if doc.kind != "workflow" or not risky:
        return []
    out = []
    for jid, job in jobs(doc.data):
        steps = steps_of(jid, job)
        for i, st in enumerate(steps):
            hit, line = "", st.line
            if st.action_name() == "actions/checkout":
                for key in ("ref", "repository"):
                    val = st.with_.get(key)
                    if isinstance(val, str) and UNTRUSTED_REF.search(val):
                        hit, line = f"{key}: {val.strip()}", st.with_.key_line(key)
                        break
            for _, code in _scripts(st):
                m = FETCH_PR.search(code)
                if m and not hit:
                    hit, line = _line_of(code, m.start())[1].strip(), _line(code, m.start())
            if not hit:
                continue
            runs_after = any(s.run is not None or (s.uses and s.action_name() != "actions/checkout") for s in steps[i + 1:])
            sev = "critical" if runs_after else "high"
            out.append(_f(doc, "GHA001", line,
                          f"'{sorted(risky)[0]}' workflow checks out untrusted pull request code ({hit})"
                          + (" and later steps run with secrets" if runs_after else ""), sev,
                          job=jid, step=st.label, evidence=hit))
    return out


def rule_script_injection(doc: Document, events: set[str]) -> list[Finding]:
    out = []
    privileged = bool(events & PRIVILEGED_EVENTS)
    for st in all_steps(doc.kind, doc.data):
        for kind, code in _scripts(st):
            for off, expr in expressions(code):
                refs = untrusted_refs(expr)
                if not refs:
                    continue
                sev = "critical" if privileged else "high"
                out.append(_f(doc, "GHA002", _line(code, off),
                              f"untrusted '{refs[0]}' is expanded directly inside a {kind} block", sev,
                              job=st.job_id, step=st.label, evidence=refs[0]))
    return out


def classify_ref(uses: str) -> tuple[str, str] | None:
    """Return (severity, reason) for an unpinned ``uses`` value, or None if pinned or local."""
    u = uses.strip()
    if not u or u.startswith(("./", "../", "$/")):  # local actions ($/ = repository root)
        return None
    if u.startswith("docker://"):
        if "@sha256:" in u:
            return None
        return "medium", "Docker image is referenced by tag, not by @sha256 digest"
    if "@" not in u:
        return "high", "no version at all, so the default branch runs"
    name, ref = u.rsplit("@", 1)
    if FULL_SHA.match(ref):
        return None
    if SHORT_SHA.match(ref):
        return "medium", f"short SHA '{ref}' can be ambiguous; use the full 40-character SHA"
    if not VERSION_TAG.match(ref):
        return "high", f"pinned to branch '{ref}', which changes on every push"
    owned = name.lower().startswith(GITHUB_OWNED)
    return ("low" if owned else "medium"), f"pinned to tag '{ref}', which can be moved"


def rule_unpinned(doc: Document, events: set[str]) -> list[Finding]:
    out = []
    for st in all_steps(doc.kind, doc.data):
        res = classify_ref(st.uses)
        if res:
            out.append(_f(doc, "GHA003", st.data.key_line("uses"), f"'{st.uses}': {res[1]}", res[0],
                          job=st.job_id, step=st.label, evidence=st.uses))
    if doc.kind == "workflow":
        for jid, job in jobs(doc.data):
            u = job.get("uses")
            if isinstance(u, str):
                res = classify_ref(u)
                if res:
                    out.append(_f(doc, "GHA003", job.key_line("uses"), f"reusable workflow '{u}': {res[1]}", res[0],
                                  job=jid, evidence=u))
    return out


def rule_permissions(doc: Document, events: set[str]) -> list[Finding]:
    if doc.kind != "workflow":
        return []
    out = []
    top = doc.data.get("permissions")
    if isinstance(top, str) and top.strip().lower() == "write-all":
        out.append(_f(doc, "GHA004", doc.data.key_line("permissions"), "workflow grants 'permissions: write-all'",
                      evidence="workflow:write-all"))
    job_list = jobs(doc.data)
    missing = []
    for jid, job in job_list:
        perm = job.get("permissions")
        if isinstance(perm, str) and perm.strip().lower() == "write-all":
            out.append(_f(doc, "GHA004", job.key_line("permissions"), f"job '{jid}' grants 'permissions: write-all'",
                          job=jid, evidence=f"{jid}:write-all"))
        if perm is None:
            missing.append(jid)
    if top is None and missing and job_list:
        sev = "medium" if events & PRIVILEGED_EVENTS else "low"
        out.append(_f(doc, "GHA004", 1, "no 'permissions' block, so the token gets the repository default "
                                        f"(jobs: {', '.join(missing)})", sev, evidence="missing-permissions"))
    return out


def rule_secret_logging(doc: Document, events: set[str]) -> list[Finding]:
    out, seen = [], set()

    def add(line, msg, job="", step="", ev=""):
        if (line, ev) not in seen:
            seen.add((line, ev))
            out.append(_f(doc, "GHA005", line, msg, job=job, step=step, evidence=ev))

    for st in all_steps(doc.kind, doc.data):
        for _, code in _scripts(st):
            for off, expr in expressions(code):
                if not uses_secrets(expr):
                    continue
                _, text = _line_of(code, off)
                if TOJSON_SECRETS_RX.search(expr):
                    add(_line(code, off), "the whole secrets context is serialised with toJSON(secrets)",
                        st.job_id, st.label, "toJSON(secrets)")
                elif PRINT_CMD.search(text) and not re.search(r"\|\s*(docker|helm|gh|npm|kubectl)\b.*(--password-stdin|login)", text):
                    add(_line(code, off), f"secret is printed by a command: {text.strip()[:80]}", st.job_id, st.label,
                        f"print:{expr}")
        for key, val in as_map(st.data.get("env")).items():
            if isinstance(val, str) and TOJSON_SECRETS_RX.search(val):
                add(as_map(st.data.get("env")).key_line(key), f"env '{key}' receives every secret via toJSON(secrets)",
                    st.job_id, st.label, "toJSON(secrets)")
    return out


def rule_exfiltration(doc: Document, events: set[str]) -> list[Finding]:
    out = []
    steps = all_steps(doc.kind, doc.data)
    uploads = {s.job_id for s in steps if s.action_name() == "actions/upload-artifact"}
    for st in steps:
        for _, code in _scripts(st):
            reasons, line = [], st.line
            host = EXFIL_HOSTS.search(code)
            if host:
                reasons.append(f"contacts request-capture/tunnel host '{host.group(0)}'")
                line = _line(code, host.start())
            dump = ENV_DUMP.search(code)
            if dump and (NET.search(code) or ENCODE.search(code)):
                reasons.append(f"collects secrets or environment ('{dump.group(0).strip()}') and "
                               + ("sends them over the network" if NET.search(code) else "encodes them"))
                line = _line(code, dump.start())
            elif dump and st.job_id in uploads and REDIRECT_TO_FILE.search(code[dump.start():]):
                reasons.append(f"writes secrets or environment ('{dump.group(0).strip()}') to a file in a job that uploads artifacts")
                line = _line(code, dump.start())
            for m in NET.finditer(code):
                start, text = _line_of(code, m.start())
                carries = "secrets." in text or TOKEN_VAR.search(text)
                if carries and not TRUSTED_HOSTS.search(text) and not reasons:
                    sev = "medium"
                    out.append(_f(doc, "GHA006", _line(code, m.start()),
                                  f"a token or secret is sent to a non-GitHub host; confirm the destination: {text.strip()[:90]}",
                                  sev, job=st.job_id, step=st.label, evidence=f"net:{text.strip()[:60]}"))
                    break
            if reasons:
                out.append(_f(doc, "GHA006", line, "; ".join(reasons), job=st.job_id, step=st.label,
                              evidence="|".join(reasons)))
    return out


def rule_checkout_creds(doc: Document, events: set[str]) -> list[Finding]:
    out = []
    for st in all_steps(doc.kind, doc.data):
        if st.action_name() == "actions/checkout":
            pc = st.with_.get("persist-credentials")
            if pc is None or str(pc).strip().lower() not in ("false",):
                out.append(_f(doc, "GHA007", st.data.key_line("uses"), "actions/checkout without persist-credentials: false",
                              job=st.job_id, step=st.label, evidence=f"checkout#{st.index}"))
    return out


def _runs_on_self_hosted(job: YMap) -> bool:
    ro = job.get("runs-on")
    if isinstance(ro, str):
        return "self-hosted" in ro.lower()
    if isinstance(ro, list):
        return any("self-hosted" in str(x).lower() for x in ro)
    if isinstance(ro, dict):
        return any("self-hosted" in str(x).lower() for x in as_list(ro.get("labels"))) or "self-hosted" in str(ro.get("labels", "")).lower()
    return False


def rule_self_hosted(doc: Document, events: set[str]) -> list[Finding]:
    ext = events & EXTERNAL_EVENTS
    if doc.kind != "workflow" or not ext:
        return []
    return [_f(doc, "GHA008", job.key_line("runs-on"), f"job '{jid}' runs on a self-hosted runner and is triggered by "
               f"{', '.join(sorted(ext))}", job=jid, evidence=jid)
            for jid, job in jobs(doc.data) if _runs_on_self_hosted(job)]


def rule_secrets_inherit(doc: Document, events: set[str]) -> list[Finding]:
    out = []
    if doc.kind != "workflow":
        return out
    for jid, job in jobs(doc.data):
        u, sec = job.get("uses"), job.get("secrets")
        if isinstance(u, str) and isinstance(sec, str) and sec.strip() == "inherit" and not u.startswith("./"):
            out.append(_f(doc, "GHA009", job.key_line("secrets"), f"job '{jid}' passes all secrets to '{u}'", job=jid, evidence=u))
    return out


def rule_unsecure_commands(doc: Document, events: set[str]) -> list[Finding]:
    out = []
    envs = [("workflow", "", as_map(doc.data.get("env")))]
    if doc.kind == "workflow":
        envs += [(f"job '{jid}'", jid, as_map(job.get("env"))) for jid, job in jobs(doc.data)]
    envs += [(f"step '{s.label}'", s.job_id, as_map(s.data.get("env"))) for s in all_steps(doc.kind, doc.data)]
    for where, jid, env in envs:
        val = env.get("ACTIONS_ALLOW_UNSECURE_COMMANDS")
        if val is not None and str(val).strip().lower() in ("true", "1", "yes"):
            out.append(_f(doc, "GHA010", env.key_line("ACTIONS_ALLOW_UNSECURE_COMMANDS"),
                          f"ACTIONS_ALLOW_UNSECURE_COMMANDS is enabled in {where}", job=jid, evidence=where))
    return out


def rule_env_injection(doc: Document, events: set[str]) -> list[Finding]:
    if doc.kind != "workflow" or not events & {"pull_request_target", "workflow_run"}:
        return []
    out = []
    for jid, job in jobs(doc.data):
        steps = steps_of(jid, job)
        downloads = any(s.action_name() == "actions/download-artifact" or
                        (s.run and re.search(r"\bgh\s+run\s+download\b", s.run)) for s in steps)
        for st in steps:
            for _, code in _scripts(st):
                for m in ENV_FILE_WRITE.finditer(code):
                    _, text = _line_of(code, m.start())
                    if DYNAMIC.search(text.split(">", 1)[0]):
                        sev = "high" if downloads else "medium"
                        out.append(_f(doc, "GHA011", _line(code, m.start()),
                                      f"dynamic value written to {m.group(1)}"
                                      + (" in a job that downloads artifacts" if downloads else ""),
                                      sev, job=jid, step=st.label, evidence=text.strip()[:60]))
    return out


def rule_curl_pipe_shell(doc: Document, events: set[str]) -> list[Finding]:
    out = []
    for st in all_steps(doc.kind, doc.data):
        if st.run is None:
            continue
        for m in CURL_PIPE_SH.finditer(st.run):
            _, text = _line_of(st.run, m.start())
            out.append(_f(doc, "GHA013", _line(st.run, m.start()), f"remote script piped into a shell: {text.strip()[:80]}",
                          job=st.job_id, step=st.label, evidence=text.strip()[:60]))
    return out


def rule_risky_trigger(doc: Document, events: set[str]) -> list[Finding]:
    if doc.kind != "workflow":
        return []
    on = doc.data.get("on")
    out = []
    for ev in sorted(events & {"pull_request_target", "workflow_run"}):
        line = on.key_line(ev) if isinstance(on, YMap) else doc.data.key_line("on")
        out.append(_f(doc, "GHA014", line, f"workflow uses the '{ev}' trigger", evidence=ev))
    return out


CHECKS: list[Callable[[Document, set[str]], list[Finding]]] = [
    rule_pwn_request, rule_script_injection, rule_unpinned, rule_permissions, rule_secret_logging,
    rule_exfiltration, rule_checkout_creds, rule_self_hosted, rule_secrets_inherit, rule_unsecure_commands,
    rule_env_injection, rule_curl_pipe_shell, rule_risky_trigger,
]


def run_rules(doc: Document) -> list[Finding]:
    if not isinstance(doc.data, YMap):
        return [_f(doc, "GHA000", 1, "file is empty or not a YAML mapping")]
    if doc.kind == "workflow" and "jobs" not in doc.data:
        return [_f(doc, "GHA000", 1, "workflow has no 'jobs' key")]
    events = triggers(doc.data) if doc.kind == "workflow" else set()
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(doc, events))
    return findings
