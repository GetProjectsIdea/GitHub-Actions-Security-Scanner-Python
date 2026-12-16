# GitHub Actions Security Scanner in Python (ghascan)

[![CI](https://github.com/GetProjectsIdea/GitHub-Actions-Security-Scanner-Python/actions/workflows/ci.yml/badge.svg)](https://github.com/GetProjectsIdea/GitHub-Actions-Security-Scanner-Python/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20to%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**ghascan** is a static GitHub Actions security scanner written in Python. It reads the workflow files in
`.github/workflows/` and composite `action.yml` files and reports the misconfigurations behind real CI/CD
supply-chain incidents:

- **Pwn requests**: `pull_request_target`, `workflow_run` or `issue_comment` workflows that check out and run untrusted pull request code with secrets
- **Script injection**: issue titles, PR bodies, branch names and commit messages expanded with `${{ }}` inside `run:` or `github-script`
- **Unpinned actions**: actions, reusable workflows and Docker images referenced by tag or branch instead of a full commit SHA or digest
- **Broad tokens**: `permissions: write-all` or no `permissions` block at all
- **Secret leaks**: secrets echoed to logs and `toJSON(secrets)`
- **Secret-stealing steps**: environment dumps, runner memory reads or OIDC token requests that are sent over the network, encoded or uploaded as artifacts, and calls to request-capture or tunnel hosts
- **New or changed workflows** compared with an approved baseline, plus self-hosted runners on pull requests, `secrets: inherit`, `ACTIONS_ALLOW_UNSECURE_COMMANDS`, `GITHUB_ENV` injection and `curl | bash`

It outputs colour text, JSON, **SARIF 2.1.0** (for GitHub code scanning) or GitHub annotations, and exits with
code 1 in CI when it finds something at or above your chosen severity.

Full tutorial: https://getprojects.org/github-actions-security-scanner-python/

> **Defensive use only.** ghascan only reads files. It never runs workflows, calls the GitHub API or needs a token.
> The demo workflows are training material: every secret is fake and every network destination uses the reserved
> `.invalid` domain, so nothing could be sent anywhere even if a demo step ran.

## Install

```bash
git clone https://github.com/GetProjectsIdea/GitHub-Actions-Security-Scanner-Python.git
cd GitHub-Actions-Security-Scanner-Python
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

The only runtime dependency is PyYAML. Python 3.10 or newer.

## Quick start

```bash
ghascan demo                 # writes 5 insecure sample workflows to ./ghascan-demo and scans them (26 findings)
ghascan scan .               # scan your own repository
ghascan scan . -f sarif -o ghascan.sarif
ghascan rules -v             # explain every rule
```

Sample output (shortened):

```text
 CRITICAL  GHA002 .github/workflows/issue-triage.yml:12  job=triage step=Log the issue title
           untrusted 'github.event.issue.title' is expanded directly inside a run block
           fix: Pass the value through an environment variable ...
 CRITICAL  GHA001 .github/workflows/pr-build.yml:13  job=build step=actions/checkout@v4
           'pull_request_target' workflow checks out untrusted pull request code ... and later steps run with secrets
 CRITICAL  GHA006 .github/workflows/zz-probe-check.yml:13  job=probe step=Check docs links
           collects secrets or environment ('env |') and sends them over the network
...
FINDINGS 26 finding(s): 7 critical, 6 high, 7 medium, 6 low
```

## Screenshots

![ghascan demo output](docs/screenshots/cli-terminal.webp)

![Secure example, SARIF report and baseline alert](docs/screenshots/sarif-baseline.webp)

![Architecture](docs/screenshots/architecture.webp)

## Rules

| ID | Severity | Rule |
|----|----------|------|
| GHA000 | medium | Workflow file could not be parsed |
| GHA001 | critical | Pwn request: privileged workflow checks out untrusted pull request code |
| GHA002 | critical / high | Script injection: untrusted input expanded inside a script |
| GHA003 | high / medium / low | Action or reusable workflow not pinned to a full commit SHA |
| GHA004 | high / medium / low | Overly broad GITHUB_TOKEN permissions |
| GHA005 | high | Secret printed to logs or dumped with toJSON(secrets) |
| GHA006 | critical / medium | Possible secret exfiltration in a workflow step |
| GHA007 | low | actions/checkout leaves the token in .git/config |
| GHA008 | medium | Self-hosted runner reachable from pull requests |
| GHA009 | medium | secrets: inherit passed to an external reusable workflow |
| GHA010 | high | ACTIONS_ALLOW_UNSECURE_COMMANDS enabled |
| GHA011 | high / medium | Privileged workflow writes dynamic data to GITHUB_ENV or GITHUB_PATH |
| GHA012 | high | New or changed workflow file compared with the baseline |
| GHA013 | medium | Remote script piped straight into a shell |
| GHA014 | low | High-risk trigger (pull_request_target, workflow_run) in use |

## Options

| Option | Meaning |
|--------|---------|
| `-f text\|json\|sarif\|github` | Output format (default text) |
| `-o FILE` | Write the report to a file |
| `--fail-on SEVERITY\|none` | Exit 1 if any finding is at or above this severity (default high) |
| `--min-severity SEVERITY` | Hide findings below this severity |
| `--ignore GHA007,GHA014` | Skip rules |
| `--exclude GLOB` | Skip files by relative path, e.g. `'tests/fixtures/*'` |
| `--write-baseline FILE` | Record current findings and workflow file hashes |
| `--baseline FILE` | Hide recorded findings and flag new or changed workflow files (GHA012) |

Suppress a single finding with a comment on the same line or the line above:

```yaml
      - uses: actions/setup-python@v5  # ghascan: ignore[GHA003]
```

Exit codes: `0` no blocking findings, `1` findings at or above `--fail-on`, `2` usage error.

## Use it in GitHub Actions

See [docs/github-code-scanning.md](docs/github-code-scanning.md) for a pinned workflow that uploads SARIF to the
Security tab. This repository's own [CI](.github/workflows/ci.yml) runs `ghascan scan .` on itself and must be clean.

## Tests

```bash
python -m pytest -v      # 266 tests, offline, under a second
ruff check src tests
```

The tests cover 93 bad/good workflow fixtures (at least one per rule), YAML edge cases (`on:` parsing, anchors,
merge keys, tabs, unsafe tags), expression parsing, line numbers, baselines, every output format, SARIF schema
validation and the CLI.

## Project layout

```
src/ghascanner/
  loader.py       YAML loader with line numbers ("on" stays a string)
  expressions.py  ${{ }} parsing and the untrusted-input list
  model.py        Finding, severities, workflow/job/step helpers
  rules.py        GHA000-GHA014
  scanner.py      file discovery, suppressions, baselines, --exclude
  report.py       text, JSON, SARIF 2.1.0, GitHub annotations
  cli.py          ghascan scan | rules | demo
  demo/           deliberately insecure training workflows
examples/secure/  a hardened workflow that scans clean
tests/            pytest suite and fixtures
```

## Limits

ghascan is a fast first line of defence, not a full taint analyser. It does not follow data through step outputs
or into called actions, cannot verify that a pinned SHA belongs to the upstream repository rather than a fork, and
pattern-based exfiltration checks can be evaded by a determined attacker. Pair it with GitHub's own settings
(SHA-pinning policy, workflow dependency lockfiles, fork approval) and tools such as zizmor or actionlint.

## License

MIT, see [LICENSE](LICENSE). Built for students and developers by [GetProjects](https://getprojects.org/).
