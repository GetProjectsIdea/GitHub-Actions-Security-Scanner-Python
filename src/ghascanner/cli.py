"""Command-line interface: ghascan scan | rules | demo."""

from __future__ import annotations

import argparse
import os
import sys
from importlib import resources
from pathlib import Path

from . import __version__
from .model import SEV_RANK, SEVERITIES
from .report import FORMATS, text_report
from .rules import RULES
from .scanner import load_baseline, scan, write_baseline

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def _use_color(mode: str, stream) -> bool:
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    return hasattr(stream, "isatty") and stream.isatty()


def cmd_scan(args) -> int:
    targets = [Path(t) for t in args.paths]
    for t in targets:
        if not t.exists():
            print(f"ghascan: error: {t} does not exist", file=sys.stderr)
            return EXIT_ERROR
    baseline = None
    if args.baseline:
        try:
            baseline = load_baseline(Path(args.baseline))
        except (OSError, ValueError) as exc:
            print(f"ghascan: error: cannot read baseline: {exc}", file=sys.stderr)
            return EXIT_ERROR
    ignore = {x.strip().upper() for chunk in args.ignore for x in chunk.split(",") if x.strip()}
    unknown = ignore - set(RULES)
    if unknown:
        print(f"ghascan: error: unknown rule id(s): {', '.join(sorted(unknown))}", file=sys.stderr)
        return EXIT_ERROR
    res = scan(targets, ignore=ignore, min_severity=args.min_severity, baseline=baseline, exclude=args.exclude)
    if args.write_baseline:
        write_baseline(res, Path(args.write_baseline))
        print(f"baseline written to {args.write_baseline} ({len(res.findings)} finding(s), {len(res.hashes)} workflow(s))",
              file=sys.stderr)
        return EXIT_OK
    if not res.files:
        print("ghascan: no workflow or action files found", file=sys.stderr)
    out_stream = sys.stdout
    if args.format == "text":
        body = text_report(res, color=_use_color(args.color, sys.stdout) and not args.output)
    else:
        body = FORMATS[args.format](res)
    if args.output:
        Path(args.output).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output).write_text(body)
        print(f"{len(res.findings)} finding(s) written to {args.output}", file=sys.stderr)
    else:
        out_stream.write(body)
    if args.fail_on == "none":
        return EXIT_OK
    worst = res.worst()
    return EXIT_FINDINGS if worst and SEV_RANK[worst] >= SEV_RANK[args.fail_on] else EXIT_OK


def cmd_rules(args) -> int:
    for r in RULES.values():
        print(f"{r.id}  {r.severity:8}  {r.title}")
        if args.verbose:
            print(f"          {r.description}\n          fix: {r.fix}\n          docs: {r.help_url}\n")
    return EXIT_OK


def cmd_demo(args) -> int:
    dest = Path(args.dir)
    if (dest / ".git").exists():
        print("ghascan: error: refusing to write demo workflows into a git repository root; choose an empty folder",
              file=sys.stderr)
        return EXIT_ERROR
    wf = dest / ".github" / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    demo = resources.files("ghascanner") / "demo"
    names = sorted(p.name for p in demo.iterdir() if p.name.endswith(".yml"))
    for name in names:
        (wf / name).write_text((demo / name).read_text())
    print(f"wrote {len(names)} deliberately insecure workflows to {wf}", file=sys.stderr)
    if args.no_scan:
        return EXIT_OK
    res = scan([dest])
    sys.stdout.write(text_report(res, color=_use_color(args.color, sys.stdout)))
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ghascan", description="GitHub Actions security scanner: find pwn requests, "
                                "script injection, unpinned actions, broad tokens and secret-stealing steps.")
    p.add_argument("--version", action="version", version=f"ghascan {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a repository, folder or workflow file")
    s.add_argument("paths", nargs="*", default=["."])
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "github"], default="text")
    s.add_argument("-o", "--output", help="write the report to a file")
    s.add_argument("--fail-on", choices=SEVERITIES + ["none"], default="high",
                   help="exit 1 if a finding is at or above this severity (default: high)")
    s.add_argument("--min-severity", choices=SEVERITIES, default="info", help="hide findings below this severity")
    s.add_argument("--ignore", action="append", default=[], metavar="RULES", help="comma-separated rule ids to skip")
    s.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                   help="skip files whose relative path matches this glob (repeatable), e.g. 'tests/fixtures/*'")
    s.add_argument("--baseline", help="suppress findings recorded in this baseline and flag new or changed workflows")
    s.add_argument("--write-baseline", metavar="FILE", help="record current findings and workflow hashes, then exit 0")
    s.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    s.set_defaults(func=cmd_scan)
    r = sub.add_parser("rules", help="list the rules")
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(func=cmd_rules)
    d = sub.add_parser("demo", help="write deliberately insecure sample workflows to a folder and scan them")
    d.add_argument("--dir", default="ghascan-demo")
    d.add_argument("--no-scan", action="store_true")
    d.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    d.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
