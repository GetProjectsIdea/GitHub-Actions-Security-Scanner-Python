"""End-to-end runs on the bundled demo lab, the secure example and this repository itself."""

import json
from collections import Counter
from pathlib import Path

from ghascanner.cli import main
from ghascanner.scanner import discover, scan

ROOT = Path(__file__).resolve().parents[1]


def test_demo_lab_exact_counts(tmp_path):
    main(["demo", "--dir", str(tmp_path), "--no-scan"])
    res = scan([tmp_path])
    assert res.counts() == {"critical": 7, "high": 6, "medium": 7, "low": 6, "info": 0}
    by_rule = Counter(f.rule for f in res.findings)
    assert by_rule == {"GHA001": 1, "GHA002": 3, "GHA003": 5, "GHA004": 4, "GHA005": 2, "GHA006": 3, "GHA007": 1,
                       "GHA008": 1, "GHA009": 1, "GHA010": 1, "GHA011": 1, "GHA013": 1, "GHA014": 2}


def test_demo_secret_stealer_is_flagged_critical(tmp_path):
    main(["demo", "--dir", str(tmp_path), "--no-scan"])
    res = scan([tmp_path / ".github" / "workflows" / "zz-probe-check.yml"])
    assert sum(f.rule == "GHA006" and f.severity == "critical" for f in res.findings) == 3


def test_demo_destinations_cannot_resolve():
    demo = ROOT / "src" / "ghascanner" / "demo"
    import re
    for p in demo.glob("*.yml"):
        for host in re.findall(r"https?://([^/\s\"']+)", p.read_text()):
            assert host.endswith(".invalid"), (p.name, host)


def test_secure_example_is_clean():
    res = scan([ROOT / "examples" / "secure"])
    assert res.files and res.findings == [], [(f.rule, f.message) for f in res.findings]


def test_repository_ci_is_clean():
    """The project's own workflow follows every rule it teaches."""
    res = scan([ROOT], exclude=["tests/fixtures/*"])
    assert ".github/workflows/ci.yml" in res.files
    assert res.findings == [], [(f.rule, f.file, f.message) for f in res.findings]


def test_discover_skips_vendor_dirs(tmp_path):
    for d in ["node_modules/x/.github/workflows", ".git/.github/workflows", "app/.github/workflows"]:
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "w.yml").write_text("on: push\njobs: {}\n")
    (tmp_path / "act").mkdir()
    (tmp_path / "act" / "action.yaml").write_text("name: a\n")
    (tmp_path / "notes.yml").write_text("a: 1\n")
    found = sorted(p.relative_to(tmp_path).as_posix() for p in discover(tmp_path))
    assert found == ["act/action.yaml", "app/.github/workflows/w.yml"]


def test_json_end_to_end(tmp_path, capsys):
    main(["demo", "--dir", str(tmp_path), "--no-scan"])
    capsys.readouterr()
    code = main(["scan", str(tmp_path), "-f", "json"])
    d = json.loads(capsys.readouterr().out)
    assert code == 1 and len(d["files"]) == 5 and d["summary"]["critical"] == 7


def test_sarif_end_to_end(tmp_path):
    main(["demo", "--dir", str(tmp_path / "lab"), "--no-scan"])
    out = tmp_path / "r.sarif"
    main(["scan", str(tmp_path / "lab"), "-f", "sarif", "-o", str(out), "--fail-on", "none"])
    assert len(json.loads(out.read_text())["runs"][0]["results"]) == 26


def test_exclude_glob(tmp_path, write_wf):
    write_wf("on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: e/x@main\n", "skip-me.yml")
    assert scan([tmp_path], exclude=[".github/workflows/skip-*"]).files == []
    assert len(scan([tmp_path]).files) == 1
