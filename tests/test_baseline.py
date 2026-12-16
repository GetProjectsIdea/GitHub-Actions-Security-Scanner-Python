import json

import pytest

from ghascanner.cli import main
from ghascanner.scanner import load_baseline, scan, write_baseline

WF = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: example-org/t@v1\n"


def test_write_and_load(tmp_path, write_wf):
    write_wf(WF)
    res = scan([tmp_path])
    b = tmp_path / "base.json"
    write_baseline(res, b)
    data = load_baseline(b)
    assert data["tool"] == "ghascan" and len(data["fingerprints"]) == 1
    assert list(data["workflows"]) == [".github/workflows/ci.yml"]


def test_baseline_suppresses_known(tmp_path, write_wf):
    write_wf(WF)
    write_baseline(scan([tmp_path]), tmp_path / "b.json")
    res = scan([tmp_path], baseline=load_baseline(tmp_path / "b.json"))
    assert res.findings == [] and res.baselined == 1


def test_new_workflow_flagged(tmp_path, write_wf):
    write_wf(WF)
    write_baseline(scan([tmp_path]), tmp_path / "b.json")
    write_wf("on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo hi\n", "zz-probe.yml")
    res = scan([tmp_path], baseline=load_baseline(tmp_path / "b.json"))
    assert [(f.rule, f.file, f.severity) for f in res.findings] == [("GHA012", ".github/workflows/zz-probe.yml", "high")]
    assert "new file" in res.findings[0].message


def test_changed_workflow_flagged(tmp_path, write_wf):
    p = write_wf(WF)
    write_baseline(scan([tmp_path]), tmp_path / "b.json")
    p.write_text(WF + "      - run: echo changed\n")
    res = scan([tmp_path], baseline=load_baseline(tmp_path / "b.json"))
    assert [f.rule for f in res.findings] == ["GHA012"] and "changed" in res.findings[0].message


def test_new_finding_still_reported(tmp_path, write_wf):
    p = write_wf(WF)
    write_baseline(scan([tmp_path]), tmp_path / "b.json")
    p.write_text(WF + "      - uses: example-org/other@main\n")
    rules = sorted(f.rule for f in scan([tmp_path], baseline=load_baseline(tmp_path / "b.json")).findings)
    assert rules == ["GHA003", "GHA012"]


def test_bad_baseline_file(tmp_path):
    (tmp_path / "x.json").write_text(json.dumps({"nope": 1}))
    with pytest.raises(ValueError):
        load_baseline(tmp_path / "x.json")


def test_cli_baseline_roundtrip(tmp_path, write_wf, capsys):
    write_wf(WF)
    b = tmp_path / "out" / "b.json"
    assert main(["scan", str(tmp_path), "--write-baseline", str(b)]) == 0
    assert main(["scan", str(tmp_path), "--baseline", str(b), "--fail-on", "low"]) == 0
    assert "1 in baseline" in capsys.readouterr().out


def test_cli_missing_baseline(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--baseline", str(tmp_path / "missing.json")]) == 2
