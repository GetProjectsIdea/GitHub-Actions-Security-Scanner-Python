import json
from pathlib import Path

import jsonschema
import pytest

from ghascanner import __version__
from ghascanner.report import github_report, json_report, sarif_report, text_report
from ghascanner.rules import RULES
from ghascanner.scanner import scan

SCHEMA = json.loads((Path(__file__).parent / "data" / "sarif-schema-2.1.0.json").read_text())


@pytest.fixture
def demo_result(tmp_path):
    from ghascanner.cli import main
    main(["demo", "--dir", str(tmp_path / "d"), "--no-scan"])
    return scan([tmp_path / "d"])


def test_sarif_validates(demo_result):
    doc = json.loads(sarif_report(demo_result))
    jsonschema.validate(doc, SCHEMA)
    run = doc["runs"][0]
    assert run["tool"]["driver"]["version"] == __version__
    assert len(run["results"]) == len(demo_result.findings)
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(RULES)


def test_sarif_rule_index_matches(demo_result):
    run = json.loads(sarif_report(demo_result))["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for r in run["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
        assert r["partialFingerprints"]["ghascan/v1"]


def test_sarif_levels_and_security_severity(demo_result):
    run = json.loads(sarif_report(demo_result))["runs"][0]
    for r in run["results"]:
        sev = r["properties"]["severity"]
        assert r["level"] == {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}[sev]
        assert 0 < float(r["properties"]["security-severity"]) <= 10


def test_sarif_empty_validates(tmp_path):
    jsonschema.validate(json.loads(sarif_report(scan([tmp_path]))), SCHEMA)


def test_json_report(demo_result):
    d = json.loads(json_report(demo_result))
    assert d["tool"] == "ghascan" and len(d["findings"]) == len(demo_result.findings)
    assert sum(d["summary"].values()) == len(d["findings"])
    assert {"rule", "severity", "file", "line", "message", "fix", "fingerprint"} <= set(d["findings"][0])


def test_text_report_plain(demo_result):
    out = text_report(demo_result)
    assert "\033[" not in out and "CRITICAL" in out and "fix:" in out and "FINDINGS" in out


def test_text_report_color(demo_result):
    assert "\033[" in text_report(demo_result, color=True)


def test_text_report_clean(tmp_path):
    out = text_report(scan([tmp_path]))
    assert "OK 0 finding(s): no findings" in out


def test_github_annotations(demo_result):
    lines = github_report(demo_result).splitlines()
    assert len(lines) == len(demo_result.findings)
    assert all(line.startswith(("::error ", "::warning ", "::notice ")) for line in lines)
    assert any("title=GHA002 critical" in line for line in lines)


def test_github_annotation_escapes_newlines(write_wf):
    res = scan([write_wf("on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: e/x@v1\n")])
    res.findings[0].message = "line1\nline2 100%"
    out = github_report(res)
    assert "%0A" in out and "%25" in out and out.count("\n") == 1
