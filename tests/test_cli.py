import json
import subprocess
import sys

import pytest

from ghascanner import __version__
from ghascanner.cli import main

BAD = "on: issues\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n"
LOW = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: actions/setup-python@v5\n"
CLEAN = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ok\n"


def test_version(capsys):
    with pytest.raises(SystemExit) as e:
        main(["--version"])
    assert e.value.code == 0 and __version__ in capsys.readouterr().out


def test_exit_1_on_high(tmp_path, write_wf):
    write_wf(BAD)
    assert main(["scan", str(tmp_path), "--color", "never"]) == 1


def test_exit_0_on_clean(tmp_path, write_wf, capsys):
    write_wf(CLEAN)
    assert main(["scan", str(tmp_path)]) == 0
    assert "OK 0 finding(s)" in capsys.readouterr().out


@pytest.mark.parametrize("fail_on,code", [("critical", 0), ("high", 0), ("medium", 0), ("low", 1), ("info", 1), ("none", 0)])
def test_fail_on_threshold(tmp_path, write_wf, fail_on, code):
    write_wf(LOW)
    assert main(["scan", str(tmp_path), "--fail-on", fail_on]) == code


def test_min_severity_hides(tmp_path, write_wf, capsys):
    write_wf(LOW)
    main(["scan", str(tmp_path), "--min-severity", "medium", "-f", "json"])
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_ignore_rule(tmp_path, write_wf, capsys):
    write_wf(BAD)
    assert main(["scan", str(tmp_path), "--ignore", "GHA002", "-f", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_ignore_comma_list_lowercase(tmp_path, write_wf):
    write_wf(BAD + "      - uses: e/x@main\n")
    assert main(["scan", str(tmp_path), "--ignore", "gha002,gha003"]) == 0


def test_unknown_rule_is_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path), "--ignore", "GHA999"]) == 2
    assert "unknown rule" in capsys.readouterr().err


def test_missing_path_is_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope")]) == 2


@pytest.mark.parametrize("fmt", ["json", "sarif", "github", "text"])
def test_output_file(tmp_path, write_wf, fmt):
    write_wf(BAD)
    out = tmp_path / "reports" / f"r.{fmt}"
    main(["scan", str(tmp_path), "-f", fmt, "-o", str(out), "--fail-on", "none"])
    body = out.read_text()
    assert body and "\033[" not in body
    if fmt in ("json", "sarif"):
        json.loads(body)


def test_scan_single_file_relative_path(write_wf, capsys):
    p = write_wf(BAD)
    main(["scan", str(p), "-f", "json"])
    assert json.loads(capsys.readouterr().out)["findings"][0]["file"] == ".github/workflows/ci.yml"


def test_no_files_message(tmp_path, capsys):
    assert main(["scan", str(tmp_path)]) == 0
    assert "no workflow or action files" in capsys.readouterr().err


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert out.count("GHA0") == 15


def test_rules_verbose(capsys):
    main(["rules", "-v"])
    assert "docs: https://docs.github.com" in capsys.readouterr().out


def test_demo_writes_and_scans(tmp_path, capsys):
    assert main(["demo", "--dir", str(tmp_path / "lab"), "--color", "never"]) == 0
    assert len(list((tmp_path / "lab" / ".github" / "workflows").glob("*.yml"))) == 5
    assert "FINDINGS 26 finding(s)" in capsys.readouterr().out


def test_demo_refuses_git_root(tmp_path, capsys):
    (tmp_path / ".git").mkdir()
    assert main(["demo", "--dir", str(tmp_path)]) == 2
    assert not (tmp_path / ".github").exists()


def test_no_color_env(tmp_path, write_wf, capsys, monkeypatch):
    write_wf(BAD)
    monkeypatch.setenv("NO_COLOR", "1")
    main(["scan", str(tmp_path), "--color", "auto"])
    assert "\033[" not in capsys.readouterr().out


def test_color_always(tmp_path, write_wf, capsys):
    write_wf(BAD)
    main(["scan", str(tmp_path), "--color", "always"])
    assert "\033[" in capsys.readouterr().out


def test_module_entry_point(tmp_path, write_wf):
    write_wf(CLEAN)
    r = subprocess.run([sys.executable, "-m", "ghascanner", "scan", str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0 and "OK" in r.stdout
