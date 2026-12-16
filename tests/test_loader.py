import pytest

from ghascanner.loader import YAMLError, YList, YMap, YStr, classify, load_yaml
from ghascanner.model import triggers


def test_on_key_stays_a_string():
    data = load_yaml("on: push\njobs: {}\n")
    assert "on" in data and True not in data


@pytest.mark.parametrize("word", ["on", "off", "yes", "no", "y", "n", "On", "YES"])
def test_yaml11_booleans_are_strings(word):
    assert load_yaml(f"k: {word}\n")["k"] == word


@pytest.mark.parametrize("word,val", [("true", True), ("false", False), ("True", True), ("FALSE", False)])
def test_real_booleans(word, val):
    assert load_yaml(f"k: {word}\n")["k"] is val


def test_numbers_and_null():
    d = load_yaml("a: 1\nb: 2.5\nc: null\nd: ~\n")
    assert d == {"a": 1, "b": 2.5, "c": None, "d": None}


def test_line_numbers_for_keys_and_values():
    d = load_yaml("name: x\njobs:\n  build:\n    runs-on: ubuntu-latest\n")
    assert isinstance(d, YMap) and d.key_line("jobs") == 2
    assert d["jobs"]["build"].line == 4
    assert d["jobs"].key_line("build") == 3


def test_literal_block_line_offsets():
    d = load_yaml("run: |\n  echo one\n  echo two\n")
    s = d["run"]
    assert isinstance(s, YStr) and s.block and s.line == 2
    assert s.line_at(s.index("echo two")) == 3


def test_plain_scalar_line():
    d = load_yaml("a: 1\nrun: echo hi\n")
    assert d["run"].line == 2 and not d["run"].block


def test_lists_keep_lines():
    d = load_yaml("steps:\n  - run: a\n  - run: b\n")
    assert isinstance(d["steps"], YList) and d["steps"][1].line == 3


def test_merge_keys():
    d = load_yaml("base: &b\n  x: 1\nother:\n  <<: *b\n  y: 2\n")
    assert d["other"]["x"] == 1 and d["other"]["y"] == 2


def test_alias_reuses_object():
    d = load_yaml("a: &x {k: v}\nb: *x\n")
    assert d["a"] is d["b"]


def test_invalid_yaml_reports_line():
    with pytest.raises(YAMLError) as e:
        load_yaml("a: 1\nb: [\n")
    assert e.value.line >= 2


def test_tab_indentation_is_error():
    with pytest.raises(YAMLError):
        load_yaml("a:\n\tb: 1\n")


def test_empty_document():
    assert load_yaml("") is None
    assert load_yaml("# only a comment\n") is None


def test_unsafe_tags_rejected():
    with pytest.raises(YAMLError):
        load_yaml("a: !!python/object/apply:os.system ['true']\n")


def test_multiple_documents_rejected():
    with pytest.raises(YAMLError):
        load_yaml("a: 1\n---\nb: 2\n")


@pytest.mark.parametrize("text,events", [
    ("on: push\n", {"push"}),
    ("on: [push, pull_request]\n", {"push", "pull_request"}),
    ("on:\n  issues:\n  pull_request_target:\n    types: [opened]\n", {"issues", "pull_request_target"}),
    ("name: x\n", set()),
])
def test_triggers(text, events):
    assert triggers(load_yaml(text)) == events


def test_classify(tmp_path):
    assert classify(tmp_path / "action.yml") == "action"
    assert classify(tmp_path / "action.yaml") == "action"
    assert classify(tmp_path / "ci.yml") == "workflow"
