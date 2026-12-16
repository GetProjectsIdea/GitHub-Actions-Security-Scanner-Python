"""Every fixture triggers exactly the expected set of rules (bad/good pairs per rule)."""

import pytest
from conftest import EXPECTED, FIXTURES

from ghascanner.scanner import scan


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_fixture_rules(name):
    res = scan([FIXTURES / name])
    assert sorted({f.rule for f in res.findings}) == EXPECTED[name], [(f.rule, f.line, f.message) for f in res.findings]


def test_every_rule_has_a_bad_fixture():
    from ghascanner.rules import RULES
    covered = {r for rules in EXPECTED.values() for r in rules}
    assert set(RULES) - covered == {"GHA012"}  # GHA012 needs a baseline, tested in test_baseline.py


def test_good_fixtures_exist_for_main_rules():
    goods = [n for n in EXPECTED if "_good_" in n]
    for rid in ["gha001", "gha002", "gha003", "gha004", "gha005", "gha006", "gha007", "gha008", "gha009", "gha010",
                "gha011", "gha013"]:
        assert any(n.startswith(rid) for n in goods), rid
