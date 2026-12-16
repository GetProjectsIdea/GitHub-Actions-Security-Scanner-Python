import pytest

from ghascanner.expressions import expressions, normalize, untrusted_refs, uses_secrets


@pytest.mark.parametrize("expr", [
    "github.event.issue.title", "github.event.issue.body", "github.event.pull_request.title",
    "github.event.pull_request.body", "github.event.comment.body", "github.event.review.body",
    "github.event.review_comment.body", "github.event.discussion.title", "github.event.discussion.body",
    "github.event.head_commit.message", "github.event.head_commit.author.email", "github.event.head_commit.author.name",
    "github.event.commits[0].message", "github.event.commits.*.author.name", "github.event.pages[1].page_name",
    "github.event.pull_request.head.ref", "github.event.pull_request.head.label",
    "github.event.pull_request.head.repo.default_branch", "github.head_ref", "github.event.workflow_run.head_branch",
    "github.event.workflow_run.head_commit.message", "github.event.workflow_run.pull_requests[0].head.ref",
    "github.event['issue']['title']", "toJSON(github.event)", "format('{0}', github.event.issue.title)",
    "GITHUB.EVENT.ISSUE.TITLE",
])
def test_untrusted(expr):
    assert untrusted_refs(expr), expr


@pytest.mark.parametrize("expr", [
    "github.event.issue.number", "github.sha", "github.ref", "github.repository", "github.event.pull_request.number",
    "github.event.pull_request.head.sha", "github.actor_id", "secrets.TOKEN", "matrix.os", "inputs.name",
    "github.event.issue.title_length_check", "my.github.event.issue.title", "env.TITLE", "steps.x.outputs.y",
])
def test_trusted(expr):
    assert not untrusted_refs(expr), expr


def test_normalize():
    assert normalize("github.event['issue'][\"title\"]") == "github.event.issue.title"
    assert normalize("github.event.commits[3].message") == "github.event.commits.*.message"
    assert normalize("  a   ||  b ") == "a || b"


def test_expressions_offsets():
    text = "echo ${{ github.sha }} and ${{github.ref}}"
    found = list(expressions(text))
    assert [e for _, e in found] == ["github.sha", "github.ref"]
    assert text[found[1][0]:].startswith("${{github.ref")


def test_multiline_expression():
    assert list(expressions("${{\n  github.head_ref\n}}"))[0][1] == "github.head_ref"


@pytest.mark.parametrize("expr,val", [("secrets.TOKEN", True), ("secrets['X']", True), ("toJSON(secrets)", True),
                                      ("tojson( secrets )", True), ("github.token", False), ("env.secrets_dir", False)])
def test_uses_secrets(expr, val):
    assert uses_secrets(expr) is val
