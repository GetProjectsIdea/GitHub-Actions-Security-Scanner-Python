import json
from pathlib import Path

import pytest

HERE = Path(__file__).parent
FIXTURES = HERE / "fixtures"
EXPECTED = json.loads((FIXTURES / "expected.json").read_text())


@pytest.fixture
def write_wf(tmp_path):
    """Write a workflow into tmp_path/.github/workflows and return its path."""
    def _write(text: str, name: str = "ci.yml") -> Path:
        p = tmp_path / ".github" / "workflows" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p
    return _write
