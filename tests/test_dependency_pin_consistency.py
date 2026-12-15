"""Guard Docker runtime and dependency workflow pin consistency."""

from __future__ import annotations

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parent.parent


def test_docker_python_stages_share_a_pinned_runtime() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    runtime_stages = re.findall(r"(?m)^FROM (python:[^\s]+)", dockerfile)
    assert len(runtime_stages) == 3
    assert len(set(runtime_stages)) == 1
    assert re.fullmatch(r"python:3[.]15[.][0-9]+-slim-bookworm", runtime_stages[0]) is not None


def test_codeql_workflow_uses_one_action_release() -> None:
    workflow = (ROOT / ".github" / "workflows" / "codeql.yml").read_text(encoding="utf-8")
    steps = re.findall(r"(?m)^\s*uses: github/codeql-action/(init|analyze)@(\S+)\s*$", workflow)
    assert [name for name, _ in steps] == ["init", "analyze"]
    versions = [version for _, version in steps]
    assert len(set(versions)) == 1
    assert re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", versions[0]) is not None
