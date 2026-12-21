"""The GitHub Action's own scripts (`action.yml` at the repository root),
run in bash with stand-ins for `curl` and `seer`.

They live here because this is the Python suite CI already runs; nothing in
seer-api uses the action.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ACTION = Path(__file__).resolve().parents[2] / "action.yml"

pytestmark = pytest.mark.skipif(
    not ACTION.exists() or shutil.which("bash") is None,
    reason="needs the repository's action.yml and bash",
)


def _script(step: str) -> str:
    """The `run: |` block of the step called ``step``."""
    body = ACTION.read_text().split(f"- name: {step}\n", 1)[1].split("run: |\n", 1)[1]
    lines = []
    for line in body.splitlines():
        if line.strip() and not line.startswith(" " * 8):
            break
        lines.append(line)
    return textwrap.dedent("\n".join(lines))


def _run(tmp_path: Path, step: str, stubs: dict[str, str], env: dict[str, str]):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in stubs.items():
        stub = bin_dir / name
        stub.write_text(f"#!/usr/bin/env bash\n{body}\n")
        stub.chmod(0o755)
    output = tmp_path / "output"
    output.touch()
    done = subprocess.run(
        ["bash", "-c", _script(step)],
        env={
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "GITHUB_PATH": str(tmp_path / "path"),
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            **env,
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    return done, dict(line.split("=", 1) for line in output.read_text().splitlines())


@pytest.mark.parametrize(
    ("version", "ref", "release"),
    [
        # Regression: the default was `latest` whatever the action was pinned to.
        ("", "v0.64.0", "download/v0.64.0"),
        ("", "main", "latest/download"),
        ("", "", "latest/download"),
        ("", "v0", "latest/download"),
        ("v0.60.1", "v0.64.0", "download/v0.60.1"),
        ("latest", "v0.64.0", "latest/download"),
    ],
)
def test_the_installed_release_follows_the_pin(tmp_path, version, ref, release):
    done, _ = _run(
        tmp_path,
        "Install seer",
        # The "installer" that reaches `sh` prints the URL it came from.
        {"curl": 'echo "echo ${@: -1}"'},
        {"SEER_VERSION": version, "SEER_ACTION_REF": ref},
    )
    assert done.returncode == 0, done.stderr
    url = done.stdout.splitlines()[-1]
    assert url.endswith(f"/releases/{release}/seer-cli-installer.sh")


def _audit(tmp_path: Path, seer: str, sarif: Path):
    env = {
        "SEER_DOMAIN": "example.com",
        "SEER_FAIL_UNDER": "",
        "SEER_SKIP": "",
        "SEER_NO_THIRD_PARTY": "false",
        "SEER_BASELINE": "",
        "SEER_SARIF": str(sarif),
    }
    return _run(tmp_path, "Audit", {"seer": seer}, env)


def test_a_sarif_file_outside_the_workspace_is_uploaded(tmp_path):
    """Regression: the upload was gated on hashFiles(), which matches nothing
    outside the workspace, so it was skipped without a word."""
    _, outputs = _audit(tmp_path, 'echo "{}" > "${@: -1}"; exit 1', tmp_path / "out.sarif")
    assert outputs["sarif-written"] == "true"
    assert outputs["passed"] == "false"
    upload = ACTION.read_text().split("- name: Upload SARIF\n", 1)[1]
    condition = re.search(r"if: (.*)", upload).group(1)
    assert "steps.audit.outputs.sarif-written" in condition
    assert "hashFiles" not in condition


def test_a_missing_sarif_file_is_a_warning(tmp_path):
    done, outputs = _audit(tmp_path, "exit 1", tmp_path / "out.sarif")
    assert "sarif-written" not in outputs
    assert "::warning::" in done.stdout


def test_inputs_never_reach_a_script_as_text():
    for step in ("Install seer", "Audit", "Gate"):
        assert "${{" not in _script(step)
