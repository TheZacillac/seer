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
        # As the runner starts `shell: bash`.
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", _script(step)],
        env={
            "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_PATH": str(tmp_path / "path"),
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            # The checked-out action; a test that wants a Cargo.toml writes one.
            "GITHUB_ACTION_PATH": str(tmp_path),
            **env,
        },
        capture_output=True,
        text=True,
        timeout=30,
    )
    return done, dict(line.split("=", 1) for line in output.read_text().splitlines())


# Stand-ins for the install step: `curl` writes a placeholder for each file
# and logs its URL, `gh` answers the latest release and logs each
# attestation check, `tar` unpacks a fake `seer`.
_INSTALL_STUBS = {
    "curl": textwrap.dedent(
        """\
        while [ $# -gt 0 ]; do
          case "$1" in -o) out="$2"; shift ;; *) url="$1" ;; esac; shift
        done
        echo "$url" >> "$HOME/urls"
        case "$out" in
          *.sha256) echo "${SEER_TEST_SHA:-good} *archive" > "$out" ;;
          *) echo archive > "$out" ;;
        esac"""
    ),
    "gh": textwrap.dedent(
        """\
        case "$1/$2" in
          api/*/releases/tags/*)
            if [ -n "${SEER_TEST_NO_RELEASE:-}" ]; then
              echo "gh: $SEER_TEST_NO_RELEASE" >&2; exit 1
            fi ;;
          api/*) echo v0.70.0 ;;
          attestation/*) echo "$*" >> "$HOME/attested"; exit "${SEER_TEST_ATTEST:-0}" ;;
        esac"""
    ),
    "tar": 'mkdir -p out/d && printf "#!/bin/sh\\necho seer 1.0\\n" > out/d/seer',
    "7z": 'mkdir -p "${3#-o}/d" && printf "#!/bin/sh\\necho seer 1.0\\n" > "${3#-o}/d/seer.exe"',
    # Stands in for `cygpath -w`: marks the path it converted.
    "cygpath": '[ "$1" = -w ] && echo "windows:$2"',
    "sha256sum": 'echo "good  $1"',
    "mktemp": 'mkdir -p "$HOME/work" && echo "$HOME/work"',
}

_LINUX = {"RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"}


def _install(tmp_path: Path, version: str, ref: str = "", **env: str):
    done, outputs = _run(
        tmp_path,
        "Install seer",
        _INSTALL_STUBS,
        {"SEER_VERSION": version, "SEER_ACTION_REF": ref, **_LINUX, **env},
    )
    if done.returncode == 0:
        # The Audit step runs the binary by this path, not through PATH.
        exe = "seer.exe" if env.get("RUNNER_OS") == "Windows" else "seer"
        assert outputs["seer"] == str(tmp_path / "work" / "bin" / exe)
    urls = (tmp_path / "urls").read_text().split() if (tmp_path / "urls").exists() else []
    attested = tmp_path / "attested"
    return done, urls, attested.read_text() if attested.exists() else ""


@pytest.mark.parametrize(
    ("version", "ref", "tag"),
    [
        # Regression: the default was `latest` whatever the action was pinned to.
        ("", "v0.64.0", "v0.64.0"),
        ("", "main", "v0.70.0"),
        ("", "", "v0.70.0"),
        ("", "v0", "v0.70.0"),
        ("v0.60.1", "v0.64.0", "v0.60.1"),
        ("latest", "v0.64.0", "v0.70.0"),
    ],
)
def test_the_installed_release_follows_the_pin(tmp_path, version, ref, tag):
    done, urls, _ = _install(tmp_path, version, ref)
    assert done.returncode == 0, done.stderr
    assert urls[0].endswith(f"/releases/download/{tag}/seer-cli-x86_64-unknown-linux-gnu.tar.xz")
    assert (tmp_path / "work" / "bin" / "seer").exists()
    assert (tmp_path / "path").read_text().strip() == str(tmp_path / "work" / "bin")


def _cargo_toml(tmp_path: Path, version: str) -> None:
    (tmp_path / "Cargo.toml").write_text(
        f'[workspace]\nmembers = []\n\n[workspace.package]\nversion = "{version}"\n'
        '\n[workspace.dependencies]\nseer-core = { version = "9.9.9" }\n'
    )


def test_a_commit_pin_installs_the_release_its_cargo_toml_names(tmp_path):
    """Regression: a SHA pin installed the latest release, not its own."""
    _cargo_toml(tmp_path, "0.64.2")
    done, urls, _ = _install(tmp_path, "", "0123456789abcdef0123456789abcdef01234567")
    assert done.returncode == 0, done.stderr
    assert "/releases/download/v0.64.2/" in urls[0]


def test_a_commit_pin_without_its_release_falls_back_to_latest(tmp_path):
    _cargo_toml(tmp_path, "0.71.0")
    done, urls, _ = _install(tmp_path, "", "main", SEER_TEST_NO_RELEASE="Not Found (HTTP 404)")
    assert done.returncode == 0, done.stderr
    assert "/releases/download/v0.70.0/" in urls[0]
    assert "::notice::" in done.stdout and "v0.71.0" in done.stdout


def test_a_failed_release_lookup_is_an_error_not_latest(tmp_path):
    _cargo_toml(tmp_path, "0.70.1")
    done, urls, _ = _install(tmp_path, "", "main", SEER_TEST_NO_RELEASE="Bad Gateway (HTTP 502)")
    assert done.returncode == 1
    assert "::error::" in done.stdout and "HTTP 502" in done.stdout
    assert not urls


def test_a_cargo_toml_version_that_is_not_a_tag_is_not_used(tmp_path):
    _cargo_toml(tmp_path, "1; rm -rf /")
    done, urls, _ = _install(tmp_path, "", "main")
    assert done.returncode == 0, done.stderr
    assert "/releases/download/v0.70.0/" in urls[0]


def test_on_windows_path_gets_a_windows_path(tmp_path):
    """Regression: Git Bash's /c/... form went to GITHUB_PATH, which the
    runner reads as a Windows path, so a bare `seer` was not found."""
    done, urls, _ = _install(tmp_path, "v0.70.0", RUNNER_OS="Windows", RUNNER_ARCH="X64")
    assert done.returncode == 0, done.stderr
    assert urls[0].endswith("/seer-cli-x86_64-pc-windows-msvc.zip")
    bin_dir = tmp_path / "work" / "bin"
    assert (tmp_path / "path").read_text().strip() == f"windows:{bin_dir}"
    assert (bin_dir / "seer.exe").exists()


def test_an_attested_release_is_verified_before_it_runs(tmp_path):
    done, urls, attested = _install(tmp_path, "v0.68.0")
    assert done.returncode == 0, done.stderr
    assert "verify seer-cli-x86_64-unknown-linux-gnu.tar.xz --repo TheZacillac/seer" in attested
    # Only the release workflow's signature counts, not any workflow's in the repo.
    assert "--signer-workflow TheZacillac/seer/.github/workflows/release.yml" in attested
    assert not any(u.endswith(".sha256") for u in urls)


def test_a_release_that_fails_verification_is_not_installed(tmp_path):
    done, _, _ = _install(tmp_path, "v0.70.0", SEER_TEST_ATTEST="1")
    assert done.returncode != 0
    assert not (tmp_path / "work" / "bin" / "seer").exists()


def test_an_older_release_is_checked_against_its_sha256(tmp_path):
    done, urls, attested = _install(tmp_path, "v0.67.0")
    assert done.returncode == 0, done.stderr
    assert attested == ""
    assert urls[1].endswith("/seer-cli-x86_64-unknown-linux-gnu.tar.xz.sha256")
    assert "::warning::" in done.stdout


def test_an_older_release_with_the_wrong_sha256_is_not_installed(tmp_path):
    done, _, _ = _install(tmp_path, "v0.67.0", SEER_TEST_SHA="bad")
    assert done.returncode != 0
    assert "does not match" in done.stdout
    assert not (tmp_path / "work" / "bin" / "seer").exists()


def test_a_version_that_is_not_a_tag_is_refused(tmp_path):
    done, urls, _ = _install(tmp_path, "v1; rm -rf /")
    assert done.returncode != 0
    assert urls == []


def _audit(tmp_path: Path, seer: str, sarif: Path):
    return _run_audit_with(tmp_path, seer, sarif, {})


def _run_audit_with(tmp_path: Path, seer: str, sarif: Path, overrides: dict):
    env = {
        "SEER_DOMAIN": "example.com",
        "SEER_FAIL_UNDER": "",
        "SEER_SKIP": "",
        "SEER_NO_THIRD_PARTY": "false",
        "SEER_BASELINE": "",
        "SEER_SARIF": str(sarif),
        "SEER_BIN": str(tmp_path / "bin" / "seer"),
        **overrides,
    }
    return _run(tmp_path, "Audit", {"seer": seer}, env)


def test_a_sarif_file_outside_the_workspace_is_uploaded(tmp_path):
    """Regression: the upload was gated on hashFiles(), which matches nothing
    outside the workspace, so it was skipped without a word."""
    _, outputs = _audit(tmp_path, 'echo "{}" > "$SEER_SARIF"; exit 1', tmp_path / "out.sarif")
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


def test_an_earlier_runs_sarif_is_not_reported_as_this_ones(tmp_path):
    """Regression: a second domain whose audit failed to start uploaded the
    first domain's report under its own category."""
    (tmp_path / "out.sarif").write_text('{"uri": "example.org"}')
    _, outputs = _audit(tmp_path, "exit 1", tmp_path / "out.sarif")
    assert "sarif-written" not in outputs


def test_inputs_never_reach_a_script_as_text():
    for step in ("Install seer", "Audit", "Gate"):
        assert "${{" not in _script(step)


def test_each_domain_uploads_under_its_own_category():
    """Regression: one fixed category made a second domain's upload fail in
    the same job, or replace the first one's alerts from another job."""
    assert "category: seer-audit/${{ steps.audit.outputs.domain }}\n" in ACTION.read_text()


def test_the_category_uses_the_domain_as_seer_normalized_it(tmp_path):
    """Example.com and example.com. share one code-scanning category: the
    Audit step reads the domain back from the SARIF report."""
    sarif = tmp_path / "out.sarif"
    report = '{"runs":[{"properties":{"domain":"example.com"}}]}'
    seer = f"""echo '{report}' > "$SEER_SARIF"; exit 0"""
    env = {"SEER_DOMAIN": "Example.com."}
    _, outputs = _run_audit_with(tmp_path, seer, sarif, env)
    assert outputs["domain"] == "example.com"


def test_a_domain_that_starts_with_a_dash_is_no_flag(tmp_path):
    seer = 'echo "$@" > "$SEER_SARIF.args"; exit 0'
    _run_audit_with(tmp_path, seer, tmp_path / "out.sarif", {"SEER_DOMAIN": "-x.com"})
    args = (tmp_path / "out.sarif.args").read_text().split()
    assert args[-2:] == ["--", "-x.com"]
