import json
import sys
from pathlib import Path

import pytest

from scripts.package_materializer import (
    CommandResult,
    PackageMaterializer,
    default_runner,
    detect_input_kind,
    main,
)


class FakeRunner:
    def __init__(self, failures=None):
        self.commands = []
        self.failures = failures or {}

    def __call__(self, command, cwd=None, **kwargs):
        self.commands.append((tuple(command), Path(cwd) if cwd else None))
        cwd_path = Path(cwd) if cwd else None

        if command[0] == "cpio" and cwd_path:
            if "srpm-extract" in cwd_path.parts:
                (cwd_path / "pkg.spec").write_text(
                    "Name: pkg\nVersion: 1\nSource0: pkg.tar.gz\nPatch0: fix.patch\n",
                    encoding="utf-8",
                )
                (cwd_path / "pkg.tar.gz").write_text("tarball", encoding="utf-8")
                (cwd_path / "fix.patch").write_text("patch", encoding="utf-8")
            if "binary-root" in cwd_path.parts:
                bin_path = cwd_path / "usr" / "bin"
                bin_path.mkdir(parents=True, exist_ok=True)
                (bin_path / "app").write_bytes(b"\x7fELF")

        if command[0] == "rpmbuild" and cwd_path:
            if self.failures.get("rpmbuild"):
                return CommandResult(command, self.failures["rpmbuild"], "", "Failed build dependencies")
            build_dir = cwd_path / "BUILD" / "pkg-1"
            build_dir.mkdir(parents=True, exist_ok=True)
            (build_dir / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

        if command[:2] == ["dnf", "builddep"] and self.failures.get("dnf"):
            return CommandResult(command, self.failures["dnf"], "", "dnf failed")

        return CommandResult(command, 0, "", "")


def test_default_runner_turns_timeout_into_auditable_result():
    result = default_runner(
        [sys.executable, "-c", "import time; time.sleep(1)"], timeout=0.01
    )

    assert result.returncode == 124
    assert result.timed_out is True
    assert result.duration_seconds >= 0
    assert "timed out" in str(result.stderr).lower()


def test_materializer_passes_command_specific_timeouts(tmp_path):
    rpm = tmp_path / "pkg.x86_64.rpm"
    rpm.touch()
    delegate = FakeRunner()
    calls = []

    def runner(command, cwd=None, **kwargs):
        calls.append((command[0], kwargs.get("timeout")))
        return delegate(command, cwd=cwd, **kwargs)

    result = PackageMaterializer(
        runner=runner,
        timeouts={"rpm2cpio": 11, "cpio": 12},
    ).materialize(rpm, tmp_path / "out")

    assert result["status"] == "ready"
    assert calls == [("rpm2cpio", 11), ("cpio", 12)]


def test_materializer_records_timeout_in_structured_command_log(tmp_path):
    rpm = tmp_path / "pkg.x86_64.rpm"
    rpm.touch()

    def runner(command, cwd=None, **kwargs):
        return CommandResult(
            command,
            124,
            "",
            "command timed out",
            timed_out=True,
            duration_seconds=1.25,
        )

    result = PackageMaterializer(runner=runner).materialize(rpm, tmp_path / "out")

    assert result["status"] == "blocked"
    assert result["command_log"] == [
        {
            "command": "rpm2cpio",
            "exit_code": 124,
            "timed_out": True,
            "duration_seconds": 1.25,
            "stderr_summary": "command timed out",
        }
    ]


def test_detects_package_input_kinds(tmp_path):
    srpm = tmp_path / "pkg.src.rpm"
    rpm = tmp_path / "pkg.x86_64.rpm"
    src = tmp_path / "src"
    srpm.touch()
    rpm.touch()
    src.mkdir()

    assert detect_input_kind(srpm) == "srpm"
    assert detect_input_kind(rpm) == "binary_rpm"
    assert detect_input_kind(src) == "source_tree"

    (src / "nested.src.rpm").touch()
    assert detect_input_kind(src) == "package_directory"


def test_srpm_materialization_runs_prep_in_isolated_topdir(tmp_path):
    srpm = tmp_path / "pkg.src.rpm"
    srpm.touch()
    runner = FakeRunner()

    result = PackageMaterializer(runner=runner, effective_uid=lambda: 1000).materialize(
        srpm, tmp_path / "out", allow_prep=True, isolated_prep=True,
    )

    commands = [command for command, _ in runner.commands]
    rpmbuild = next(command for command in commands if command[0] == "rpmbuild")

    assert result["status"] == "ready"
    assert result["input_kind"] == "srpm"
    assert result["srpm_spec_files"]
    assert result["source_roots"] == [
        {
            "path": str(tmp_path / "out" / "rpmbuild" / "pkg" / "BUILD" / "pkg-1"),
            "origin": "source_prepped",
            "file_count": 1,
        }
    ]
    assert result["applied_patches"] == ["fix.patch"]
    assert "--nodeps" in rpmbuild
    assert "_topdir" in " ".join(rpmbuild)
    assert str(tmp_path / "out" / "rpmbuild" / "pkg") in " ".join(rpmbuild)


def test_binary_rpm_materialization_expands_binary_root(tmp_path):
    rpm = tmp_path / "pkg.x86_64.rpm"
    rpm.touch()

    result = PackageMaterializer(runner=FakeRunner()).materialize(rpm, tmp_path / "out")

    assert result["status"] == "ready"
    assert result["input_kind"] == "binary_rpm"
    assert result["binary_roots"] == [
        {"path": str(tmp_path / "out" / "binary-root" / "pkg.x86_64"), "origin": "binary_rpm"}
    ]


def test_failed_srpm_prep_requires_builddep_authorization_without_running_dnf(tmp_path):
    srpm = tmp_path / "pkg.src.rpm"
    srpm.touch()
    runner = FakeRunner(failures={"rpmbuild": 1})

    result = PackageMaterializer(runner=runner, effective_uid=lambda: 1000).materialize(
        srpm, tmp_path / "out", allow_prep=True, isolated_prep=True,
    )

    assert result["status"] == "blocked"
    assert result["builddep_attempted"] is False
    assert result["builddep_status"] == "authorization_required"
    assert not result["applied_patches"]
    assert result["errors"]
    assert not any(command[:2] == ("dnf", "builddep") for command, _ in runner.commands)


@pytest.mark.parametrize(
    "allow_prep,isolated_prep,uid",
    [(False, False, 1000), (True, False, 1000), (False, True, 1000), (True, True, 0)],
)
def test_builddep_cannot_authorize_or_elevate_prep(tmp_path, allow_prep, isolated_prep, uid):
    srpm = tmp_path / "pkg.src.rpm"
    srpm.touch()
    runner = FakeRunner()
    result = PackageMaterializer(runner=runner, effective_uid=lambda: uid).materialize(
        srpm, tmp_path / "out",
        allow_builddep=True, allow_prep=allow_prep, isolated_prep=isolated_prep,
    )

    assert result["status"] == "blocked"
    assert result["source_roots"] == result["applied_patches"] == []
    assert result["builddep_attempted"] is False
    assert result["errors"] and not runner.commands


def test_mixed_directory_keeps_binary_results_when_srpm_prep_not_allowed(tmp_path):
    source = tmp_path / "in"
    source.mkdir()
    (source / "pkg.srpm").touch()
    (source / "pkg.rpm").touch()
    runner = FakeRunner()
    result = PackageMaterializer(runner=runner).materialize(source, tmp_path / "out")
    assert result["status"] == "blocked"
    assert result["source_roots"] == []
    assert len(result["binary_roots"]) == 1
    assert [cmd[0] for cmd, _ in runner.commands] == ["rpm2cpio", "cpio"]


def test_cli_rejects_prep_without_attestation(tmp_path, capsys):
    package = tmp_path / "example.src.rpm"
    package.touch()
    output = tmp_path / "out"
    assert main([str(package), "--report-dir", str(output), "--allow-prep"]) == 5
    assert "status=blocked" in capsys.readouterr().out
    data = json.loads((output / "materialization-example.json").read_text())
    assert not data["command_log"]
    assert not data["source_roots"]


def test_missing_binary_tool_is_recorded(tmp_path):
    package = tmp_path / "example.rpm"
    package.touch()

    def missing(*args, **kwargs):
        raise FileNotFoundError("unavailable")

    result = PackageMaterializer(runner=missing).materialize(package, tmp_path / "out")
    assert result["status"] == "blocked"
    assert result["command_log"][0]["exit_code"] == 127


def test_builddep_authorization_does_not_bypass_root_requirement(tmp_path):
    srpm = tmp_path / "pkg.src.rpm"
    srpm.touch()
    runner = FakeRunner(failures={"rpmbuild": 1})

    result = PackageMaterializer(runner=runner, effective_uid=lambda: 1000).materialize(
        srpm,
        tmp_path / "out",
        allow_builddep=True, allow_prep=True, isolated_prep=True,
    )

    assert result["status"] == "blocked"
    assert result["builddep_status"] == "root_authorization_required"
    assert not any(command[:2] == ("dnf", "builddep") for command, _ in runner.commands)


def test_source_tree_is_recorded_without_rpm_semantics(tmp_path):
    src = tmp_path / "src"
    src.mkdir()

    result = PackageMaterializer(runner=FakeRunner()).materialize(src, tmp_path / "out")

    assert result["status"] == "ready"
    assert result["input_kind"] == "source_tree"
    assert result["source_roots"] == [{"path": str(src), "origin": "raw_directory"}]
    assert "未验证 RPM patch 语义" in result["audit_log"][0]


def test_cli_accepts_named_target_and_report_dir_with_default_artifacts(tmp_path, capsys):
    src = tmp_path / "src"
    report_dir = tmp_path / "security-reports"
    src.mkdir()

    exit_code = main(["--target", str(src), "--report-dir", str(report_dir)])

    output = report_dir / "materialization-src.json"
    payload = json.loads(output.read_text(encoding="utf-8"))
    stdout_lines = capsys.readouterr().out.splitlines()
    assert exit_code == 0
    assert payload["materialized_root"] == str((report_dir / "materialized").resolve())
    assert len(stdout_lines) == 1
    assert not stdout_lines[0].lstrip().startswith("{")


def test_cli_output_json_writes_full_result_and_prints_single_summary_line(tmp_path, capsys):
    src = tmp_path / "src"
    out = tmp_path / "out"
    result_path = tmp_path / "materialization.json"
    src.mkdir()

    exit_code = main([str(src), str(out), "--output-json", str(result_path)])

    stdout_lines = capsys.readouterr().out.splitlines()
    payload = json.loads(result_path.read_text(encoding="utf-8"))

    assert exit_code == 0
    assert payload["status"] == "ready"
    assert payload["input_kind"] == "source_tree"
    assert payload["source_roots"] == [{"path": str(src.resolve()), "origin": "raw_directory"}]
    assert len(stdout_lines) == 1
    assert "status=ready" in stdout_lines[0]
    assert "input_kind=source_tree" in stdout_lines[0]
    assert not stdout_lines[0].lstrip().startswith("{")
    assert str(src.resolve()) not in stdout_lines[0]


def test_cli_output_json_blocked_result_does_not_print_full_error_payload(tmp_path, capsys):
    target = tmp_path / "unsupported.txt"
    out = tmp_path / "out"
    result_path = tmp_path / "materialization.json"
    target.write_text("not an rpm", encoding="utf-8")

    exit_code = main([str(target), str(out), "--output-json", str(result_path)])

    stdout_lines = capsys.readouterr().out.splitlines()
    payload = json.loads(result_path.read_text(encoding="utf-8"))

    assert exit_code == 5
    assert payload["status"] == "blocked"
    assert payload["errors"]
    assert len(stdout_lines) == 1
    assert "status=blocked" in stdout_lines[0]
    assert "errors=1" in stdout_lines[0]
    assert payload["errors"][0] not in stdout_lines[0]
    assert not stdout_lines[0].lstrip().startswith("{")


def test_abbreviated_srpm_permission_flags_not_accepted(tmp_path):
    target = tmp_path / "pkg.src.rpm"
    target.touch()
    with pytest.raises(SystemExit) as error:
        main([str(target), str(tmp_path / "out"), "--allow-pre", "--isolated-pr"])
    assert error.value.code == 2


def test_previous_output_never_becomes_fresh_input(tmp_path):
    target = tmp_path / "source"
    output = target / "security-reports/materialized"
    output.mkdir(parents=True)
    (output / "stale.src.rpm").touch()
    result = PackageMaterializer(runner=FakeRunner()).materialize(target, output)
    assert result["status"] == "ready"
    assert result["input_kind"] == "source_tree"
    assert result["command_log"] == []


def test_repeated_srpm_run_cannot_reuse_previous_build_tree(tmp_path):
    target = tmp_path / "pkg.src.rpm"
    target.touch()
    builder = PackageMaterializer(runner=FakeRunner(), effective_uid=lambda: 1000)
    opts = {"isolated_prep": True, "allow_prep": True}
    before = builder.materialize(target, tmp_path / "out", **opts)
    old_path = Path(before["source_roots"][0]["path"])
    (old_path / "stale.txt").touch()
    after = builder.materialize(target, tmp_path / "out", **opts)
    assert after["source_roots"][0]["file_count"] == 1
    assert Path(after["source_roots"][0]["path"]) != old_path
    assert (old_path / "stale.txt").exists()
