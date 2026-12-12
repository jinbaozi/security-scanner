"""Local synthetic inputs exercise only the standard-library file inventory."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _run(name, *args):
    return subprocess.run([sys.executable, "-BS", str(SCRIPTS / name), *map(str, args)],
                          env={"PATH": ""}, capture_output=True, text=True, timeout=30)


def _materialize(target, report):
    handoff = report / "materialization.json"
    result = _run("package_materializer.py", "--target", target, "--report-dir", report, "--output-json", handoff)
    assert result.returncode == 0, result.stderr
    return handoff


def _inventory(target, report, handoff):
    return _run("directory_inventory.py", "--target", target, "--report-root", report,
                "--materialization", handoff)


def test_reusable_lists_require_no_external_binaries(tmp_path):
    target = tmp_path / "源 码"
    report = target / "security-reports"
    target.mkdir()
    for folder in ("src", "vendor", "node_modules", ".git"):
        (target / folder).mkdir()
        (target / folder / "main.c").write_text("int main(void) {}\n")
    (target / "app").write_bytes(b"\x7fELF")
    (target / "config.json").write_text("{}")
    (target / "foo.sh").write_text("#!/bin/sh\n")
    (target / "package.json").write_text("{}")
    (target / "Dockerfile").write_text("FROM scratch\n")
    (target / "bin").write_bytes(b"\x00\x00")
    (target / "生成.go").write_text("a" * 8190 + "DO NOT EDIT\n")
    (target / "#literal.py").write_text("pass\n")
    (target / "external-link.py").symlink_to(tmp_path / "other")
    (target / "cycle").symlink_to(target, target_is_directory=True)
    handoff = _materialize(target, report)
    for _ in range(2):
        result = _inventory(target, report, handoff)
        assert result.returncode == 0, result.stderr
        assert result.stdout.count("\n") == 1
        plan = json.loads((report / "recon/scan-plan.json").read_text())
        entries = plan["file_lists"]
        assert plan["total_files"] == entries["all"]["count"] == 10
        assert entries["config"]["count"] == 2
        assert entries["dependency"]["count"] == entries["docker"]["count"] == 1
        assert entries["excluded"]["count"] == 3
        assert "all_files" not in plan and "files" not in plan["source_shards"][0]
        assert (report / entries["elf"]["path"]).read_text() == "app\n"
        sources = (report / entries["source"]["path"]).read_text().splitlines()
        assert sorted(sources) == ["./#literal.py", "foo.sh", "src/main.c"]
        assert len((report / plan["permissions"]).read_text().splitlines()) == 10


def test_plan_works_with_resolver_shards_and_summary(tmp_path):
    report = tmp_path / "reports"
    for i in range(851):
        (tmp_path / f"sample {i}.py").write_text("pass")
    result = _inventory(tmp_path, report, _materialize(tmp_path, report))
    assert result.returncode == 0
    recon = report / "recon"
    normalized = recon / "scan-plan.normalized.json"
    assert _run("normalize_shards.py", "--input", recon / "scan-plan.json", "--output", normalized,
                "--report-root", report).returncode == 0
    monitor = recon / "validation.json"
    assert _run("validate_shards.py", "--input", normalized, "--output", monitor).returncode == 0
    validation = json.loads(monitor.read_text())
    assert validation["max_shard_files"] == 50 and validation["batch_count"] == 2
    summary = recon / "summary.json"
    assert _run("summarize_scan_plan.py", "--input", normalized, "--output", summary).returncode == 0
    assert json.loads(summary.read_text())["all_files_count"] == 851
    resolved = recon / "resolved.json"
    assert _run("resolve_artifact.py", "--scan-plan", normalized, "--report-root", report,
                "--file-class", "source", "--output", resolved).returncode == 0
    assert json.loads(resolved.read_text())["actual_count"] == 851


@pytest.mark.parametrize("key,value", [
    ("input_kind", "srpm"), ("source_roots", []), ("input_path", "/other"),
    ("binary_roots", [{}]), ("status", "blocked"),
])
def test_only_a_ready_matching_raw_directory_is_accepted(tmp_path, key, value):
    report = tmp_path / "reports"
    handoff = _materialize(tmp_path, report)
    data = json.loads(handoff.read_text())
    data[key] = value
    handoff.write_text(json.dumps(data))
    assert _inventory(tmp_path, report, handoff).returncode == 5
    assert not (report / "recon").exists()


def test_empty_input_and_unrepresentable_names_never_look_complete(tmp_path):
    report = tmp_path / "reports"
    handoff = _materialize(tmp_path, report)
    assert _inventory(tmp_path, report, handoff).returncode == 5
    (tmp_path / "ok.c").touch()
    (tmp_path / "bad\nname.c").touch()
    assert _inventory(tmp_path, report, handoff).returncode == 3
    plan = json.loads((report / "recon/scan-plan.json").read_text())
    assert plan["coverage_gaps"] == 1 and plan["total_files"] == 1


def test_recon_output_cannot_escape_through_symlink(tmp_path):
    report = tmp_path / "reports"
    handoff = _materialize(tmp_path, report)
    (report / "recon").symlink_to(tmp_path, target_is_directory=True)
    assert _inventory(tmp_path, report, handoff).returncode == 5
    assert not (tmp_path / "scan-plan.json").exists()
