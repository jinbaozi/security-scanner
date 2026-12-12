"""Host contract simulations. These tests do not start or certify any AI client."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "pi_preflight.py"
REQUIRED = ("command", "read_target", "read_skill", "write_report")
MOUNTS = {
    "pi": ".pi/skills", "codex": ".agents/skills", "opencode": ".opencode/skills",
    "dsh": ".dsh/skills", "claude-code": ".claude/skills",
}


def _run(target, output, *options, cli=CLI):
    return subprocess.run(
        [sys.executable, "-BS", str(cli), "--target", str(target), "--output-json", str(output), *options],
        cwd=target.parent, env={"PATH": ""}, text=True, capture_output=True, timeout=30,
    )


def test_pi_preflight_resolves_skill_resources_outside_skill_cwd(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    output = tmp_path / "preflight.json"
    result = _run(target, output)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout.count("\n") == 1
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["status"] == "pass"
    assert report["scanner_count"] == 13
    assert report["template_count"] == 14
    assert report["redline_count"] == 40
    assert report["tool_contract_count"] == 19
    assert report["tool_contract_errors"] == []
    assert report["skill_root"] == str(ROOT)
    assert report["target_root"] == str(target.resolve())


def test_preflight_legacy_default_path(tmp_path):
    result = subprocess.run([sys.executable, "-BS", str(CLI), "--target", "."],
                            cwd=tmp_path, capture_output=True, timeout=30)
    assert result.returncode == 0
    report = json.loads((tmp_path / "security-reports/pi-preflight.json").read_text())
    assert report["execution_mode"] == "serial"


def test_all_host_mounts_produce_identical_preflight_data(tmp_path):
    target = tmp_path / "源 码"
    target.mkdir()
    (target / "example.py").write_text("pass\n")
    baseline = None
    for agent, mount in MOUNTS.items():
        for prefix in {mount, ".agents/skills"}:
            link = tmp_path / agent / prefix / "security-scanner"
            link.parent.mkdir(parents=True)
            link.symlink_to(ROOT, target_is_directory=True)
            output = tmp_path / f"{agent}.json"
            result = _run(target, output, "--agent", agent, "--capabilities", ",".join(REQUIRED),
                          cli=link / "scripts/pi_preflight.py")
            assert result.returncode == 0, result.stderr
            report = json.loads(output.read_text(encoding="utf-8"))
            assert report.pop("agent") == agent
            assert report["execution_mode"] == "serial"
            assert report["skill_root"] == str(ROOT)
            assert report["target_root"] == str(target)
            baseline = baseline or report
            assert report == baseline


def test_explicit_subagent_grant(tmp_path):
    output = tmp_path / "preflight.json"
    result = _run(tmp_path, output, "--agent", "pi", "--capabilities", ",".join((*REQUIRED, "subagent")))
    assert result.returncode == 0
    assert json.loads(output.read_text())["execution_mode"] == "subagent"


@pytest.mark.parametrize("missing", REQUIRED)
def test_missing_host_grant_blocks_before_work(tmp_path, missing):
    output = tmp_path / "preflight.json"
    grants = ",".join(key for key in REQUIRED if key != missing)
    result = _run(tmp_path, output, "--agent", "dsh", "--capabilities", grants)
    assert result.returncode == 5 and result.stdout == ""
    assert result.stderr.count("\n") == 1 and f"missing_capability:{missing}" in result.stderr
    if missing == "write_report":
        assert not output.exists()
    else:
        assert json.loads(output.read_text())["errors"] == [f"missing_capability:{missing}"]


@pytest.mark.parametrize("args", [
    ("--agent", "other"), ("--agent", "dsh"), ("--capabilities", "unrecognized"),
])
def test_bad_agent_options_are_cli_errors(tmp_path, args):
    output = tmp_path / "preflight.json"
    result = _run(tmp_path, output, *args)
    assert result.returncode == 2 and not output.exists()
    assert result.stderr.count("\n") == 1


def test_missing_yaml_dependency_is_actionable_only_for_legacy_inputs(tmp_path):
    bundle = tmp_path / "legacy"
    shutil.copytree(ROOT, bundle, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
    (bundle / "templates/report-manifest.yaml").write_text("dimensions: {}\n")
    output = tmp_path / "preflight.json"
    result = _run(tmp_path, output, cli=bundle / "scripts/pi_preflight.py")
    assert result.returncode == 5
    assert "preflight status=blocked" in result.stderr and "Traceback" not in result.stderr
    report = json.loads(output.read_text())
    assert report["errors"] == ["missing_yaml_dependency"]
    assert "PyYAML" in report["warnings"][0] and "JSON" in report["warnings"][0]


def test_pi_preflight_reports_missing_target_without_traceback(tmp_path):
    output = tmp_path / "preflight.json"
    result = _run(tmp_path / "missing", output)
    assert result.returncode == 5
    assert "preflight status=blocked" in result.stderr
    assert "Traceback" not in result.stderr
    assert result.stdout == ""
    assert json.loads(output.read_text())["errors"] == ["target_not_found"]


def test_output_unavailable_does_not_fall_back_to_target_or_skill(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    blocked = tmp_path / "blocked"
    blocked.write_text("preserve")
    for output in [blocked / "out.json", ROOT / "SKILL.md"]:
        result = _run(target, output)
        assert result.returncode == 5 and result.stderr.count("\n") == 1
    assert blocked.read_text() == "preserve" and not list(target.iterdir())


def test_all_hosts_agree_on_the_same_offline_report_fixture(tmp_path):
    """Replay fixture data after preflight. No external client or real scan is used."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "readme.txt").write_text("fixture")
    baseline = None
    for agent, mount in MOUNTS.items():
        link = tmp_path / agent / mount / "security-scanner"
        link.parent.mkdir(parents=True)
        link.symlink_to(ROOT, target_is_directory=True)
        report = tmp_path / agent / "reports"
        result = _run(target, report / "pi-preflight.json", "--agent", agent,
                      "--capabilities", ",".join(REQUIRED), cli=link / "scripts/pi_preflight.py")
        assert result.returncode == 0, result.stderr

        def invoke(script, *options, expected=0):
            child = subprocess.run([sys.executable, "-BS", str(link / "scripts" / script), *map(str, options)],
                                   cwd=target, env={"PATH": ""}, capture_output=True, text=True, timeout=30)
            assert child.returncode == expected, (agent, script, child.stderr)

        materialization = report / "materialization.json"
        registry = report / "registry.json"
        plan = report / "recon/scan-plan.json"
        selected = "redline-binary"
        invoke("package_materializer.py", "--target", target, "--report-dir", report,
               "--output-json", materialization)
        invoke("directory_inventory.py", "--target", target, "--report-root", report,
               "--materialization", materialization, "--profile", selected)
        assert json.loads(plan.read_text())["scan_profile"] == selected
        invoke("resolve_scanners.py", "--skill-root", link, "--profile", selected, "--output", registry)
        dimensions = json.loads(registry.read_text())["selected_dimensions"]
        assert set(dimensions) == {"elf", "fileleak", "permission", "dependency"}
        statuses = report / "statuses.json"
        statuses.write_text(json.dumps({key: {"status": "unverified", "reason": "fixture"} for key in dimensions}))
        findings = report / "findings.json"
        findings.write_text('{"findings":[]}')
        summary = report / "report-pipeline.json"
        invoke("report_pipeline.py", "--skill-root", link, "--report-root", report,
               "--component-name", "fixture", "--target-path", target, "--scan-date", "2026-12-12",
               "--scan-plan", plan, "--findings", findings, "--dimension-statuses", statuses,
               "--output", summary, expected=3)
        record = json.loads(summary.read_text())
        assert record["conclusion"] == "UNVERIFIED" and record["report_count"] == 14
        assert len(record["artifacts"]) == 2
        business = json.loads(Path(record["artifacts"]["summary_json"]).read_text())
        states = business["dimension_status_summary"]
        assert sum(item["status"] == "skipped_by_profile" for item in states.values()) == 9
        actual = (business["summary"], states, business["redline_coverage"])
        assert len(actual[-1]) == 40
        baseline = baseline or actual
        assert actual == baseline
