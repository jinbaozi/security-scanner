from pathlib import Path

import yaml

from scanners.registry import discover_scanners


ROOT = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = ROOT / "templates"
MANIFEST_PATH = TEMPLATES_DIR / "report-manifest.yaml"


def _load_manifest() -> dict:
    return yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))


def test_all_scanners_have_report_manifest_entries():
    scanners = discover_scanners(ROOT / "scanners")
    manifest = _load_manifest()
    dimension_ids = set(manifest["dimensions"])

    assert dimension_ids == set(scanners.keys())


def test_manifest_templates_exist():
    manifest = _load_manifest()

    for dim_id, entry in manifest["dimensions"].items():
        template_path = TEMPLATES_DIR / entry["template"]
        assert template_path.is_file(), f"{dim_id}: missing template {entry['template']}"


def test_manifest_defines_13_reporting_dimensions_with_unique_templates_and_outputs():
    manifest = _load_manifest()
    dimensions = manifest["dimensions"]

    assert len(dimensions) == 13
    assert len({entry["template"] for entry in dimensions.values()}) == 13
    assert len({entry["output"] for entry in dimensions.values()}) == 13

    for dim_id, entry in dimensions.items():
        assert entry["template"].startswith("report-"), dim_id
        assert entry["template"].endswith(".md"), dim_id
        assert entry["output"].startswith("security-reports/report-"), dim_id
        assert entry["output"].endswith("-{component_name}-{date}.md"), dim_id


def test_manifest_output_patterns_are_unique():
    manifest = _load_manifest()
    outputs = [entry["output"] for entry in manifest["dimensions"].values()]
    outputs.append(manifest["summary"]["output"])

    assert len(outputs) == len(set(outputs))


def test_summary_template_exists_and_has_index_placeholders():
    manifest = _load_manifest()
    summary_template = TEMPLATES_DIR / manifest["summary"]["template"]
    content = summary_template.read_text(encoding="utf-8")

    assert summary_template.is_file()
    assert manifest["summary"]["title"] == "安全合规扫描汇总报告"
    assert "安全合规扫描汇总报告" in content
    assert "[[SECTION_DIMENSION_INDEX]]" in content
    assert "[[SECTION_DIMENSION_STATUS]]" in content
    assert "[[TABLE_REDLINE_COVERAGE]]" in content
    assert "[[TABLE_REDLINE_MANUAL]]" in content


def test_comprehensive_template_requires_13_dimension_index_and_status_summary():
    content = (TEMPLATES_DIR / "report-comprehensive.md").read_text(encoding="utf-8")

    assert "[[SECTION_DIMENSION_INDEX]]" in content
    assert "[[SECTION_DIMENSION_STATUS]]" in content
    assert "必须列出" not in content
    assert "[[COVERAGE_TEXT]]" in content
    assert "[[CONCLUSION]]" in content


def test_rendered_index_covers_all_dimensions_without_duplicate_template_counts():
    from scripts.build_report_values import ReportBatch
    from scripts.render_template import render_template
    batch = ReportBatch("fixture", ".", "2026-12-12", {}, [], {}, {}, {})
    values, pages = batch.values("summary")
    body, missing, _ = render_template((TEMPLATES_DIR / "report-comprehensive.md").read_text(), values, strict=True)
    assert not missing and not pages
    for dim, entry in batch.manifest["dimensions"].items():
        assert body.count("| [" + entry["display_name"] + "](") == 1
        assert entry["display_name"] + "：未验证" in body
        assert batch.model.summary["by_dimension"][dim] == 0


def test_reporter_documents_a3c_and_mandatory_dimension_reports():
    reporter = (ROOT / "orchestration" / "reporter.md").read_text(encoding="utf-8")

    assert "A3c" in reporter
    assert "report-manifest.yaml" in reporter
    assert "executed_dimensions" in reporter
    assert "独立详细报告" in reporter
    assert "report-敏感文件泄露" in reporter
    assert "report-文件权限" in reporter


def test_reporter_uses_manifest_reporting_dimensions_not_executed_dimensions_for_outputs():
    reporter = (ROOT / "orchestration" / "reporter.md").read_text(encoding="utf-8")

    assert "reporting_dimensions = templates/report-manifest.yaml 中全部 13 个维度" in reporter
    assert "executed_dimensions 只表示 Phase 1 实际扫描执行结果" in reporter
    assert "scan_profile 只影响扫描调度强度，不影响最终 13 份维度独立详细报告产物数量" in reporter
    assert "综合 Markdown 报告 + JSON 结构化数据 + 13 份维度独立详细 Markdown 报告" in reporter


def test_reporter_a3c_requires_all_13_dimension_outputs():
    reporter = (ROOT / "orchestration" / "reporter.md").read_text(encoding="utf-8")

    assert "A3c" in reporter
    assert "综合报告 + JSON + 13 个维度报告" in reporter
    assert "缺任一维度报告即 A3c FAIL" in reporter
    assert "dimension_report_index 必须覆盖 13 个维度" in reporter
    assert "dimension_status_summary 必须覆盖 13 个维度" in reporter
    assert "实际文件清单必须覆盖 13 个维度" in reporter


def test_reporter_removes_old_profile_scoped_report_rules():
    reporter = (ROOT / "orchestration" / "reporter.md").read_text(encoding="utf-8")

    forbidden_phrases = (
        "当前 profile 对应专项模板",
        "当前 profile 已执行维度的详细发现",
        "Reporter 只为 `executed_dimensions`",
        "仅当前 profile 实际执行或降级的维度",
        "按 profile 渲染维度专项报告",
    )

    for phrase in forbidden_phrases:
        assert phrase not in reporter


def test_skill_phase3_documents_fixed_13_dimension_reports():
    skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")

    for client in ("Claude Code", "Codex", "OpenCode", "Pi Agent", "DeepSeek Harness"):
        assert client in skill
    assert "2 份业务 JSON" in skill and "run_id" in skill
    assert "最终汇总报告 + 13 个维度独立详细报告" in skill
    assert "scan_profile 只影响 Phase 1 扫描调度，不影响 Phase 3 报告产物数量" in skill
    assert "任务完成条件（硬门禁）" in skill
    assert "14 份 Markdown" in skill
    assert "report_count == 14" in skill
    assert "任务状态必须为 `INCOMPLETE`" in skill
    assert "当前 profile 对应的维度专项报告" not in skill


def test_pi_activation_uses_compact_router_instead_of_full_orchestrator():
    skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    router = (ROOT / "orchestration" / "router.md").read_text(encoding="utf-8")

    assert "激活后只读本文件与 `orchestration/router.md`" in skill
    assert "激活时禁止读取完整 `orchestration/orchestrator.md`" in skill
    assert len(router.encode("utf-8")) < 8 * 1024
    assert "orchestration/orchestrator.md" in router
    assert "每个 Phase" in router


def test_skill_is_progressive_disclosure_toc():
    skill = (ROOT / "SKILL.md").read_text(encoding="utf-8")
    lines = skill.splitlines()

    assert len(lines) <= 180
    assert "渐进式披露" in skill
    assert "### Phase -1:" not in skill
    assert '"id": "{DIMENSION}-{SEQ}"' not in skill
    assert "orchestration/orchestrator.md" in skill
    assert "references/finding-schema.md" in skill


def test_readme_documents_fixed_13_dimension_reports_and_paths():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    manifest = _load_manifest()

    for path in manifest["artifacts"].values():
        assert path in readme
    assert "最终汇总报告 + 13 个维度独立详细报告" in readme
    assert "报告固定 13 份维度独立详细报告" in readme
    assert "profile 跳过的维度也会生成占位报告" in readme
    assert "不是。当前设计要求" not in readme

    for entry in manifest["dimensions"].values():
        assert entry["output"] in readme


def _readme_section(readme: str, heading: str) -> str:
    marker = f"### {heading}"
    start = readme.index(marker)
    section_starts = [
        pos
        for pos in (
            readme.find("\n### ", start + len(marker)),
            readme.find("\n## ", start + len(marker)),
        )
        if pos != -1
    ]
    end = min(section_starts) if section_starts else len(readme)
    return readme[start:end]


def test_readme_documents_tool_specific_usage_examples():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    for heading in ("Claude Code", "Codex", "OpenCode", "Pi Agent", "DeepSeek Harness"):
        assert f"### {heading}" in readme

    claude = _readme_section(readme, "Claude Code")
    codex = _readme_section(readme, "Codex")
    opencode = _readme_section(readme, "OpenCode")
    pi = _readme_section(readme, "Pi Agent")

    assert ".claude/skills/security-scanner" in claude
    assert "/security-scanner" in claude

    assert ".agents/skills/security-scanner" in codex
    assert "$security-scanner" in codex

    assert ".opencode/skills/security-scanner" in opencode
    assert "opencode run" in opencode
    assert "使用 security-scanner skill" in opencode
    assert "\n/security-scanner" not in opencode
    assert 'opencode run "/security-scanner' not in opencode

    assert "~/.pi/agent/skills/security-scanner" in pi
    assert ".pi/skills/security-scanner" in pi
    assert "pi --skill" in pi
    dsh = _readme_section(readme, "DeepSeek Harness")
    assert ".dsh/skills/security-scanner/SKILL.md" in dsh
    assert ".agents/skills/security-scanner/SKILL.md" in dsh
    assert "dsh-skill-filesystem" in dsh and "dsh-tool-skill" in dsh


def test_readme_tool_prompts_include_phase0_and_fixed_report_contract():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    required_phrases = (
        "Phase -0",
        "security-reports/",
        "component-info summary JSON",
        "13 份维度独立详细 Markdown 报告",
    )

    prompt = _readme_section(readme, "通用提示词模板")
    for phrase in required_phrases:
        assert phrase in prompt
    from scripts.pi_preflight import AGENTS, CAPABILITIES
    router = (ROOT / "orchestration/router.md").read_text(encoding="utf-8")
    for name in AGENTS:
        assert f"`{name}`" in readme and f"`{name}`" in router
    for key in CAPABILITIES:
        assert key in router


def test_readme_removes_old_profile_scoped_report_language():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    forbidden_phrases = (
        "当前 profile 对应的专项报告",
        "当前 profile 对应的维度专项报告",
        "当前 profile 对应专项模板",
    )

    for phrase in forbidden_phrases:
        assert phrase not in readme


def test_reporter_documents_output_size_gate_and_split_fallback():
    reporter = (ROOT / "orchestration" / "reporter.md").read_text(encoding="utf-8")
    audit = (ROOT / "references" / "render-audit.md").read_text(encoding="utf-8")

    for text in (reporter, audit):
        assert "--max-output-bytes 65536" in text
        assert "output_too_large" in text
    assert "分章节" in reporter
    assert "不得把报告正文回读到 Pi 上下文" in reporter


def test_new_dimension_report_templates_exist():
    for template_name in ("report-敏感文件泄露.md", "report-文件权限.md"):
        path = TEMPLATES_DIR / template_name
        content = path.read_text(encoding="utf-8")

        assert path.is_file()
        assert "## 问题汇总" in content
        assert "## 质量审计结果" in content
        assert "[[DEGRADATION_NOTE]]" in content
