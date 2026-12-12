"""Offline acceptance checks. Run directly with python3 -BS tests/test_offline_reports.py."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from scripts.config_io import DIMENSIONS, PROFILES
from scripts.report_publish import verify_publication
from scripts.report_pages import PAGE_LIMIT, INDEX_LIMIT

DATE = "2026-12-12"
COMPONENT = "示例 服务"
REPORT = f"security-scan-report-{COMPONENT}-{DATE}"


def make_record(i, dim="permission", **fields):
    return {
        "id": f"ITEM-{i:05d}", "dimension": dim, "file": "资料/设置.conf", "line": i+1,
        "check_item": "清单核对", "severity": "medium", "confidence": "high",
        "status": "WARN", "verdict": "suspected", "verdict_reasoning": "清单未记录变更。",
        "detail": "请核对文件权限与交付清单。", "suggestion": "请维护人员确认变更记录。",
        "evidence": "mode=0640", "redline_clause": None, "rl_ids": [], **fields,
    }


def _run(tmp, data, *, profile="redline-full", plan=None, states=None, expected=0, output=None):
    root = tmp / "输出 报告"
    marker = output or root / "report-pipeline.json"
    command = [sys.executable, "-BS", str(ROOT / "scripts/report_pipeline.py"), "--skill-root", str(ROOT),
               "--report-root", str(root), "--output", str(marker), "--component-name", COMPONENT,
               "--scan-date", DATE, "--target-path", "/home/guest/work"]
    params = {
        "findings": data, "scan-plan": {"scan_profile": profile, **(plan or {})},
        "dimension-statuses": states if states is not None else {dim: {"status": "ready", "checked_count": 3}
                                                                for dim in PROFILES[profile]},
        "component-summary": {"component": COMPONENT, "architecture": {"value": "示例", "label": "AUTO"}},
    }
    for key, value in params.items():
        path = tmp / (key + ".json")
        path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        command.extend(("--" + key, str(path)))
    proc = subprocess.run(command, cwd=tmp, env={**os.environ, "PATH": "", "PYTHONPATH": ""},
                          capture_output=True, text=True, check=False)
    assert proc.returncode == expected, (proc.stdout, proc.stderr)
    assert len((proc.stdout + proc.stderr).splitlines()) == 1
    assert verify_publication(marker) == (expected in (0, 3))
    return root, json.loads(marker.read_bytes())


def test_profiles_and_links(tmp_path):
    for profile, selected in PROFILES.items():
        root, marker = _run(tmp_path, [], profile=profile)
        report = json.loads((root / (REPORT + ".json")).read_bytes())
        assert report["status"] == "PASS" and len(report["redline_coverage"]) == 40
        assert len(report["redline_manual_checklist"]) == 14
        assert sum(r["terminology_pending"] for r in report["redline_coverage"]) == 6
        assert len(marker["reports"]) == 14 and len(report["dimension_report_index"]) == 13
        assert marker["run_id"] == report["run_id"]
        component = json.loads(Path(marker["artifacts"]["component_json"]).read_bytes())
        assert component["architecture"]["value"] == "示例"
        assert "requires_root" in component["missing_fields"]
        for dim, path in report["dimension_report_index"].items():
            text = (root / path).read_text()
            assert ("范围外" in text) == (dim not in selected)
            assert ("未发现问题" in text) == (dim in selected)
        assert "%20" in (root / (REPORT + ".md")).read_text()


def test_page_boundaries_and_republish(tmp_path):
    for n in (201, 200, 199, 51, 50, 49):
        records = [make_record(i) for i in range(n)]
        root, marker = _run(tmp_path, records)
        summary = (root / (REPORT + ".md")).read_text()
        assert summary.count("ITEM-") == min(50, n)
        main = root / next(item["rendered"] for item in marker["reports"] if item["name"] == "permission")
        pages = [main] + [Path(item["rendered"]) for item in marker["details"]]
        assert sorted(root.glob("details/*.md")) == sorted(pages[1:])
        assert all(page.stat().st_size <= PAGE_LIMIT for page in pages)
        ids = re.findall(r"^### `(ITEM-\d+)`", "\n".join(page.read_text() for page in pages), re.M)
        assert ids == [item["id"] for item in records]
        assert ("本页列出" in main.read_text()) == (len(pages) > 1)


def test_overflow_summary_and_escaped_cells(tmp_path):
    records = [make_record(i, DIMENSIONS[i % 13], detail="中文|<em>\n`[[TOKEN]]`" * 24,
                           suggestion="复核说明" * 1800 if i == 0 else "请核对。") for i in range(650)]
    root, marker = _run(tmp_path, records)
    assert (root / (REPORT + ".md")).stat().st_size <= INDEX_LIMIT
    assert len(marker["details"]) > 0
    for item in marker["reports"] + marker["details"]:
        text = Path(item["rendered"]).read_text()
        assert "<em>" not in text and "[[TOKEN]]" not in text
        assert len(text.encode()) <= PAGE_LIMIT
    assert json.loads((root / (REPORT+".json")).read_bytes())["findings"][0]["suggestion"] == records[0]["suggestion"]


def test_private_fields_and_conflicting_records(tmp_path):
    item = make_record(1, "secret", evidence="hidden-value", detail="password=hidden-value")
    root, marker = _run(tmp_path, [item])
    for path in marker["files"]:
        text = (root / path).read_text()
        assert "hidden-value" not in text and "/home/guest" not in text
    _, diag = _run(tmp_path, [item, item], expected=4)
    assert diag["reason"] == "duplicate_finding_id" and diag["diagnostic_id"] == item["id"]
    assert not diag["completed"]
    _, diag = _run(tmp_path, [{**item, "redline_clause":"1.1.1", "rl_ids":["RL-240"]}], expected=4)
    assert diag["reason"] == "invalid_redline_binding"
    _run(tmp_path, [{**item, "evidence":"  ", "verdict":"confirmed"}], expected=3)


def test_gap_and_rejected_do_not_mask_conclusions(tmp_path):
    for plan in ({"coverage_gaps": 2}, {"status": "blocked"}):
        root, marker = _run(tmp_path, [], plan=plan, expected=3)
        assert marker["conclusion"] in ("UNVERIFIED", "BLOCKED")
        assert "未发现问题" not in next(root.glob("report-文件权限*.md")).read_text()
    records = [make_record(1, verdict="confirmed", status="FAIL"),
               make_record(2, verdict="rejected", status="FAIL"),
               make_record(3, verdict="confirmed", status="PASS")]
    root, marker = _run(tmp_path, records, states={"permission": "ready"}, expected=3)
    data = json.loads((root / (REPORT + ".json")).read_bytes())
    assert marker["conclusion"] == data["status"] == "FAIL"
    assert data["summary"]["total_findings"] == len(data["findings"]) == 1
    assert len(data["audit_log"]["pass_evidence"]) == len(data["audit_log"]["rejected_findings"]) == 1
    assert "ITEM-00002" not in next(root.glob("report-文件权限*.md")).read_text()


if __name__ == "__main__":
    for test in (test_profiles_and_links, test_page_boundaries_and_republish, test_overflow_summary_and_escaped_cells,
                 test_private_fields_and_conflicting_records, test_gap_and_rejected_do_not_mask_conclusions):
        with tempfile.TemporaryDirectory() as folder:
            test(Path(folder))
        print("ok", test.__name__)
