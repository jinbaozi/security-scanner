"""Specification-based examples for reporting. No scanner or agent is required."""
from copy import deepcopy
from pathlib import Path

import pytest

from scripts.config_io import DIMENSIONS, PROFILES, load_redlines
from scripts.report_model import ReportModel


MAPPING = Path(__file__).resolve().parents[1] / "references" / "redline-mapping.md"


def _ready(profile="redline-full"):
    return {d: {"status": "ready", "checked_count": 2} for d in PROFILES[profile]}


def _item(**extra):
    return {
        "id": "NETWORK-001", "dimension": "network", "file": "sample.conf",
        "line": 3, "check_item": "record_check", "severity": "medium",
        "status": "WARN", "confidence": "high", "verdict": "confirmed",
        "verdict_reasoning": "与清单对照", "detail": "测试记录", "suggestion": "核对清单",
        "evidence": "fixture row 3", "redline_clause": "1.1.1", "rl_ids": ["RL-240"], **extra,
    }


def _model(findings=(), statuses=None, materialization=None, plan=None):
    return ReportModel(plan or {}, list(findings), _ready() if statuses is None else statuses,
                       materialization or {}, load_redlines(MAPPING))


def _skip():
    return {"status": "skipped_by_condition", "reason": "没有适用文件。"}


# Last two columns are expectations derived from the agreed specification for the business result and scope.
LABELLED = (
    ("empty", [], {}, {}, "UNVERIFIED", "unverified"),
    ("declared_only", [], dict.fromkeys(DIMENSIONS, "ready"), {}, "UNVERIFIED", "unverified"),
    ("evidenced_zero", [], _ready(), {}, "PASS", "complete"),
    ("pass_evidence", [_item(status="PASS")], {**_ready(), "network": "ready"}, {}, "PASS", "complete"),
    ("pass_blank", [_item(status="PASS", evidence=" ")], _ready(), {}, "UNVERIFIED", "partial"),
    ("pass_unverified", [_item(status="PASS", verdict="unverified")], _ready(), {}, "UNVERIFIED", "partial"),
    ("rejected_failure", [_item(status="FAIL", verdict="rejected")], _ready(), {}, "PASS", "complete"),
    ("rejected_only", [_item(status="FAIL", verdict="rejected")], {}, {}, "UNVERIFIED", "unverified"),
    ("confirmed_failure", [_item(status="FAIL")], _ready(), {}, "FAIL", "complete"),
    ("suspected_failure", [_item(status="FAIL", verdict="suspected")], _ready(), {}, "WARN", "complete"),
    ("warning", [_item()], _ready(), {}, "WARN", "complete"),
    ("needs_human", [_item(verdict="needs_human")], _ready(), {}, "WARN", "complete"),
    ("unverified", [_item(verdict="unverified")], _ready(), {}, "WARN", "complete"),
    ("blank_failure", [_item(status="FAIL", evidence="-")], _ready(), {}, "UNVERIFIED", "partial"),
    ("failure_and_gap", [_item(status="FAIL")], {**_ready(), "elf": "missing"}, {}, "FAIL", "partial"),
    ("failure_and_block", [_item(status="FAIL")], _ready(), {"status": "blocked"}, "FAIL", "blocked"),
    ("blocked", [], {**_ready(), "elf": "blocked"}, {}, "BLOCKED", "blocked"),
    ("failed", [], {**_ready(), "elf": "failed"}, {}, "BLOCKED", "blocked"),
    ("warning_and_gap", [_item()], {**_ready(), "elf": "partial"}, {}, "UNVERIFIED", "partial"),
    ("unknown", [], {**_ready(), "elf": "future_flag"}, {}, "UNVERIFIED", "partial"),
    ("gap", [], {**_ready(), "elf": None}, {}, "UNVERIFIED", "partial"),
    ("skip_all", [], {d: _skip() for d in DIMENSIONS}, {}, "UNVERIFIED", "unverified"),
    ("skip_explained", [], {**_ready(), "elf": _skip()}, {}, "PASS", "complete"),
    ("skip_missing_reason", [], {**_ready(), "elf": "skipped_by_condition"}, {}, "UNVERIFIED", "partial"),
    ("wrong_scope", [], {**_ready(), "elf": "skipped_by_profile"}, {}, "UNVERIFIED", "partial"),
    ("blocked_input", [], _ready(), {"status": "blocked"}, "BLOCKED", "blocked"),
    ("srpm_no_source", [], _ready(), {"input_kind": "srpm", "status": "ready"}, "BLOCKED", "blocked"),
    ("unknown_input", [], _ready(), {"status": "maybe"}, "UNVERIFIED", "partial"),
    ("degraded_input", [], _ready(), {"status": "degraded"}, "UNVERIFIED", "partial"),
)


@pytest.mark.parametrize("label,findings,statuses,materialization,expected,coverage", LABELLED)
def test_labelled_outcomes(label, findings, statuses, materialization, expected, coverage):
    model = _model(findings, statuses, materialization)
    assert (model.status, model.coverage_status) == (expected, coverage), label


@pytest.mark.parametrize("profile,count", [("redline-full", 13), ("redline-p0", 10), ("redline-binary", 4)])
def test_profiles_do_not_change_reporting_dimensions(profile, count):
    model = _model(statuses=_ready(profile), plan={"scan_profile": profile})
    assert model.status == "PASS"
    assert tuple(model.statuses) == tuple(model.by_dimension) == DIMENSIONS
    assert sum(row["status"] == "skipped_by_profile" for row in model.statuses.values()) == 13 - count
    assert len(model.coverage_rows) == len(model.by_clause) == 40
    assert sum(row["coverage_status"] == "manual" for row in model.coverage_rows) == 14
    assert sum(row["terminology_pending"] for row in model.coverage_rows) == 6
    if profile == "redline-binary":
        assert model.statuses["network"]["status"] == "skipped_by_profile"
        assert model.coverage_rows[0]["coverage_status"] == "skipped_by_profile"


def test_do_not_mix_evidence_and_issues_or_drop_pending_ids():
    items = [
        _item(status="FAIL", verdict="rejected"), _item(id="B", status="PASS"),
        _item(id="C", verdict="needs_human"), _item(id="D", verdict="unverified"),
        _item(id="E", verdict="suspected"), _item(id="F", redline_clause=None, rl_ids=[]),
    ]
    before = deepcopy(items)
    model = _model(items)
    assert model.issues == model.by_dimension["network"] == items[2:]
    assert model.rejected == [items[0]] and model.passes == [items[1]]
    assert model.by_clause["1.1.1"] == items[2:5]
    assert model.coverage_rows[0]["finding_ids"] == ["C", "D", "E"]
    assert model.coverage_rows[0]["pending_ids"] == ["C", "D"]
    assert model.coverage_rows[0]["coverage_status"] == "covered"
    assert model.summary["total_findings"] == model.summary["by_dimension"]["network"] == 4
    assert model.summary["by_severity"]["medium"] == 4
    assert model.summary["by_verdict"] == dict(confirmed=1, suspected=1, needs_human=1, unverified=1, rejected=1)
    assert items == before
    assert _model().coverage_rows[0]["finding_ids"] == []


def test_unknown_state_and_original_reason_survive_normalization():
    statuses = _ready()
    statuses["elf"] = {"status": "CUSTOM_STATE", "reason": "输入不足"}
    statuses["url"] = {"status": "pass", "audit_ref": "url.json"}
    statuses["comment"] = {"status": "ready", "checked_count": "2"}
    del statuses["network"]
    model = _model(statuses=statuses)
    assert model.statuses["elf"] == {"status": "unverified", "raw_status": "CUSTOM_STATE", "reason": "输入不足"}
    assert model.statuses["network"]["status"] == "missing_profile_dimension"
    assert model.statuses["url"]["status"] == "pass"
    assert model.statuses["comment"]["status"] == "ready"


@pytest.mark.parametrize("changes", [
    {"rl_ids": []}, {"rl_ids": ["RL-240", "RL-240"]}, {"rl_ids": [["RL-240"]]},
    {"rl_ids": ["RL-241"]}, {"redline_clause": None}, {"redline_clause": "1.1.2", "rl_ids": ["RL-241"]},
    {"redline_clause": "99.11.12"}, {"dimension": "elf"}, {"dimension": "other"},
    {"status": "ok"}, {"severity": "orange"}, {"confidence": False}, {"verdict": ["confirmed"]},
    {"id": "not\na\nvalid-id"}, {"file": ""}, {"evidence": {}}, {"line": False},
])
def test_malformed_records_rejected_without_echoing_private_text(changes):
    with pytest.raises(ValueError, match="^invalid_[a-z_]+$"):
        _model([_item(**{"detail": "PRIVATE_CANARY", **changes})])


def test_duplicate_rejected_id_is_not_silently_ignored():
    with pytest.raises(ValueError, match="^duplicate_finding_id$"):
        _model([_item(), _item(verdict="rejected")])


def test_unknown_scope_and_invalid_execution_counts_rejected():
    with pytest.raises(ValueError, match="^invalid_profile$"):
        _model(plan={"profile": "short"})
    with pytest.raises(ValueError, match="^invalid_checked_count$"):
        _model(statuses={"elf": {"status": "ready", "checked_count": True}})


def test_previous_component_records_require_both_binding_fields_absent():
    import json

    example = Path(__file__).parent / "fixtures" / "expected" / "component-info-expected.json"
    original = json.loads(example.read_text(encoding="utf-8"))["findings"]
    model = _model(original)
    assert len(model.issues) == 4 and len(model.passes) == 1
    assert all(item["redline_clause"] is None and item["rl_ids"] == [] for item in model.issues)
    assert not any(model.by_clause.values())
    assert "redline_clause" not in original[0]
    for patch in ({"rl_ids": []}, {"redline_clause": None}, {"dimension": "elf"}):
        with pytest.raises(ValueError, match="^invalid_"):
            _model([{**original[0], **patch}])


def test_only_conventional_ids_reach_diagnostics():
    for key, expected in (("NETWORK-001", "NETWORK-001"), ("PRIVATE_CANARY", None)):
        with pytest.raises(ValueError, match="^invalid_redline_binding$") as exc:
            _model([_item(id=key, redline_clause="1.1.2", evidence="PRIVATE_TEXT")])
        assert exc.value.diagnostic_id == expected


def test_mapping_validation_is_independent_of_finding_presence():
    mapping = load_redlines(MAPPING)
    mapping[1]["clause_id"] = mapping[0]["clause_id"]
    with pytest.raises(ValueError, match="^invalid_mapping$"):
        ReportModel({}, [], _ready(), {}, mapping)


def test_stale_results_do_not_change_the_current_batch():
    plan = {"run_id": "current", "last_status": "FAIL", "summary": {"total_findings": 90}}
    model = _model(plan=plan)
    assert model.status == "PASS" and model.summary["total_findings"] == 0
    with pytest.raises(ValueError, match="^mixed_run_ids$"):
        _model([_item(run_id="previous", status="FAIL")], plan=plan)
    with pytest.raises(ValueError, match="^mixed_run_ids$"):
        _model(statuses={"elf": {"status": "ready", "run_id": "previous"}}, plan=plan)
    with pytest.raises(ValueError, match="^mixed_run_ids$"):
        _model([_item(run_id="current")], materialization={"run_id": "previous"})
    with pytest.raises(ValueError, match="^invalid_run_id$"):
        _model(plan={"run_id": True})
