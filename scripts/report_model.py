"""Validate one reporting batch and share its indexes across all outputs."""
from __future__ import annotations

import re
from collections import Counter
from itertools import chain

from scripts.config_io import DIMENSIONS, PROFILES, validate_redlines
from scripts.report_privacy import has_text as _present


READY_STATES = frozenset(("ready", "pass"))
BLOCKED_STATES = frozenset(("blocked", "failed"))
DEGRADED_STATES = frozenset(("degraded", "partial", "unverified", "missing_profile_dimension"))
SKIPPED_STATES = frozenset(("skipped_by_profile", "skipped_by_condition"))
KNOWN_STATES = READY_STATES | BLOCKED_STATES | DEGRADED_STATES | SKIPPED_STATES
VERDICTS = ("confirmed", "suspected", "needs_human", "unverified", "rejected")
SEVERITIES = ("critical", "high", "medium", "low", "info")
TEXT_FIELDS = ("file", "check_item", "verdict_reasoning", "detail", "suggestion")
FINDING_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")


class FindingError(ValueError):
    """Expose only conventional short record IDs in public diagnostics."""

    def __init__(self, reason: str, finding_id: str):
        super().__init__(reason)
        self.diagnostic_id = (
            finding_id if re.fullmatch(r"[A-Za-z][A-Za-z_-]{0,30}-[0-9]{1,16}", finding_id) else None
        )


def _validate(item: dict, clauses: dict, selected: frozenset[str], seen: set[str]) -> None:
    if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not FINDING_ID.fullmatch(item["id"]):
        raise ValueError("invalid_finding_id")
    if item["id"] in seen:
        raise FindingError("duplicate_finding_id", item["id"])
    seen.add(item["id"])
    dim, line = item.get("dimension"), item.get("line")
    if not isinstance(dim, str) or dim not in selected:
        raise FindingError("invalid_finding_dimension", item["id"])
    if (item.get("status") not in ("PASS", "WARN", "FAIL") or item.get("severity") not in SEVERITIES
            or item.get("confidence") not in ("high", "medium", "low") or item.get("verdict") not in VERDICTS):
        raise FindingError("invalid_finding_enum", item["id"])
    if ("line" not in item or "redline_clause" not in item or not isinstance(item.get("evidence"), str)
            or not all(isinstance(item.get(key), str) and item[key].strip() for key in TEXT_FIELDS)
            or not (line is None or (type(line) is int and line >= 0) or _present(line))):
        raise FindingError("invalid_finding_fields", item["id"])
    clause, rules = item["redline_clause"], item.get("rl_ids")
    if (not isinstance(rules, list) or not all(isinstance(r, str) for r in rules)
            or len(set(rules)) != len(rules)):
        raise FindingError("invalid_rule_ids", item["id"])
    if clause is None and not rules:
        return
    if (not isinstance(clause, str) or clause not in clauses or not rules
            or dim not in clauses[clause]["scanner_dims"] or not set(rules) <= set(clauses[clause]["rl_ids"])):
        raise FindingError("invalid_redline_binding", item["id"])


def _check_run_ids(records) -> None:
    """Legacy records omit run_id. All explicitly tagged inputs must agree."""
    run_id = None
    for record in records:
        if not isinstance(record, dict) or "run_id" not in record:
            continue
        current = record["run_id"]
        if not isinstance(current, str) or not current.strip():
            raise ValueError("invalid_run_id")
        if run_id is not None and current != run_id:
            raise ValueError("mixed_run_ids")
        run_id = current


def _has_evidence(data: dict) -> bool:
    count = data.get("checked_count", 0)
    if isinstance(count, str) and re.fullmatch(r"[0-9]{1,19}", count):
        count = int(count)
    if type(count) is not int or count < 0:
        raise ValueError("invalid_checked_count")
    return count > 0 or any(_present(data.get(key)) for key in ("evidence", "evidence_ref", "audit_ref"))


def _normalize(value: object, in_scope: bool, observed: bool, incomplete: bool) -> dict:
    if value is not None and not isinstance(value, (dict, str)):
        raise ValueError("invalid_dimension_status")
    data = value if isinstance(value, dict) else {"status": value}
    raw = data.get("status")
    reason = data.get("reason") or data.get("note") or ""
    if (raw is not None and not isinstance(raw, str)) or not isinstance(reason, str):
        raise ValueError("invalid_dimension_status")
    state = raw.strip().lower() if raw else "missing_profile_dimension"
    if not in_scope:
        state, reason = "skipped_by_profile", "本次检查范围不含该维度。"
    elif state in ("missing", "missing_profile_dimension"):
        state, reason = "missing_profile_dimension", reason or "缺少该维度的执行状态。"
    elif state in ("not_applicable", "skipped_by_condition"):
        if observed or incomplete or not _present(reason):
            state, reason = "unverified", "跳过条件缺少依据或与已有记录冲突。"
        else:
            state = "skipped_by_condition"
    elif state == "skipped_by_profile" or state not in KNOWN_STATES:
        state, reason = "unverified", reason or "执行状态未知或与检查范围不符。"
    elif state in READY_STATES:
        if incomplete or not (_has_evidence(data) or observed):
            state, reason = "unverified", "缺少检查证据。"
        else:
            reason = reason or "有本次检查记录。"
    result = {**data, "raw_status": raw, "status": state, "reason": reason or "未提供原因。"}
    if data.get("reason") and data["reason"] != reason:
        result["raw_reason"] = data["reason"]
    return result


def _input_state(materialization: dict) -> str:
    if not materialization:
        return "ready"
    state = materialization.get("status")
    if not isinstance(state, str):
        return "unverified"
    if state in BLOCKED_STATES:
        return "blocked"
    if state not in READY_STATES:
        return "unverified"
    if materialization.get("input_kind") == "srpm":
        roots = materialization.get("source_roots")
        if not isinstance(roots, list) or not any(
            isinstance(r, dict) and r.get("origin") == "source_prepped" and _present(r.get("path"))
            for r in roots
        ):
            return "blocked"
    return "ready"


def _coverage_state(states: set[str], input_state: str) -> str:
    if input_state == "blocked" or states & BLOCKED_STATES:
        return "blocked"
    if not states & READY_STATES:
        return "unverified"
    if input_state != "ready" or states & DEGRADED_STATES:
        return "partial"
    return "complete"


def _conclusion(confirmed_fail: bool, coverage: str, has_issues: bool) -> str:
    # A coverage gap must never mask a confirmed failure.
    if confirmed_fail:
        return "FAIL"
    if coverage == "blocked":
        return "BLOCKED"
    if coverage != "complete":
        return "UNVERIFIED"
    return "WARN" if has_issues else "PASS"


def _clause_state(states: set[str], input_state: str, issues: list[dict]) -> tuple[str, str]:
    if not states:
        return "manual", "需人工复核。"
    if states == {"skipped_by_profile"}:
        return "skipped_by_profile", "本次检查范围不含相关维度。"
    if input_state != "ready":
        return "degraded", "输入准备未完成，请核对输入记录。"
    if states & (BLOCKED_STATES | DEGRADED_STATES):
        return "degraded", "相关维度未查完，请核对执行状态。"
    if "skipped_by_profile" in states:
        return "skipped_by_profile", "本次检查范围只包含部分相关维度。"
    if states == {"skipped_by_condition"}:
        return "not applicable", "输入不满足检查条件。"
    if any(item["verdict"] in ("confirmed", "suspected") for item in issues):
        return "covered", "问题及判定依据见专项报告。"
    if issues:
        return "degraded", "仍有记录待复核。"
    return "no finding", "已执行的检查未发现问题。"


class ReportModel:
    """Treat source records as read-only. Never reuse counts or verdicts from a previous run."""

    def __init__(self, plan: dict, findings: list[dict], statuses: dict,
                 materialization: dict, mapping: list[dict], *, batch_sources=()):
        if (not all(isinstance(v, dict) for v in (plan, statuses, materialization))
                or not isinstance(findings, list) or set(statuses) - set(DIMENSIONS)):
            raise ValueError("invalid_report_input")
        self.profile = plan.get("scan_profile", plan.get("profile", "redline-full"))
        if not isinstance(self.profile, str) or self.profile not in PROFILES:
            raise ValueError("invalid_profile")
        _check_run_ids(chain((plan, materialization), batch_sources, statuses.values(), findings))
        selected = PROFILES[self.profile]
        try:
            clauses = {c["clause_id"]: c for c in validate_redlines(mapping)}
        except ValueError:
            raise ValueError("invalid_mapping") from None
        self.issues, self.rejected, self.passes = [], [], []
        self.by_dimension = {dim: [] for dim in DIMENSIONS}
        self.by_clause = {key: [] for key in clauses}
        seen, observed, incomplete = set(), set(), set()
        severity, verdict = Counter(), Counter()
        confirmed_fail = False

        for item in findings:
            # The original component-info format predates both binding fields.
            if (isinstance(item, dict) and item.get("dimension") == "component-info"
                    and "redline_clause" not in item and "rl_ids" not in item):
                item = {**item, "redline_clause": None, "rl_ids": []}
            _validate(item, clauses, selected, seen)
            if item["verdict"] == "rejected":
                self.rejected.append(item)
                verdict["rejected"] += 1
                continue
            dim = item["dimension"]
            if _present(item["evidence"]):
                observed.add(dim)
            else:
                incomplete.add(dim)
                if item["verdict"] == "confirmed":
                    item = {**item, "raw_verdict": "confirmed", "verdict": "unverified"}
            if item["status"] == "PASS":
                self.passes.append(item)
                if item["verdict"] != "confirmed":
                    incomplete.add(dim)
                continue
            self.issues.append(item)
            self.by_dimension[dim].append(item)
            if item["redline_clause"] is not None:
                self.by_clause[item["redline_clause"]].append(item)
            severity[item["severity"]] += 1
            verdict[item["verdict"]] += 1
            if item["verdict"] == "confirmed" and item["status"] == "FAIL":
                confirmed_fail = True

        self.statuses = {
            dim: _normalize(statuses.get(dim), dim in selected, dim in observed, dim in incomplete)
            for dim in DIMENSIONS
        }
        input_state = _input_state(materialization)
        gaps = plan.get("coverage_gaps", 0)
        if type(gaps) is not int or gaps < 0:
            raise ValueError("invalid_coverage_gaps")
        if plan.get("status") in BLOCKED_STATES:
            input_state = "blocked"
        elif input_state == "ready" and (gaps or plan.get("status", "pass") not in READY_STATES | {"warn"}):
            input_state = "unverified"
        self.input_state = input_state
        states = {self.statuses[dim]["status"] for dim in selected}
        self.coverage_status = _coverage_state(states, input_state)
        self.status = _conclusion(confirmed_fail, self.coverage_status, bool(self.issues))

        self.summary = {
            "total_findings": len(self.issues),
            "by_dimension": {dim: len(items) for dim, items in self.by_dimension.items()},
            "by_severity": {name: severity[name] for name in SEVERITIES},
            "by_verdict": {name: verdict[name] for name in VERDICTS},
            "total_rejected": len(self.rejected),
            "total_passes": len(self.passes),
        }
        self.coverage_rows = self._coverage_rows(clauses, input_state)

    def _coverage_rows(self, clauses: dict, input_state: str) -> list[dict]:
        rows = []
        for key, clause in clauses.items():
            items = self.by_clause[key]
            related = {self.statuses[dim]["status"] for dim in clause["scanner_dims"]}
            coverage, reason = _clause_state(related, input_state, items)
            rows.append({
                "manual_note": "", "terminology_pending": False, **clause,
                "finding_ids": [i["id"] for i in items],
                "pending_ids": [i["id"] for i in items if i["verdict"] in ("needs_human", "unverified")],
                "coverage_status": coverage, "reason": reason,
            })
        return rows
