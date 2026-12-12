#!/usr/bin/env python3
"""Build, audit and publish a single coherent set of reports."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT))

from scripts.audit_render import audit
from scripts.build_report_values import ReportBatch
from scripts.cli_contract import CompactArgumentParser
from scripts.config_io import MissingYAML
from scripts.render_template import render_template
from scripts.report_model import FindingError
from scripts.report_pages import INDEX_LIMIT, PAGE_LIMIT
from scripts.report_publish import Publication
from scripts.runtime_paths import SkillRootWriteForbidden, require_outside_skill_root
from scripts.verify_skill_integrity import snapshot, verify


def _json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n",
                    encoding="utf-8")


def _write_page(tx, name, body, template=None):
    page = tx.stage / name
    if not body.strip() or len(body.encode()) > PAGE_LIMIT:
        raise ValueError("invalid_page_length")
    page.parent.mkdir(parents=True, exist_ok=True)
    page.write_text(body, encoding="utf-8")
    result = audit(page, template)
    if result["status"] != "pass":
        raise ValueError("residual_placeholder")
    result.update(run_id=tx.run_id, rendered_file=name, template_file=template.name if template else None)
    _json(tx.stage / (name + ".audit.json"), result)
    return {"rendered": str(tx.root / name), "audit": str(tx.root / (name + ".audit.json"))}


def _render(tx, batch, key, entry, details):
    template = ROOT / "templates" / entry["template"]
    if template.resolve().parent != ROOT / "templates":
        raise ValueError("invalid_template_path")
    source = template.read_text(encoding="utf-8")
    values, pages = batch.values(key)
    body, missing, _ = render_template(source, values, strict=True)
    if key == "summary" and len(body.encode()) > PAGE_LIMIT:
        values, pages = batch.values(key, short=True)
        body, missing, _ = render_template(source, values, strict=True)
        if len(body.encode()) > INDEX_LIMIT:
            raise ValueError("summary_index_overflow")
    if missing:
        raise ValueError("unfilled_template")
    if key != "summary":
        visible = re.findall(r"^### `([A-Za-z0-9_.-]+)`", body + "\n" + "\n".join(pages.values()), re.M)
        if visible != [item["id"] for item in batch.model.by_dimension[key]]:
            raise ValueError("record_index_mismatch")
    for name, content in pages.items():
        details.append(_write_page(tx, name, content))
    item = _write_page(tx, batch.names[key], body, template)
    values_path = Path("values") / (key + ".json")
    _json(tx.stage / values_path, values)
    item.update(name=key, template=str(template), values=str(tx.root / values_path),
                values_code=0, render_code=0, audit_code=0,
                status_lines={"values": "pass", "render": "pass", "audit": "pass"})
    return item


def _check_links(stage, reports, root):
    for report in reports:
        page = stage / Path(report["rendered"]).relative_to(root)
        for link in re.findall(r"\]\(([^)]+)\)", page.read_text(encoding="utf-8")):
            if link.startswith("#"):
                continue
            target = (page.parent / unquote(link)).resolve()
            if stage not in target.parents or not target.is_file():
                raise ValueError("broken_report_link")


def _business_data(tx, batch, details):
    model = batch.model
    index = {dim: batch.names[dim] for dim in model.statuses}
    log = {**batch.log, "rejected_findings": model.rejected, "pass_evidence": model.passes,
           "degraded_dimensions": [k for k, row in model.statuses.items() if row["status"] in
                                   {"failed","blocked","degraded","unverified","partial","missing_profile_dimension"}]}
    summary = {
        "schema_version": "1.1", "run_id": tx.run_id, "scan_metadata": batch.metadata,
        "status": model.status, "coverage_status": model.coverage_status,
        "materialization": batch.materialization, "summary": model.summary,
        "findings": model.issues, "audit_log": log, "redline_coverage": model.coverage_rows,
        "redline_manual_checklist": [
            {"clause": r["clause_id"], "manual_note": r["manual_note"], "owner": "项目负责人", "status": "待复核"}
            for r in model.coverage_rows if r["automation"] == "manual"],
        "dimension_status_summary": model.statuses, "dimension_report_index": index,
        "detail_pages": [str(Path(d["rendered"]).relative_to(tx.root)) for d in details],
        "report_audit": {"fields": "pass", "id_reconciliation": "pass", "links": "pass",
                         "render": "pass", "coverage": model.coverage_status},
    }
    _json(tx.stage / batch.names["summary_json"], summary)
    _json(tx.stage / batch.names["component_json"], dict(batch.component, run_id=tx.run_id))
    return {k: str(tx.root / batch.names[k]) for k in ("summary_json", "component_json")}


def _failure(tx, code, reason, **extra):
    tx.fail({"artifact_type": "report_pipeline_result", "schema_version": "1.1", "status": "incomplete",
             "exit_code": code, "reason": reason, "report_count": 0, **extra})
    return code, reason


def _run(tx, args, inputs):
    baseline = snapshot(ROOT)
    try:
        if not all(p.is_file() for p in inputs):
            return _failure(tx, 5, "input_not_found")
        batch = ReportBatch.from_args(args)
        if any((tx.root / path).resolve() in inputs for path in batch.names.values()):
            return _failure(tx, 5, "input_output_collision")
        details = []
        reports = [_render(tx, batch, key, entry, details) for key, entry in batch.entries.items()]
        artifacts = _business_data(tx, batch, details)
        _check_links(tx.stage, reports + details, tx.root)
        if any((tx.root / path.relative_to(tx.stage)).resolve() in inputs
               for path in tx.stage.rglob("*") if path.is_file()):
            return _failure(tx, 5, "input_output_collision")
        integrity = verify(ROOT, baseline)
        if integrity["status"] != "pass":
            return _failure(tx, 6, "skill_integrity", skill_integrity=integrity)
        code = 0 if batch.model.coverage_status == "complete" else 3
        tx.commit({
            "artifact_type": "report_pipeline_result", "schema_version": "1.1",
            "status": "ready" if code == 0 else "warn", "exit_code": code,
            "conclusion": batch.model.status, "coverage_status": batch.model.coverage_status,
            "report_count": len(reports), "reports": reports, "details": details,
            "artifacts": artifacts, "skill_integrity": integrity,
        })
        return code, "complete"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
        if verify(ROOT, baseline)["status"] != "pass":
            return _failure(tx, 6, "skill_integrity")
        if isinstance(exc, FindingError):
            return _failure(tx, 4, str(exc), diagnostic_id=exc.diagnostic_id)
        if isinstance(exc, (MissingYAML, PermissionError, FileNotFoundError)):
            return _failure(tx, 5, type(exc).__name__)
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch("[a-z_]{1,60}", str(exc)) else type(exc).__name__
        return _failure(tx, 4, reason)


def _execute(args):
    if args.skill_root.expanduser().resolve() != ROOT:
        return 5, "skill_root_mismatch"
    try:
        root = require_outside_skill_root(args.report_root, ROOT)
        output = require_outside_skill_root(args.output, ROOT)
        inputs = {p.resolve() for p in (args.scan_plan, args.findings, args.dimension_statuses,
                  args.base_values, args.materialization, args.component_summary) if p is not None}
        if output in inputs or args.output.is_symlink() or output.parent != root or output.suffix != ".json":
            return 5, "invalid_output"
        with Publication(root, output) as tx:
            return _run(tx, args, inputs)
    except SkillRootWriteForbidden:
        return 5, "skill_root_write_forbidden"
    except (OSError, ValueError, RuntimeError) as exc:
        return 5, type(exc).__name__


def main(argv=None):
    parser = CompactArgumentParser(description="Render and verify one report set.", status_name="report-pipeline")
    for option in ("component-name", "target-path", "scan-date"):
        parser.add_argument("--" + option, required=True)
    for option in ("skill-root", "report-root", "scan-plan", "findings", "dimension-statuses", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    for option in ("base-values", "materialization", "component-summary"):
        parser.add_argument("--" + option, type=Path)
    code, reason = _execute(parser.parse_args(argv))
    label = {0: "ready", 3: "warn", 4: "failed", 5: "blocked", 6: "critical"}[code]
    print(f"report-pipeline status={label} reason={reason} reports={14 if code in (0,3) else 0}",
          file=sys.stdout if code in (0, 3) else sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
