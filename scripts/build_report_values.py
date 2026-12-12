#!/usr/bin/env python3
"""Read a batch once and project its validated data into the requested templates."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
if not __package__:
    sys.path.insert(0, str(ROOT))
from scripts.cli_contract import CompactArgumentParser
from scripts.config_io import DIMENSIONS, MissingYAML, load_config, load_redlines
from scripts.report_model import ReportModel
from scripts.report_pages import cell, dimension_values, report_names, summary_values
from scripts.report_privacy import sanitize
from scripts.runtime_paths import SkillRootWriteForbidden, require_outside_skill_root

DIMENSION_PREFIX = {key: key.replace("-", "_").upper() for key in DIMENSIONS}


def read_json(path, default=None):
    return json.loads(path.read_bytes()) if path is not None else default


def _count(value):
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    if type(value) is not int or value < 0:
        raise ValueError("invalid_file_count")
    return value


def _file_counts(plan):
    lists = plan.get("file_lists", {})
    def count(kind, fallback):
        return _count(lists.get(kind, {}).get("count", fallback))
    source = sum(_count(s.get("file_count", 0)) for s in plan.get("source_shards", []))
    return {
        "TOTAL_FILES": _count(plan.get("total_files", 0)),
        "SCAN_FILES": _count(plan.get("scan_files", 0)),
        "ELF_COUNT": count("elf", plan.get("elf_count", 0)),
        "SOURCE_COUNT": _count(plan.get("source_count", source)),
        "CONFIG_COUNT": count("config", plan.get("config_count", 0)),
        "EXCLUDED_FILES": count("excluded", plan.get("excluded_files", 0)),
    }


def _materialization_section(data, short=False):
    if not data:
        return "未提供输入准备记录。"
    rows = ["| 项目 | 记录 |", "|---|---|"]
    for key, label in (("input_kind","输入类型"), ("status","准备状态"), ("source_roots","源码目录"),
                       ("binary_roots","二进制目录"), ("srpm_spec_files","SRPM 规格文件"),
                       ("applied_patches","已应用补丁"), ("builddep_status","构建依赖"), ("errors","错误")):
        if key not in data:
            continue
        value = data[key]
        if isinstance(value, list):
            sample = [v.get("path", v) if isinstance(v, dict) else v for v in value[:3]]
            value = f"{len(value)} 项　" + "、".join(map(str, sample))
        rows.append(f"| {label} | {cell(value, 80 if short else 360)} |")
    return "\n".join(rows) if len(rows) > 2 else "输入准备记录不含可展示的字段。"


def _component(data, component, date, model):
    """Use only current, explicitly supplied profile data, never yesterday's output."""
    if not isinstance(data, dict) or data.get("component", component) != component or data.get("scan_date", date) != date:
        raise ValueError("component_summary_mismatch")
    missing = {"value": None, "label": "MISSING", "confidence": "unknown",
               "inference_note": "缺少本次核验资料，待人工补充。", "reverse_evidence": []}
    defaults = {key: [] for key in (
        "protocols", "ports", "symmetric_algos", "asymmetric_algos", "hash_algos",
        "custom_algos", "pseudo_encryption", "random_sources", "default_accounts",
        "personal_data", "red_line_violations",
    )}
    defaults.update(architecture=missing, requires_root=missing, self_declared={}, dependency_summary={})
    pending = defaults.keys() - data.keys()
    for key, default in defaults.items():
        if key not in data:
            continue
        if not isinstance(data[key], type(default)):
            raise ValueError("invalid_component_field")
        if key in ("architecture", "requires_root"):
            label = data[key].get("label", "MISSING")
            if label not in ("MISSING", "AUTO", "INFERRED"):
                raise ValueError("invalid_component_label")
            if label == "MISSING" or data[key].get("value") in (None, ""):
                pending.add(key)
    if any(key in data for key in ("red_line_violations", "needs_human", "red_line_finding")):
        valid = {item["id"] for item in model.issues}

        def check_refs(ids):
            if not isinstance(ids, list) or any(not isinstance(ref, str) or ref not in valid for ref in ids):
                raise ValueError("invalid_component_reference")

        check_refs(data.get("needs_human", []))
        for violation in data.get("red_line_violations", []):
            if not isinstance(violation, dict):
                raise ValueError("invalid_component_field")
            check_refs(violation.get("findings", []))
        if "red_line_finding" in data:
            ref = data["red_line_finding"]
            check_refs(ref if isinstance(ref, list) else [ref])
    return {
        "version": "1.0", **defaults, **data, "schema_version": "1.1",
        "component": component, "scan_date": date, "missing_fields": sorted(pending),
        "needs_human": data.get("needs_human", [i["id"] for i in model.issues if i["verdict"] == "needs_human"]),
    }


class ReportBatch:
    def __init__(self, component, target, date, plan, findings, base, statuses, materialization,
                 component_data=None):
        if not isinstance(base, dict) or not isinstance(plan, dict):
            raise ValueError("invalid_metadata")
        self.manifest = load_config(ROOT / "templates/report-manifest.yaml")
        if sanitize(component) != component or sanitize(date) != date:
            raise ValueError("sensitive_output_name")
        self.names = report_names(self.manifest, component, date)
        self.entries = {**self.manifest["dimensions"], "summary": self.manifest["summary"]}
        self.materialization = sanitize(materialization)
        if component_data is None:
            component_data = plan.get("component_info_summary", {})
        envelope = findings if isinstance(findings, dict) else {}
        records = findings["findings"] if isinstance(findings, dict) else findings
        self.model = ReportModel(plan, sanitize(records), sanitize(statuses), self.materialization,
                                 load_redlines(ROOT / "references/redline-mapping.md"),
                                 batch_sources=(base, component_data, envelope))
        self.component = _component(sanitize(component_data), component, date, self.model)
        self.metadata = {
            "component_name": component, "target_path": sanitize(target), "scan_date": date,
            "scan_profile": self.model.profile, "component_version": sanitize(base.get("COMPONENT_VERSION", plan.get("component_version"))),
            "duration": sanitize(base.get("DURATION_SECONDS", plan.get("duration"))),
            "scanner_version": sanitize(plan.get("scanner_version")), "source_run_id": sanitize(plan.get("run_id")),
            "coverage_gaps": plan.get("coverage_gaps", 0), "input_state": self.model.input_state,
            **{k.lower(): v for k, v in _file_counts(plan).items()},
        }
        self.log = {k: sanitize(plan.get(k, [])) for k in ("failed_agents", "retried_agents", "audit_warnings")}
        self.common = {
            "COMPONENT_NAME": cell(component), "TARGET_PATH": cell(self.metadata["target_path"]),
            "SCAN_DATE": cell(date), "SCAN_PROFILE": self.model.profile,
            "TIMESTAMP": cell(sanitize(base.get("TIMESTAMP") or plan.get("timestamp") or date)),
            "SUMMARY_LINK": quote(self.names["summary"]), "JSON_LINK": quote(self.names["summary_json"]),
            "PROFILE_LINK": quote(self.names["component_json"]),
        }

    @classmethod
    def from_args(cls, args):
        plan = read_json(args.scan_plan, {})
        records = read_json(args.findings, [])
        return cls(args.component_name, args.target_path, args.scan_date, plan, records,
                   read_json(args.base_values, {}), read_json(args.dimension_statuses, {}),
                   read_json(args.materialization, plan.get("materialization", {})),
                   read_json(getattr(args, "component_summary", None)))

    def values(self, name, *, short=False):
        if name == "summary":
            result = summary_values(self.model, self.manifest, self.names, short=short)
            result.update({k.upper(): v for k, v in self.metadata.items() if k.endswith(("_files","_count"))})
            if self.model.input_state != "ready":
                result["COVERAGE_TEXT"] += f"。输入准备或读取有缺口，清单记录 {self.metadata['coverage_gaps']} 处"
            result["SECTION_MATERIALIZATION"] = _materialization_section(self.materialization, short)
            result["COMPONENT_VERSION"] = cell(self.metadata["component_version"])
            result["DURATION_SECONDS"] = cell(self.metadata["duration"])
            result["AUDIT_NOTES"] = "　".join(f"{label} {cell(self.log[key],90) if self.log[key] else '未记录'}"
                                            for key, label in (("failed_agents","执行失败"),("retried_agents","重试")))
            result["COMPONENT_NOTE"] = (f"有 {len(self.component['missing_fields'])} 个字段待补。"
                                       if self.component["missing_fields"] else "已提供组件档案字段。")
            pages = {}
        else:
            result, pages = dimension_values(self.model, name, self.entries[name]["display_name"], self.names)
        return {**self.common, **result}, pages


def build_values(template, component_name, target_path, scan_date, scan_plan, findings, base, dimension_statuses=None):
    """Compatibility entry point for callers constructing a single summary."""
    batch = ReportBatch(component_name, target_path, scan_date, scan_plan, findings, base,
                        dimension_statuses or {}, scan_plan.get("materialization", {}))
    return batch.values("summary")[0]


def main(argv=None):
    parser = CompactArgumentParser(description="Build a single report preview.", status_name="report-values")
    for option in ("component-name", "target-path", "scan-date"):
        parser.add_argument("--" + option, required=True)
    for option in ("template", "output", "scan-plan", "findings", "base-values", "dimension-statuses", "materialization"):
        parser.add_argument("--" + option, type=Path, required=option in ("template", "output"))
    args = parser.parse_args(argv)
    try:
        output = require_outside_skill_root(args.output, ROOT)
        if not args.template.is_file():
            raise FileNotFoundError
        batch = ReportBatch.from_args(args)
        matches = [name for name, entry in batch.entries.items() if entry["template"] == args.template.name]
        if len(matches) != 1:
            raise ValueError("unrecognized_template")
        values, pages = batch.values(matches[0])
        if pages:
            # Preview mode has no authority to publish companion files.
            values["SECTION_DETAIL"] = values["SECTION_DETAIL"].split("\n\n",1)[1] + "\n\n其余记录由报告流程分卷输出。"
        output.parent.mkdir(parents=True, exist_ok=True)
        tmp = output.with_suffix(output.suffix + ".tmp")
        tmp.write_text(json.dumps(values, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        tmp.replace(output)
    except (SkillRootWriteForbidden, MissingYAML):
        print("report-values status=blocked reason=check_paths_and_dependencies", file=sys.stderr)
        return 5
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        print(f"report-values status=failed reason={type(exc).__name__}", file=sys.stderr)
        return 4
    print(f"report-values status=pass fields={len(values)} missing=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
