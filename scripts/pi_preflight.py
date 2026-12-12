"""Shared agent preflight. Keep the existing Pi command and output path."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

SKILL_ROOT = Path(__file__).resolve().parent.parent
if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(SKILL_ROOT))

from scripts.cli_contract import CompactArgumentParser
from scripts.runtime_paths import SkillRootWriteForbidden, require_outside_skill_root

AGENTS = ("pi", "opencode", "dsh", "codex", "claude-code")
REQUIRED = frozenset({"command", "read_target", "read_skill", "write_report"})
CAPABILITIES = REQUIRED | {"subagent"}
RESOURCES = (
    "SKILL.md", "orchestration/router.md", "orchestration/orchestrator.md",
    "orchestration/reporter.md", "orchestration/reconnaissance.md",
    "scanners/registry", "templates/report-manifest.yaml",
    "scripts/report_model.py", "scripts/report_pages.py",
    "scripts/report_publish.py", "scripts/report_privacy.py",
    "scripts/config_io.py", "scripts/cli_contract.py", "scripts/runtime_paths.py",
    "references/agent-runtime-limits.md", "references/abort-recovery.md",
    "references/scanner-output-limits.md", "references/tool-cli-contracts.json",
    "references/redline-mapping.md",
)


def _check_tools(root: Path, report: dict[str, Any]) -> None:
    manifest = json.loads((root / "references/tool-cli-contracts.json").read_text(encoding="utf-8"))
    contracts = manifest.get("contracts")
    errors = report["tool_contract_errors"]
    if not isinstance(contracts, dict) or not contracts:
        errors.append({"reason": "missing_contracts"})
    else:
        report["tool_contract_count"] = len(contracts)
        seen: set[str] = set()
        for name, contract in contracts.items():
            if not isinstance(contract, dict):
                errors.append({"tool": name, "reason": "contract_not_object"})
                continue
            script = contract.get("script")
            if (not isinstance(script, str) or not (root / script).resolve().is_relative_to(root)
                    or not (root / script).is_file()):
                errors.append({"tool": name, "reason": "script_not_found"})
            elif script in seen:
                errors.append({"tool": name, "reason": "duplicate_script"})
            else:
                seen.add(script)
            for key in ("status_name", "output_artifact_type"):
                if not contract.get(key):
                    errors.append({"tool": name, "reason": f"missing_{key}"})
    if errors:
        report["errors"].append("invalid_tool_contract")


def _check_resources(root: Path, report: dict[str, Any]) -> None:
    from scanners.registry import discover_scanners
    from scripts.config_io import DIMENSIONS, load_config, load_redlines
    from scripts.render_template import collect_placeholders, parse_contract
    from scripts.report_pages import report_names

    scanners = discover_scanners(root / "scanners")
    manifest = load_config(root / "templates/report-manifest.yaml")
    report["redline_count"] = len(load_redlines(root / "references/redline-mapping.md"))
    products = report_names(manifest, "preflight", "2000-01-01")
    if any(not products[key].endswith(".json") for key in ("summary_json", "component_json")):
        report["errors"].append("invalid_json_artifacts")
    dimensions = manifest["dimensions"]
    report["scanner_count"] = len(scanners)
    report["manifest_dimension_count"] = len(dimensions)
    if set(scanners) != set(dimensions) or set(scanners) != set(DIMENSIONS):
        report["errors"].append("scanner_manifest_mismatch")

    names = [item["template"] for item in [manifest["summary"], *dimensions.values()]]
    templates = {path.name: path for path in (root / "templates").glob("*.md")}
    report["template_count"] = len(templates)
    if len(set(names)) != len(names) or not set(names) <= templates.keys():
        report["errors"].append("missing_manifest_templates")
    for path in templates.values():
        text = path.read_text(encoding="utf-8")
        contract = parse_contract(text)
        required, optional = set(contract["required"]), set(contract["optional"])
        used = set(collect_placeholders(text))
        if used != required | optional or required & optional:
            report["contract_errors"].append({
                "template": path.name, "undeclared": sorted(used - required - optional),
                "unused": sorted((required | optional) - used), "overlap": sorted(required & optional),
            })
    if report["contract_errors"]:
        report["errors"].append("invalid_template_contract")
    _check_tools(root, report)


def preflight(skill_root: Path, target: Path, *, agent: str = "pi",
              capabilities: frozenset[str] = REQUIRED) -> dict[str, Any]:
    """Check declared host permissions before accessing either input tree."""
    errors = [f"missing_capability:{key}" for key in sorted(REQUIRED - capabilities)]
    report = {
        "artifact_type": "preflight_report",
        "agent": agent, "capabilities": sorted(capabilities),
        "execution_mode": "subagent" if "subagent" in capabilities else "serial",
        "status": "blocked", "python_version": ".".join(map(str, sys.version_info[:3])),
        "scanner_count": 0, "manifest_dimension_count": 0, "template_count": 0,
        "tool_contract_count": 0, "contract_errors": [], "tool_contract_errors": [],
        "errors": errors, "warnings": [],
    }
    if sys.version_info < (3, 10):
        errors.append("requires_python_3_10")
    if errors:
        return report
    root, target = skill_root.resolve(), target.resolve()
    report.update(skill_root=str(root), target_root=str(target))
    if not target.exists():
        errors.append("target_not_found")
    elif not os.access(target, os.R_OK | (os.X_OK if target.is_dir() else 0)):
        errors.append("target_unreadable")
    if any(not (root / item).exists() for item in RESOURCES):
        errors.append("missing_skill_resources")
        return report

    from scripts.config_io import MissingYAML
    try:
        _check_resources(root, report)
    except MissingYAML as exc:
        errors.append("missing_yaml_dependency")
        report["warnings"].append(str(exc).replace(str(root), "SKILL_ROOT"))
    except (ImportError, OSError):
        errors.append("unreadable_skill_resources")
    except (ValueError, TypeError, KeyError, AttributeError, RuntimeError) as exc:
        errors.append("invalid_skill_configuration")
        report["warnings"].append(type(exc).__name__)
    if not errors:
        report["status"] = "warn" if report["warnings"] else "pass"
    elif errors[0].startswith("invalid_"):
        report["status"] = "failed"
    return report


def _write_report(path: Path, report: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            json.dump(report, stream, ensure_ascii=False, indent=2)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = CompactArgumentParser(description=__doc__, status_name="preflight")
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--output-json", type=Path)
    parser.add_argument("--agent", choices=AGENTS)
    parser.add_argument("--capabilities", help="Comma-separated host grants: " + ",".join(sorted(CAPABILITIES)))
    args = parser.parse_args(argv)
    if args.agent and args.capabilities is None:
        parser.error("--agent requires --capabilities")
    caps = REQUIRED if args.capabilities is None else frozenset(filter(None, args.capabilities.split(",")))
    if caps - CAPABILITIES:
        parser.error("invalid capabilities")
    if "write_report" not in caps:
        print("preflight status=blocked reason=missing_capability:write_report", file=sys.stderr)
        return 5

    try:
        target = args.target.expanduser()
        output = args.output_json
        if output is None:
            if "read_target" not in caps:
                print("preflight status=blocked reason=missing_capability:read_target", file=sys.stderr)
                return 5
            base = target if target.is_dir() else target.parent
            output = base / "security-reports" / "pi-preflight.json"
        if output.is_symlink() or ("read_target" in caps and output.resolve() == target.resolve()):
            raise PermissionError("invalid_output_path")
        output = require_outside_skill_root(output, SKILL_ROOT)
        report = preflight(SKILL_ROOT, target, agent=args.agent or "pi", capabilities=caps)
        _write_report(output, report)
    except SkillRootWriteForbidden:
        print("preflight status=blocked reason=skill_root_write_forbidden", file=sys.stderr)
        return 5
    except (OSError, RuntimeError):
        print("preflight status=blocked reason=path_unavailable", file=sys.stderr)
        return 5

    line = (f"preflight status={report['status']} scanners={report['scanner_count']} "
            f"templates={report['template_count']}")
    if report["status"] in {"failed", "blocked"}:
        print(f"{line} reason={report['errors'][0]}", file=sys.stderr)
        return 4 if report["status"] == "failed" else 5
    print(line)
    return 3 if report["status"] == "warn" else 0


if __name__ == "__main__":
    raise SystemExit(main())
