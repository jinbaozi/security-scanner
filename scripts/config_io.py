"""Load the bundled JSON subset of YAML, or legacy YAML when PyYAML is installed."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

DIMENSIONS = (
    "elf", "url", "secret", "comment", "fileleak", "permission", "network",
    "crypto", "component-info", "dependency", "secure-coding", "integrity", "content-compliance",
)
PROFILES = {
    "redline-full": frozenset(DIMENSIONS),
    "redline-p0": frozenset(DIMENSIONS) - {"secure-coding", "integrity", "content-compliance"},
    "redline-binary": frozenset({"elf", "fileleak", "permission", "dependency"}),
}
_MAPPING_BLOCK = re.compile(r"^```(?:ya?ml|json)[ \t]*\n(.*?)\n```[ \t]*$", re.M | re.S | re.I)


class MissingYAML(ValueError):
    """Legacy configuration cannot be decoded in a standard-library-only environment."""


def _unique(pairs) -> dict:
    result = {}
    for key, value in pairs:
        if not isinstance(key, str) or key in result:
            raise ValueError("配置字段名称须为字符串，且不能重复")
        result[key] = value
    return result


def _legacy_yaml(text: str) -> Any:
    try:
        import yaml
    except ImportError as exc:
        raise MissingYAML(
            "旧版 YAML 需要 PyYAML。请在有 PyYAML 的环境中用 yaml.safe_load 读取，"
            "再用 json.dumps 转成 UTF-8 JSON，保留原路径。"
        ) from exc

    class Loader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            return _unique(self.construct_pairs(node, deep=deep))

    try:
        return yaml.load(text, Loader=Loader)
    except yaml.YAMLError as exc:
        raise ValueError("YAML 配置格式错误") from exc


def parse_config(text: str) -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("配置不能为空")
    try:
        data = json.loads(text, object_pairs_hook=_unique)
    except json.JSONDecodeError:
        data = _legacy_yaml(text)
    if not isinstance(data, dict):
        raise ValueError("配置顶层必须是对象")
    return data


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"无法读取 UTF-8 配置 {path}") from exc


def load_config(path: Path) -> dict:
    try:
        return parse_config(_read(path))
    except ValueError as exc:
        raise type(exc)(f"{path}: {exc}") from exc


def _validate_clause(clause: dict, seen: set[str]) -> None:
    key = clause.get("clause_id")
    if not isinstance(key, str) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", key) or key in seen:
        raise ValueError("clause_id 格式错误或编号重复")
    seen.add(key)
    mode = clause.get("automation")
    if mode not in ("full", "partial", "manual"):
        raise ValueError(f"{key} 的 automation 不在允许范围内")
    profile = clause.get("profile_min")
    if not isinstance(profile, str) or profile not in PROFILES:
        raise ValueError(f"{key} 的 profile_min 无效")
    dims = clause.get("scanner_dims")
    if (not isinstance(dims, list) or any(dim not in DIMENSIONS for dim in dims)
            or len(dims) != len(set(dims)) or bool(dims) != (mode != "manual")):
        raise ValueError(f"{key} 的 scanner_dims 与检查方式不符或包含无效维度")
    rules = clause.get("rl_ids")
    if (not isinstance(rules, list) or not rules
            or not all(isinstance(rule, str) and re.fullmatch(r"RL-[0-2][0-9]{2}", rule) for rule in rules)
            or len(set(rules)) != len(rules)):
        raise ValueError(f"{key} 的 rl_ids 无效")
    if not isinstance(clause.get("terminology_pending", False), bool):
        raise ValueError(f"{key} 的 terminology_pending 必须是布尔值")
    note = clause.get("manual_note")
    if (mode != "full" or "manual_note" in clause) and (not isinstance(note, str) or not note.strip()):
        raise ValueError(f"{key} 缺少有效的 manual_note")


def load_redlines(path: Path) -> list[dict]:
    """Read one unambiguous mapping for the report and dimension references."""
    blocks = _MAPPING_BLOCK.findall(_read(path))
    if len(blocks) != 1:
        raise ValueError(f"{path} 应包含一个条款映射代码块")
    return validate_redlines(parse_config(blocks[0]).get("redline_mapping"))


def validate_redlines(clauses: list[dict]) -> list[dict]:
    """Validate a shared batch of clauses without rereading the source."""
    if not isinstance(clauses, list) or len(clauses) != 40:
        raise ValueError("redline_mapping 必须包含 40 条规范")
    seen: set[str] = set()
    for clause in clauses:
        if not isinstance(clause, dict):
            raise ValueError("redline_mapping 中的每一条规范都必须是对象")
        _validate_clause(clause, seen)
    return clauses
