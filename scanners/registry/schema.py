"""Validate scanner metadata before a host schedules a dimension."""
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, get_args

from scripts.config_io import load_config


Severity = Literal["critical", "high", "medium", "low", "info"]


@dataclass(frozen=True)
class ConsumeSpec:
    dim: str
    inject_as: Literal["data"]
    severity_filter: list[Severity]
    token_budget: int


@dataclass(frozen=True)
class ReferenceSpec:
    path: str
    scope: Literal["shared", "local", "tool"]


@dataclass(frozen=True)
class SessionSpec:
    model: str | None = None  # No override: use the host's model.
    max_tokens: int = 16000
    references_token_budget: int = 12000


@dataclass(frozen=True)
class FailureSpec:
    max_retries: int = 2
    on_failure: Literal["skip", "fail_fast"] = "skip"


@dataclass(frozen=True)
class MetaSchema:
    id: str
    name: str
    version: str
    description: str
    consumes: list[ConsumeSpec]
    references: list[ReferenceSpec]
    session: SessionSpec
    failure: FailureSpec


def _text(data: dict, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a nonempty string")
    return value


def _number(value, key: str, minimum: int = 1, maximum: int | None = None) -> int:
    # Preserve decimal strings from older configuration exports. Never coerce booleans.
    if isinstance(value, str) and value.isascii() and value.isdecimal():
        value = int(value)
    if type(value) is not int or value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"invalid integer for {key}")
    return value


def _items(data: dict, key: str) -> list[dict]:
    value = data.get(key)
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError(f"{key} must be a list of objects")
    return value


def _consume(entry: dict) -> ConsumeSpec:
    if entry.get("inject_as") != "data":
        raise ValueError("inject_as must be 'data'")
    levels = entry.get("severity_filter")
    if not isinstance(levels, list) or any(level not in get_args(Severity) for level in levels):
        raise ValueError("invalid severity_filter")
    budget = _number(entry.get("token_budget"), "token_budget")
    return ConsumeSpec(_text(entry, "dim"), "data", levels, budget)


def _reference(entry: dict) -> ReferenceSpec:
    scope = entry.get("scope")
    if scope not in ("shared", "local", "tool"):
        raise ValueError("invalid reference scope")
    return ReferenceSpec(_text(entry, "path"), scope)


def _session(entry: dict) -> SessionSpec:
    if not isinstance(entry, dict):
        raise ValueError("session must be an object")
    return SessionSpec(
        model=_text(entry, "model") if "model" in entry else None,
        max_tokens=_number(entry.get("max_tokens", SessionSpec.max_tokens), "max_tokens"),
        references_token_budget=_number(
            entry.get("references_token_budget", SessionSpec.references_token_budget),
            "references_token_budget", minimum=0,
        ),
    )


def _failure(entry: dict) -> FailureSpec:
    if not isinstance(entry, dict):
        raise ValueError("failure must be an object")
    action = entry.get("on_failure", FailureSpec.on_failure)
    if action not in ("skip", "fail_fast"):
        raise ValueError("invalid on_failure")
    retries = _number(entry.get("max_retries", FailureSpec.max_retries), "max_retries", 0, 2)
    return FailureSpec(retries, action)


def validate_meta(meta_path: Path) -> MetaSchema:
    """Only declared fields reach the scheduler. Extra annotations may be present."""
    data = load_config(meta_path)
    try:
        return MetaSchema(
            id=_text(data, "id"),
            name=_text(data, "name"),
            version=_text(data, "version"),
            description=_text(data, "description"),
            consumes=[_consume(item) for item in _items(data, "consumes")],
            references=[_reference(item) for item in _items(data, "references")],
            session=_session(data.get("session")),
            failure=_failure(data.get("failure")),
        )
    except ValueError as exc:
        raise ValueError(f"invalid meta.yaml schema in {meta_path}: {exc}") from exc
