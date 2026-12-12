#!/usr/bin/env python3
"""Normalize source shards inside the current report directory."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

if __package__:
    from .cli_contract import CompactArgumentParser
    from .runtime_paths import require_outside_skill_root
    from .validate_shards import MAX_SHARD_FILES
else:
    sys.dont_write_bytecode = True
    from cli_contract import CompactArgumentParser
    from runtime_paths import require_outside_skill_root
    from validate_shards import MAX_SHARD_FILES

SKILL_ROOT = Path(__file__).resolve().parents[1]


def _local(root: Path, path: Path) -> Path:
    """Reject external paths, traversal and links, including dangling output links."""
    parts = (root / path).relative_to(root).parts
    if not parts or ".." in parts:
        raise ValueError("invalid_report_path")
    current = root
    for part in parts:
        current /= part
        if current.is_symlink():
            raise ValueError("linked_report_path")
    if current.exists() and not current.is_file():
        raise ValueError("not_regular_file")
    return require_outside_skill_root(current, SKILL_ROOT)


def _write(root: Path, path: Path, data: bytes) -> None:
    path = _local(root, path)
    if path.is_file() and path.read_bytes() == data:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _normalize(root: Path, plan: dict, output: Path) -> int:
    if not isinstance(plan, dict) or not isinstance(plan.get("source_shards", []), list):
        raise ValueError("invalid_plan")
    shards = plan.get("source_shards", [])
    normalized = []
    pending = {}
    inputs = set()
    for index, shard in enumerate(shards):
        if not isinstance(shard, dict):
            raise ValueError("invalid_shard")
        reference = shard.get("file_list")
        raw = None
        if isinstance(reference, str) and reference:
            path = _local(root, Path(reference))
            inputs.add(path)
            raw = path.read_bytes()
            files = [line.strip() for line in raw.decode("utf-8").splitlines() if line.strip()]
        elif reference is None and isinstance(shard.get("files"), list):
            files = [str(item) for item in shard["files"]]
            if any(not item.strip() or item.splitlines() != [item] for item in files):
                raise ValueError("invalid_inline_file")
            path = _local(root, Path("recon/shards") / f"source-{index:03d}.txt")
        else:
            raise ValueError("missing_file_list")
        split = len(files) > MAX_SHARD_FILES
        for part, start in enumerate(range(0, max(1, len(files)), MAX_SHARD_FILES)):
            chunk = files[start:start + MAX_SHARD_FILES]
            target = path
            if split:
                target = _local(root, path.with_name(f"{path.stem}.part-{part:03d}{path.suffix or '.txt'}"))
            data = "".join(item + "\n" for item in chunk).encode("utf-8")
            if data != raw:
                if target in pending or target == output:
                    raise ValueError("duplicate_output_path")
                pending[target] = data
            item = {k: v for k, v in shard.items() if k not in {"files", "origin_counts"}}
            shard_id = shard.get("id", index)
            item.update(id=f"{shard_id}-{part:03d}" if split else shard_id,
                        file_list=str(target.relative_to(root)), file_count=len(chunk), samples=chunk[:3])
            origins = shard.get("origin_counts")
            if isinstance(origins, dict) and len(origins) == 1:
                item["origin_counts"] = {next(iter(origins)): len(chunk)}
            normalized.append(item)
    if output in inputs:
        raise ValueError("plan_overwrites_list")
    plan["source_shards"] = normalized
    payload = (json.dumps(plan, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    for target, data in pending.items():
        _write(root, target, data)
    _write(root, output, payload)
    return len(normalized) - len(shards)


def main(argv: list[str] | None = None) -> int:
    parser = CompactArgumentParser(
        description="Normalize Scan Plan shard sizes.", status_name="shard-normalize"
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report-root", type=Path)
    args = parser.parse_args(argv)
    try:
        directory = args.report_root or args.input.absolute().parent.parent
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("invalid_report_directory")
        root = require_outside_skill_root(directory, SKILL_ROOT)
        source = _local(root, args.input.absolute())
        output = _local(root, args.output.absolute())
        plan = json.loads(source.read_text(encoding="utf-8"))
        split_count = _normalize(root, plan, output)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"shard-normalize status=failed reason={type(exc).__name__}", file=sys.stderr)
        return 4
    print(f"shard-normalize status=pass shards={len(plan['source_shards'])} splits={split_count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
