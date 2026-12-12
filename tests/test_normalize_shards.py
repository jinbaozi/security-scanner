import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts" / "normalize_shards.py"


def test_normalize_shards_splits_file_lists_at_absolute_limit(tmp_path):
    report_root = tmp_path / "security-reports"
    shard_dir = report_root / "recon" / "shards"
    shard_dir.mkdir(parents=True)
    source = shard_dir / "source-000.txt"
    source.write_text("".join(f"src/f{i}.c\n" for i in range(51)), encoding="utf-8")
    plan_path = report_root / "recon" / "scan-plan.json"
    output = report_root / "recon" / "scan-plan.normalized.json"
    plan_path.write_text(json.dumps({"source_shards": [{"id": "source-000", "file_list": "recon/shards/source-000.txt", "file_count": 51, "origin_counts": {"source_prepped": 51}}]}), encoding="utf-8")

    result = subprocess.run(
        [sys.executable, str(CLI), "--input", str(plan_path), "--output", str(output)],
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode == 0
    assert result.stderr == ""
    normalized = json.loads(output.read_text(encoding="utf-8"))
    assert [item["file_count"] for item in normalized["source_shards"]] == [50, 1]
    assert sum(item["file_count"] for item in normalized["source_shards"]) == 51
    for item in normalized["source_shards"]:
        assert (report_root / item["file_list"]).is_file()


def _invoke(root, shards, output=None):
    plan = root / "recon/scan-plan.json"
    plan.parent.mkdir(parents=True, exist_ok=True)
    plan.write_text(json.dumps({"source_shards": shards}))
    return subprocess.run(
        [sys.executable, "-BS", str(CLI), "--input", str(plan), "--report-root", str(root),
         "--output", str(output or root / "normalized.json")],
        text=True, capture_output=True, timeout=20, env={"PATH": ""},
    )


def test_normalized_lists_are_reused_without_touching_timestamps(tmp_path):
    from scripts.validate_shards import MAX_SHARD_FILES

    root = tmp_path / "reports"
    root.mkdir()
    source = root / "already.txt"
    source.write_text("src/example.py\n")
    shards = [{"file_list": str(source)}, {"files": [str(i) for i in range(MAX_SHARD_FILES + 1)]}]
    before = source.stat()
    assert _invoke(root, shards).returncode == 0
    assert (source.stat().st_ino, source.stat().st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    plan = json.loads((root / "normalized.json").read_text())
    paths = [root / entry["file_list"] for entry in plan["source_shards"]]
    assert [entry["file_count"] for entry in plan["source_shards"]] == [1, MAX_SHARD_FILES, 1]
    previous = [(p.stat().st_ino, p.stat().st_mtime_ns) for p in paths]
    assert _invoke(root, shards).returncode == 0
    assert previous == [(p.stat().st_ino, p.stat().st_mtime_ns) for p in paths]


def test_external_lists_and_linked_destinations_are_rejected_before_writing(tmp_path):
    root = tmp_path / "reports"
    root.mkdir()
    other = tmp_path / "outside.txt"
    other.write_bytes(b" preserve \r\n")
    (root / "linked.txt").symlink_to(other)
    (root / "escape").symlink_to(tmp_path, target_is_directory=True)
    for value in (str(other), "../outside.txt", "linked.txt", "escape/outside.txt"):
        result = _invoke(root, [{"files": ["first.c"]}, {"file_list": value}])
        assert result.returncode == 4 and result.stderr.count("\n") == 1
        assert not (root / "recon/shards/source-000.txt").exists()
    for path in (other, root / "escape/other.json", root / "linked.txt"):
        assert _invoke(root, [{"files": ["main.c"]}], output=path).returncode == 4
    (root / "recon/shards").symlink_to(tmp_path, target_is_directory=True)
    assert _invoke(root, [{"files": ["main.c"]}]).returncode == 4
    assert other.read_bytes() == b" preserve \r\n"
    assert not (tmp_path / "source-000.txt").exists()
    assert not (tmp_path / "other.json").exists()
    assert not (root / "normalized.json").exists()


def test_output_does_not_reuse_predictable_temp_names(tmp_path):
    root = tmp_path / "reports"
    root.mkdir()
    outside = tmp_path / "untouched.txt"
    outside.write_text("keep")
    trap = root / "normalized.json.tmp"
    trap.symlink_to(outside)
    assert _invoke(root, [{"files": ["main.c"]}]).returncode == 0
    assert trap.is_symlink() and outside.read_text() == "keep"
    assert (root / "recon/shards/source-000.txt").read_text() == "main.c\n"
