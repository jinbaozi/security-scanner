"""Exercise publication separately from formatting and classification."""
import errno
import json
import os
from pathlib import Path

import pytest

from scripts import report_publish as publish
from scripts.report_publish import Publication, verify_publication


def _stage(tx, count=1):
    def write(name, content):
        path = tx.stage / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(content, encoding="utf-8")
        return str(tx.root / name)

    def page(name):
        return {
            "rendered": write(name, "# 测试报告\n"),
            "audit": write(name + ".audit.json", json.dumps({"status": "pass", "run_id": tx.run_id})),
        }

    return {
        "report_count": 14,
        "reports": [dict(page(f"报告 {i}.md"), values=write(f"values/{i}.json", "{}"))
                    for i in range(14)],
        "details": [page(f"details/附件 {i}.md") for i in range(count)],
        "artifacts": {k: write(k + ".json", json.dumps({"run_id": tx.run_id}))
                      for k in ("summary_json", "component_json")},
    }


def test_single_writer_no_stale_marker_and_failure_diagnostics(tmp_path):
    marker = tmp_path / "report-pipeline.json"
    with Publication(tmp_path, marker) as tx:
        with pytest.raises(OSError), Publication(tmp_path, marker):
            raise AssertionError("a second writer must not acquire the lock")
        tx.commit(_stage(tx))
    assert verify_publication(marker)
    with Publication(tmp_path, marker) as tx:
        assert not verify_publication(marker)
        tx.fail({"status": "failed", "reason": "bad_input", "completed": True})
    status = json.loads(marker.read_bytes())
    assert status["completed"] is False and status["run_id"] == tx.run_id
    assert not verify_publication(marker)


def test_tampering_or_missing_file_for_any_role_invalidates_batch(tmp_path):
    marker = tmp_path / "result.json"
    with Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx))
    raw = marker.read_bytes()
    record = json.loads(raw)
    assert verify_publication(marker)
    assert len(record["files"]) == 46
    for name in record["files"]:
        path = tmp_path / name
        data = path.read_bytes()
        path.write_bytes(data + b"!")
        assert not verify_publication(marker)
        path.unlink()
        assert not verify_publication(marker)
        path.write_bytes(data)
    for change in ({"completed": False}, {"details": []}, {"run_id": "other-run"}):
        marker.write_text(json.dumps(dict(record, **change)))
        assert not verify_publication(marker)
    marker.write_bytes(raw)
    assert verify_publication(marker)


def test_verify_rechecks_marker_after_reading_files(tmp_path, monkeypatch):
    marker = tmp_path / "result.json"
    with Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx))
    digest = publish._digest

    def invalidate(path):
        marker.unlink(missing_ok=True)
        return digest(path)

    monkeypatch.setattr(publish, "_digest", invalidate)
    assert not verify_publication(marker)


@pytest.mark.parametrize("fault", ["missing_json", "bad_json", "duplicate", "audit", "size", "count", "stale"])
def test_incomplete_stage_cannot_commit(tmp_path, fault):
    marker = tmp_path / "result.json"
    with Publication(tmp_path, marker) as tx:
        data = _stage(tx)
        first = data["reports"][0]
        if fault == "missing_json":
            (tx.stage / "component_json.json").unlink()
        if fault == "bad_json":
            (tx.stage / "summary_json.json").write_bytes(b"{")
        if fault == "duplicate":
            data["reports"][1] = first
        if fault == "audit":
            (tx.stage / Path(first["audit"]).name).write_text('{"status":"fail"}')
        if fault == "size":
            (tx.stage / Path(first["rendered"]).name).write_text("字" * 21846, encoding="utf-8")
        if fault == "count":
            data["reports"].pop()
        if fault == "stale":
            (tx.stage / Path(first["audit"]).name).write_text('{"status":"pass","run_id":"old"}')
        with pytest.raises(ValueError):
            tx.commit(data)
    assert not verify_publication(marker)


def test_different_component_keeps_previous_details(tmp_path):
    marker = tmp_path / "result.json"
    with Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx))
    with Publication(tmp_path, marker) as tx:
        payload = _stage(tx, 0)
        for role in payload["artifacts"]:
            new_name = f"another-{role}.json"
            (tx.stage / f"{role}.json").rename(tx.stage / new_name)
            payload["artifacts"][role] = str(tmp_path / new_name)
        tx.commit(payload)
    assert (tmp_path / "details" / "附件 0.md").exists()
    assert verify_publication(marker)


def test_crash_during_commit_leaves_no_positive_marker(tmp_path, monkeypatch):
    marker = tmp_path / "result.json"
    with Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx))
    replace = os.replace

    def interrupted(src, dest):
        if dest.name == "报告 7.md":
            raise OSError(errno.EIO, "simulated write failure")
        return replace(src, dest)

    monkeypatch.setattr(os, "replace", interrupted)
    with pytest.raises(OSError), Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx))
    assert not verify_publication(marker)
    assert not tx.stage.exists()


def test_prune_unchanged_old_details_only(tmp_path):
    marker = tmp_path / "result.json"
    with Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx, 3))
    details = tmp_path / "details"
    (details / "附件 1.md").write_text("edited")
    (details / "user.md").write_text("mine")
    with Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx, 1))
    assert verify_publication(marker)
    assert (details / "user.md").read_text() == "mine"
    assert (details / "附件 1.md").read_text() == "edited"
    assert not (details / "附件 2.md").exists()
    assert not (details / "附件 2.md.audit.json").exists()


def test_publication_rejects_path_escape(tmp_path):
    root = tmp_path / "reports"
    marker = root / "result.json"
    with pytest.raises(ValueError):
        Publication(root, tmp_path / "outside.json")
    with Publication(root, marker) as tx:
        data = _stage(tx)
        (root / "details").symlink_to(tmp_path, target_is_directory=True)
        with pytest.raises(ValueError):
            tx.commit(data)
    assert not (tmp_path / "附件 0.md").exists()
    assert not verify_publication(marker)


def test_retry_only_transient_read_errors_and_record_waits(tmp_path, monkeypatch):
    marker = tmp_path / "result.json"
    digest = publish._digest
    waits = []

    def transient(path):
        if len(waits) < 2:
            raise OSError(errno.ETIMEDOUT, "timeout")
        return digest(path)

    monkeypatch.setattr(publish, "_digest", transient)
    monkeypatch.setattr(publish.time, "sleep", waits.append)
    with Publication(tmp_path, marker) as tx:
        tx.commit(_stage(tx))
    assert waits == [5, 15]
    assert [row["attempt"] for row in json.loads(marker.read_bytes())["retries"]] == [1, 2]
    assert verify_publication(marker)


def test_unrelated_json_is_preserved(tmp_path):
    path = tmp_path / "user.json"
    original = b'{"description":"input"}'
    path.write_bytes(original)
    with pytest.raises(ValueError, match="unrecognized_output"), Publication(tmp_path, path):
        raise AssertionError("must not overwrite another file")
    assert path.read_bytes() == original
