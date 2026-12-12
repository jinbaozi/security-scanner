"""Publish one audited batch under a writer lock. The result file is written last."""
from __future__ import annotations

import errno
import hashlib
import json
import os
import tempfile
import time
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

from scripts.runtime_paths import require_outside_skill_root

_LOCK = ".report-publish.lock"


@contextmanager
def _writer_lock(root: Path):
    # Keep the lock inode in place. Closing the descriptor releases a crashed writer.
    path = root / _LOCK
    if path.is_symlink():
        raise ValueError("invalid_lock")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _checked(path: Path, root: Path) -> str:
    """Reject symlinks even if their current target also lies under the root."""
    relative = path.relative_to(root)
    if not relative.parts or ".." in relative.parts or relative.parts[0].startswith("."):
        raise ValueError("unsafe_report_path")
    try:
        actual = path.resolve()
    except RuntimeError as exc:  # Path.resolve() raises on symlink loops before Python 3.13.
        raise ValueError("unsafe_report_path") from exc
    if actual != path:
        raise ValueError("unsafe_report_path")
    return relative.as_posix()


def _expected(record: dict, output: Path) -> dict[str, str]:
    """Each declared role requires its own file. A stale file is never a substitute."""
    reports, details = record["reports"], record.get("details", [])
    if not isinstance(reports, list) or not isinstance(details, list) or len(reports) != 14:
        raise ValueError("incomplete_report_set")
    if record.get("report_count", 14) != 14:
        raise ValueError("incorrect_report_count")
    roles = {}

    def add(item, key, detail=False):
        path = Path(item[key])
        name = _checked(path, output.parent)
        if name in roles or path == output or detail != name.startswith("details/"):
            raise ValueError("invalid_report_path")
        if path.suffix != (".md" if key == "rendered" else ".json"):
            raise ValueError("invalid_report_suffix")
        roles[name] = key

    for report in reports:
        add(report, "rendered")
        add(report, "audit")
        add(report, "values")
    for report in details:
        add(report, "rendered", True)
        add(report, "audit", True)
    for key in ("summary_json", "component_json"):
        add(record["artifacts"], key)
    return roles


def _digest(path: Path) -> str:
    if not path.is_file() or path.is_symlink() or not path.stat().st_size:
        raise ValueError("missing_report_file")
    digest = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(262144), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _checksum(record: dict) -> str:
    data = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def _read_marker(output: Path) -> dict:
    if output.is_symlink() or not output.is_file():
        raise ValueError("missing_marker")
    record = json.loads(output.read_bytes())
    if not isinstance(record, dict) or record.get("completed") is not True:
        raise ValueError("incomplete_publication")
    checksum = record.pop("manifest_sha256", None)
    if not record.get("run_id") or checksum != _checksum(record):
        raise ValueError("invalid_marker")
    if set(_expected(record, output)) != record["files"].keys():
        raise ValueError("incomplete_manifest")
    return record


_INVALID = (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError)


def verify_publication(output: Path) -> bool:
    """Check the full manifest and reread the marker to detect concurrent rollover."""
    try:
        output = output.expanduser().parent.resolve() / output.name
        record = _read_marker(output)
        for name, expected in record["files"].items():
            if _digest(output.parent / name) != expected:
                return False
        return record == _read_marker(output)
    except _INVALID:
        return False


class Publication:
    def __init__(self, report_root: Path, output: Path):
        self.root = require_outside_skill_root(report_root, Path(__file__).resolve().parents[1])
        self.output = output.expanduser().parent.resolve() / output.name
        if self.output.parent != self.root or self.output.name == _LOCK or self.output.is_symlink():
            raise ValueError("invalid_publication_marker")
        self.run_id = uuid.uuid4().hex
        self.retries = []
        self._stack = ExitStack()

    def __enter__(self):
        self.root.mkdir(parents=True, exist_ok=True)
        with ExitStack() as stack:
            stack.enter_context(_writer_lock(self.root))
            try:
                self._previous = _read_marker(self.output)
            except _INVALID:
                self._previous = {}
                if self.output.exists():
                    # A failed run or a legacy pipeline has no valid checksum.
                    # Do not replace unrelated user data passed as --output.
                    previous = json.loads(self.output.read_bytes())
                    if not isinstance(previous, dict) or previous.get("artifact_type") != "report_pipeline_result":
                        raise ValueError("unrecognized_output")
            self.stage = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=self.root)))
            self.output.unlink(missing_ok=True)
            self._stack = stack.pop_all()
        return self

    def __exit__(self, *exc):
        self._stack.close()

    def _retry(self, operation, *args):
        for delay in (5, 15, None):
            try:
                return operation(*args)
            except OSError as error:
                code = errno.ETIMEDOUT if isinstance(error, TimeoutError) else error.errno
                if delay is None or code not in {errno.EAGAIN, errno.EINTR, errno.ETIMEDOUT}:
                    raise
                self.retries.append({"operation": operation.__name__, "reason": errno.errorcode[code],
                                     "attempt": 1 if delay == 5 else 2, "delay_seconds": delay})
                time.sleep(delay)

    def _write_marker(self, record: dict):
        with tempfile.NamedTemporaryFile(dir=self.stage, delete=False, mode="w", encoding="utf-8") as handle:
            json.dump(record, handle, ensure_ascii=False, indent=2, allow_nan=False)
            handle.write("\n")
        os.replace(handle.name, self.output)

    def fail(self, payload: dict):
        self._write_marker(dict(payload, completed=False, run_id=self.run_id, retries=self.retries))

    def commit(self, payload: dict):
        try:
            expected = _expected(payload, self.output)
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError("invalid_report_set") from exc
        files = {}
        for name, role in expected.items():
            src = self.stage / name
            _checked(src, self.stage)
            files[name] = self._retry(_digest, src)
            if role == "rendered" and src.stat().st_size > 65536:
                raise ValueError("oversized_report")
            if role in {"audit", "summary_json", "component_json"}:
                data = json.loads(src.read_bytes())
                if not isinstance(data, dict) or data.get("run_id", self.run_id) != self.run_id:
                    raise ValueError("invalid_batch_data")
                if role == "audit" and data.get("status") not in {"pass", "warn"}:
                    raise ValueError("invalid_report_audit")
                del data

        # No marker is valid during replacement. Never retry a partially moved batch.
        for name in files:
            dest = self.root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            _checked(dest, self.root)
            os.replace(self.stage / name, dest)

        # A later edition can have fewer pages. Preserve untracked and edited files.
        same_report = self._previous.get("artifacts") == payload["artifacts"]
        previous_files = self._previous["files"] if same_report else {}
        for name, old_hash in previous_files.items():
            if name.startswith("details/") and name not in files:
                path = self.root / name
                _checked(path, self.root)
                if path.is_file() and path.stat().st_size and self._retry(_digest, path) == old_hash:
                    path.unlink()

        record = dict(payload, run_id=self.run_id, files=files, retries=self.retries, completed=True)
        record["manifest_sha256"] = _checksum(record)
        self._write_marker(record)
