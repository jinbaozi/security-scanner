"""Materialize RPM/SRPM inputs before scanner reconnaissance.

SRPM %prep runs only with permission in a sandbox provided by the host.
A separate rpmbuild directory is not a sandbox. Dependency installation
belongs to the host and never runs as part of the unprivileged build.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator

if __name__ == "__main__":
    sys.dont_write_bytecode = True

if __package__:
    from .cli_contract import CompactArgumentParser
    from .runtime_paths import SkillRootWriteForbidden, require_outside_skill_root
else:
    from cli_contract import CompactArgumentParser
    from runtime_paths import SkillRootWriteForbidden, require_outside_skill_root


Runner = Callable[..., "CommandResult"]
SKILL_ROOT = Path(__file__).resolve().parents[1]

DEFAULT_TIMEOUTS = {
    "rpm2cpio": 120,
    "cpio": 300,
    "rpmbuild": 1800,
}


@dataclass
class CommandResult:
    command: list[str] | tuple[str, ...]
    returncode: int
    stdout: str | bytes = ""
    stderr: str | bytes = ""
    timed_out: bool = False
    duration_seconds: float = 0.0

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def default_runner(command: list[str], cwd: Path | None = None, **kwargs: Any) -> CommandResult:
    """Run a command and return captured output.

    ``capture_bytes`` and ``input_bytes`` are intentionally small extensions used
    for the rpm2cpio -> cpio stream without invoking a shell pipeline.
    """
    capture_bytes = bool(kwargs.pop("capture_bytes", False))
    input_bytes = kwargs.pop("input_bytes", None)
    timeout = kwargs.pop("timeout", None)
    started = time.monotonic()
    try:
        completed = subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            input=input_bytes,
            capture_output=True,
            text=not capture_bytes and input_bytes is None,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        return CommandResult(
            command,
            124,
            exc.stdout or (b"" if capture_bytes else ""),
            exc.stderr or f"command timed out after {timeout}s",
            timed_out=True,
            duration_seconds=time.monotonic() - started,
        )
    return CommandResult(
        command,
        completed.returncode,
        completed.stdout,
        completed.stderr,
        duration_seconds=time.monotonic() - started,
    )


def _packages(target: Path, exclude: Path | None = None) -> Iterator[Path]:
    for base, directories, names in os.walk(target):
        parent = Path(base)
        if exclude and parent == exclude.parent:
            directories[:] = [name for name in directories if parent / name != exclude]
        for name in names:
            if name.lower().endswith((".rpm", ".srpm")):
                path = parent / name
                if not path.is_symlink() and path.is_file():
                    yield path


def _fresh_directory(root: Path, name: str) -> Path:
    """Never merge artifacts from distinct packages or stale attempts."""
    if not name or name in {".", ".."} or root.is_symlink():
        raise OSError("invalid materialization directory")
    path = root / name
    try:
        path.mkdir(parents=True)
        return path
    except FileExistsError:
        return Path(tempfile.mkdtemp(dir=root, prefix="retry-"))


def detect_input_kind(path: Path | str) -> str:
    target = Path(path)
    name = target.name.lower()
    if target.is_dir():
        return "package_directory" if any(_packages(target)) else "source_tree"
    if name.endswith(".src.rpm") or name.endswith(".srpm"):
        return "srpm"
    if name.endswith(".rpm"):
        return "binary_rpm"
    return "unknown"


def _rpm_stem(path: Path) -> str:
    name = path.name
    for suffix in (".src.rpm", ".srpm", ".rpm"):
        if name.lower().endswith(suffix):
            return name[: -len(suffix)]
    return path.stem


def _text(value: str | bytes) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _summary_line(result: dict[str, Any]) -> str:
    return (
        "materialization "
        f"status={result.get('status')} "
        f"input_kind={result.get('input_kind')} "
        f"source_roots={len(result.get('source_roots', []))} "
        f"binary_roots={len(result.get('binary_roots', []))} "
        f"specs={len(result.get('srpm_spec_files', []))} "
        f"patches={len(result.get('applied_patches', []))} "
        f"errors={len(result.get('errors', []))}"
    )


class PackageMaterializer:
    def __init__(
        self,
        runner: Runner = default_runner,
        effective_uid: Callable[[], int] | None = None,
        timeouts: dict[str, int | float] | None = None,
    ) -> None:
        self.runner = runner
        self.effective_uid = effective_uid or (lambda: os.geteuid() if hasattr(os, "geteuid") else 0)
        self.timeouts = {**DEFAULT_TIMEOUTS, **(timeouts or {})}
        self._command_log: list[dict[str, Any]] = []

    def _run(self, command: list[str], **kwargs: Any) -> CommandResult:
        try:
            result = self.runner(command, **kwargs)
        except OSError as exc:
            code = 127 if isinstance(exc, FileNotFoundError) else 126
            result = CommandResult(command, code, stderr=f"{command[0]}: {type(exc).__name__}")
        self._command_log.append(
            {
                "command": Path(command[0]).name,
                "exit_code": result.returncode,
                "timed_out": result.timed_out,
                "duration_seconds": round(result.duration_seconds, 3),
                "stderr_summary": _text(result.stderr).strip()[:500],
            }
        )
        return result

    def materialize(
        self,
        target_path: Path | str,
        output_dir: Path | str,
        *,
        allow_builddep: bool = False,
        allow_prep: bool = False,
        isolated_prep: bool = False,
    ) -> dict[str, Any]:
        target = Path(target_path).resolve()
        materialized_root = require_outside_skill_root(Path(output_dir), SKILL_ROOT)
        self._command_log = []
        if not (target.is_dir() or target.is_file()) or materialized_root == target:
            result = self._empty_result(target, materialized_root, "unknown")
            result["status"] = "blocked"
            result["errors"].append("输入不存在或与输出目录相同。")
            return result
        if target.is_dir():
            packages = sorted(_packages(target, materialized_root))
            input_kind = "package_directory" if packages else "source_tree"
        else:
            packages = [target]
            input_kind = detect_input_kind(target)
        materialized_root.mkdir(parents=True, exist_ok=True)
        result = self._empty_result(target, materialized_root, input_kind)

        if input_kind == "source_tree":
            result["source_roots"].append({"path": str(target), "origin": "raw_directory"})
            result["audit_log"].append("普通目录按 raw_directory 扫描，未验证 RPM patch 语义。")
            return result

        if input_kind in {"srpm", "binary_rpm", "package_directory"}:
            for package in packages:
                if detect_input_kind(package) == "binary_rpm":
                    self._materialize_binary_rpm(package, materialized_root, result)
                    continue
                # Isolation is a host guarantee, independent of user consent.
                if allow_prep is not True:
                    result["errors"].append("SRPM %prep 未获授权，未执行源码准备。")
                elif isolated_prep is not True or self.effective_uid() == 0:
                    result["errors"].append("SRPM %prep 需要宿主提供只读输入、断网和非特权隔离环境。")
                else:
                    result["audit_log"].append("SRPM %prep 已获授权，宿主已声明隔离条件。")
                    self._materialize_srpm(package, materialized_root, result, allow_builddep=allow_builddep)
            if result["errors"]:
                result["status"] = "blocked"
            return result

        result["status"] = "blocked"
        result["errors"].append(f"不支持的输入类型: {target}")
        return result

    def _empty_result(self, target: Path, materialized_root: Path, input_kind: str) -> dict[str, Any]:
        return {
            "input_path": str(target),
            "input_kind": input_kind,
            "materialized_root": str(materialized_root),
            "source_roots": [],
            "binary_roots": [],
            "srpm_spec_files": [],
            "applied_patches": [],
            "builddep_attempted": False,
            "builddep_status": "not_required",
            "status": "ready",
            "errors": [],
            "audit_log": [],
            "command_log": self._command_log,
        }

    def _materialize_srpm(
        self,
        srpm_path: Path,
        materialized_root: Path,
        result: dict[str, Any],
        *,
        allow_builddep: bool,
    ) -> None:
        package_name = _rpm_stem(srpm_path)
        extract_dir = _fresh_directory(materialized_root / "srpm-extract", package_name)
        extract = self._extract_rpm_payload(srpm_path, extract_dir)
        if not extract.ok:
            result["status"] = "blocked"
            result["errors"].append(f"SRPM 解包失败: {srpm_path}: {_text(extract.stderr)}")
            return

        specs = sorted(path for path in extract_dir.glob("*.spec") if not path.is_symlink() and path.is_file())
        if not specs:
            result["status"] = "blocked"
            result["errors"].append(f"SRPM 中未找到 spec 文件: {srpm_path}")
            return

        for spec in specs:
            self._run_prep_for_spec(spec, extract_dir, materialized_root, result, allow_builddep)

    def _materialize_binary_rpm(
        self,
        rpm_path: Path,
        materialized_root: Path,
        result: dict[str, Any],
    ) -> None:
        binary_root = _fresh_directory(materialized_root / "binary-root", _rpm_stem(rpm_path))
        extract = self._extract_rpm_payload(rpm_path, binary_root)
        if not extract.ok:
            result["status"] = "blocked"
            result["errors"].append(f"binary RPM 解包失败: {rpm_path}: {_text(extract.stderr)}")
            return
        result["binary_roots"].append({"path": str(binary_root), "origin": "binary_rpm"})
        result["audit_log"].append(f"binary RPM 已展开: {rpm_path} -> {binary_root}")

    def _extract_rpm_payload(self, rpm_path: Path, destination: Path) -> CommandResult:
        rpm2cpio = self._run(
            ["rpm2cpio", str(rpm_path)],
            capture_bytes=True,
            timeout=self.timeouts["rpm2cpio"],
        )
        if not rpm2cpio.ok:
            return rpm2cpio
        stdout = rpm2cpio.stdout if isinstance(rpm2cpio.stdout, bytes) else _text(rpm2cpio.stdout).encode()
        return self._run(
            ["cpio", "-idm", "--quiet", "--no-absolute-filenames"],
            cwd=destination,
            input_bytes=stdout,
            timeout=self.timeouts["cpio"],
        )

    def _run_prep_for_spec(
        self,
        spec: Path,
        extract_dir: Path,
        materialized_root: Path,
        result: dict[str, Any],
        allow_builddep: bool,
    ) -> None:
        package_name = spec.stem
        topdir = _fresh_directory(materialized_root / "rpmbuild", package_name)
        sourcedir = topdir / "SOURCES"
        specdir = topdir / "SPECS"
        builddir = topdir / "BUILD"
        for path in (sourcedir, specdir, builddir, topdir / "RPMS", topdir / "SRPMS", topdir / "BUILDROOT"):
            path.mkdir(parents=True, exist_ok=True)

        copied_spec = specdir / spec.name
        for item in sorted(extract_dir.iterdir()):
            if item.is_symlink() or not item.is_file() or (item.suffix == ".spec" and item != spec):
                continue
            destination = copied_spec if item == spec else sourcedir / item.name
            shutil.copy2(item, destination)

        result["srpm_spec_files"].append(str(copied_spec))
        prep = self._run_rpmbuild_bp(copied_spec, topdir, sourcedir, specdir, builddir)
        if prep.ok:
            for patch in self._parse_declared_patches(copied_spec):
                if patch not in result["applied_patches"]:
                    result["applied_patches"].append(patch)
            self._record_build_roots(builddir, result)
            result["audit_log"].append(f"SRPM %prep 完成: {copied_spec}")
            return

        if not self._looks_like_builddep_failure(prep):
            result["status"] = "blocked"
            result["errors"].append(f"rpmbuild -bp 失败: {copied_spec}: {_text(prep.stderr)}")
            return

        if not allow_builddep:
            result["status"] = "blocked"
            result["builddep_status"] = "authorization_required"
            result["errors"].append(
                "构建可能缺少依赖。宿主执行 dnf builddep 前需要另行授权。"
            )
            return

        result["status"] = "blocked"
        result["builddep_status"] = "root_authorization_required"
        result["errors"].append(
            "已请求安装构建依赖。非特权构建环境不会运行 dnf builddep。"
            "请由宿主在独立环境准备依赖，再启动隔离构建。"
        )

    def _run_rpmbuild_bp(
        self,
        spec: Path,
        topdir: Path,
        sourcedir: Path,
        specdir: Path,
        builddir: Path,
    ) -> CommandResult:
        return self._run(
            [
                "rpmbuild",
                "-bp",
                "--nodeps",
                "--define",
                f"_topdir {topdir}",
                "--define",
                f"_sourcedir {sourcedir}",
                "--define",
                f"_specdir {specdir}",
                "--define",
                f"_builddir {builddir}",
                str(spec),
            ],
            cwd=topdir,
            timeout=self.timeouts["rpmbuild"],
        )

    def _record_build_roots(self, builddir: Path, result: dict[str, Any]) -> None:
        roots = sorted(path for path in builddir.iterdir() if path.is_dir())
        if not roots and builddir.exists():
            roots = [builddir]
        known = {entry["path"] for entry in result["source_roots"]}
        for root in roots:
            root_entry = {
                "path": str(root),
                "origin": "source_prepped",
                "file_count": sum(1 for path in root.rglob("*") if path.is_file()),
            }
            if root_entry["path"] not in known:
                result["source_roots"].append(root_entry)
                known.add(root_entry["path"])

    def _parse_declared_patches(self, spec: Path) -> list[str]:
        patches: list[str] = []
        for line in spec.read_text(encoding="utf-8", errors="ignore").splitlines():
            stripped = line.strip()
            if not stripped.lower().startswith("patch"):
                continue
            _, sep, value = stripped.partition(":")
            if sep and value.strip():
                patches.append(value.strip().split()[0])
        return patches

    def _looks_like_builddep_failure(self, result: CommandResult) -> bool:
        message = f"{_text(result.stdout)}\n{_text(result.stderr)}".lower()
        signals = (
            "failed build dependencies",
            "build dependencies",
            "is needed by",
            "no matching package",
            "unsatisfied dependency",
        )
        return any(signal in message for signal in signals)


def main(argv: list[str] | None = None) -> int:
    parser = CompactArgumentParser(
        description="Materialize SRPM/RPM inputs for security scanning.",
        status_name="materialize", allow_abbrev=False,
    )
    parser.add_argument("target_path", type=Path, nargs="?")
    parser.add_argument("output_dir", type=Path, nargs="?")
    parser.add_argument("--target", dest="named_target", type=Path)
    parser.add_argument("--output-dir", dest="named_output_dir", type=Path)
    parser.add_argument(
        "--report-dir",
        type=Path,
        help="Use REPORT_DIR/materialized and default the result JSON under REPORT_DIR.",
    )
    parser.add_argument("--allow-prep", action="store_true", help="User authorized SRPM %%prep.")
    parser.add_argument(
        "--isolated-prep", action="store_true",
        help="Host attests read-only input, no network and unprivileged sandbox. Does not create a sandbox.",
    )
    parser.add_argument(
        "--allow-builddep",
        action="store_true",
        help="Record a request for separate host dependency provisioning. Never runs dnf.",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        help="Write the full materialization JSON to this path and print only a compact status line.",
    )
    args = parser.parse_args(argv)

    if args.target_path and args.named_target and args.target_path.resolve() != args.named_target.resolve():
        parser.error("positional target_path conflicts with --target")
    target_path = args.named_target or args.target_path
    if target_path is None:
        parser.error("target_path or --target is required")

    direct_output = args.named_output_dir or args.output_dir
    if args.report_dir and direct_output:
        parser.error("--report-dir conflicts with positional output_dir/--output-dir")
    if args.report_dir:
        output_dir = args.report_dir / "materialized"
    elif direct_output:
        output_dir = direct_output
    else:
        parser.error("output_dir, --output-dir, or --report-dir is required")

    output_json = args.output_json
    if output_json is None and args.report_dir:
        output_json = args.report_dir / f"materialization-{_rpm_stem(target_path)}.json"

    try:
        if output_json:
            output_json = require_outside_skill_root(output_json, SKILL_ROOT)
            if output_json == target_path.resolve():
                parser.error("--output-json cannot replace the input")
        result = PackageMaterializer().materialize(
            target_path,
            output_dir,
            allow_builddep=args.allow_builddep,
            allow_prep=args.allow_prep,
            isolated_prep=args.isolated_prep,
        )
        if output_json:
            output_json.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=output_json.parent) as stage:
                temporary = Path(stage) / output_json.name
                temporary.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                temporary.replace(output_json)
    except SkillRootWriteForbidden:
        print("materialize status=blocked reason=skill_root_write_forbidden", file=sys.stderr)
        return 5
    except OSError:
        print("materialize status=blocked reason=filesystem_error", file=sys.stderr)
        return 5
    if output_json:
        print(_summary_line(result))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["status"] == "ready" else 5


if __name__ == "__main__":
    raise SystemExit(main())
