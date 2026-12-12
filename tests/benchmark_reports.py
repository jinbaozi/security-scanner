"""Replay synthetic report inputs. Usage on Linux: python3 -B tests/benchmark_reports.py [checkout]."""
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time


def dump(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    return path


def measure(args):
    started = time.perf_counter()
    with subprocess.Popen([sys.executable, "-B", *args], stdout=subprocess.DEVNULL) as child:
        _, status, usage = os.wait4(child.pid, 0)
        elapsed = time.perf_counter() - started
        child.returncode = os.waitstatus_to_exitcode(status)
        if child.returncode not in (0, 3):
            raise subprocess.CalledProcessError(child.returncode, child.args)
    return round(1000 * elapsed, 2), round(usage.ru_maxrss / 1024, 2)


def benchmark(label, args):
    measure(args)  # One warmup. Child RSS is reported in KiB on Linux.
    samples = [measure(args) for _ in range(5)]
    print(json.dumps({"name": label, "median_ms": statistics.median(t for t, _ in samples),
                      "rss_mib": max(rss for _, rss in samples), "samples": samples}), flush=True)


def record(i):
    return {
        "id": f"PERM-{i:06d}", "dimension": "permission", "file": "lib/demo.txt", "line": i + 1,
        "check_item": "文件权限", "status": "WARN", "severity": "low", "confidence": "medium",
        "verdict": "suspected", "verdict_reasoning": "权限与交付清单不同。",
        "detail": "文件权限与声明不一致。", "suggestion": "核对交付清单。",
        "evidence": "mode=0640", "redline_clause": None, "rl_ids": [],
    }


def main(root, tmp):
    output = tmp / "reports"
    output.mkdir()
    statuses = dump(tmp / "status.json", {
        d.name: {"status": "ready", "checked_count": 50}
        for d in (root / "scanners").iterdir() if (d / "meta.yaml").exists()
    })
    plan = dump(tmp / "plan.json", {
        "component_name": "fixture", "total_files": 10000, "scan_files": 10000,
        "source_shards": [{"file_count": 50, "id": i} for i in range(200)],
    })
    scripts = root / "scripts"
    benchmark("preflight", [scripts / "pi_preflight.py", "--target", tmp, "--output-json", tmp / "preflight.json"])
    benchmark("plan", [scripts / "summarize_scan_plan.py", "--input", plan, "--output", tmp / "summary.json"])
    for n in (0, 1000, 10000):
        findings = dump(tmp / "findings.json", [record(i) for i in range(n)])
        benchmark(f"report{n}", [
            scripts / "report_pipeline.py", "--skill-root", root, "--report-root", output,
            "--component-name", "fixture", "--target-path", tmp, "--scan-date", "2026-12-12",
            "--scan-plan", plan, "--findings", findings, "--dimension-statuses", statuses,
            "--output", output / "report-pipeline.json",
        ])


if __name__ == "__main__":
    if not sys.platform.startswith("linux"):
        raise SystemExit("This benchmark uses Linux wait4 RSS units.")
    checkout = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as work:
        main(checkout, Path(work))
