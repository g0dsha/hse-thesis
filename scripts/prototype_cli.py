from __future__ import annotations

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT_DIR = Path(__file__).resolve().parents[2]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import ensure_runtime_dirs, load_runtime_config


MODE_SPECS: dict[str, dict[str, str]] = {
    "live-shared": {
        "description": "Основной стендовый сравнительный прогон на стендовых сценариях",
        "kind": "detection",
    },
    "namespace-demo": {
        "description": "Ручной namespace-wide прогон для демонстрации и проверки в реальном времени",
        "kind": "detection",
    },
    "atomic": {
        "description": "Внешняя проверка на Atomic-сценариях",
        "kind": "detection",
    },
    "curated-external": {
        "description": "Объединённая внешняя проверка",
        "kind": "detection",
    },
    "overhead-idle": {
        "description": "Замер накладных расходов в idle-режиме",
        "kind": "overhead",
    },
    "overhead-namespace-demo": {
        "description": "Замер накладных расходов при namespace-wide фоне",
        "kind": "overhead",
    },
    "overhead-shared-macro": {
        "description": "Замер накладных расходов для shared-macro-value нагрузки",
        "kind": "overhead",
    },
    "drift": {
        "description": "Проверка адаптации к дрейфу",
        "kind": "drift",
    },
}

LIVE_PROGRESS_RE = re.compile(
    r"scenario_progress\s+phase=(?P<phase>\S+)\s+index=(?P<index>\d+)\s+total=(?P<total>\d+)\s+scenario_id=(?P<scenario_id>\S+)"
    r"(?:\s+label=(?P<label>\S+))?"
    r"(?:\s+block=(?P<block>\S+))?"
    r"(?:\s+namespace=(?P<namespace>\S+))?"
    r"(?:\s+pod=(?P<pod>\S+))?"
    r"(?:\s+local_alert=(?P<local_alert>\d+))?"
    r"(?:\s+dual_path_detected=(?P<dual_path_detected>\d+))?"
    r"(?:\s+dual_path_action=(?P<dual_path_action>\S+))?"
    r"(?:\s+scenario_valid=(?P<scenario_valid>\d+))?"
    r"(?:\s+local_windows=(?P<local_windows>\d+))?"
    r"(?:\s+macro_decisions=(?P<macro_decisions>\d+))?"
    r"(?:\s+replay_graphs=(?P<replay_graphs>\d+))?"
)


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def now_iso() -> str:
    return now_utc().isoformat(timespec="seconds")


def cli_runs_dir(config_path: str | None = None) -> Path:
    config = load_runtime_config(config_path)
    dirs = ensure_runtime_dirs(config)
    run_dir = dirs["artifacts_dir"] / "cli_runs"
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def safe_mode_name(mode: str) -> str:
    return mode.replace("-", "_")


def build_run_id(mode: str) -> str:
    timestamp = now_utc().strftime("%Y%m%dT%H%M%SZ")
    return f"{safe_mode_name(mode)}_{timestamp}"


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def load_metadata(run_dir: Path) -> dict[str, Any]:
    return read_json(run_dir / "meta.json")


def save_metadata(run_dir: Path, payload: dict[str, Any]) -> None:
    write_json(run_dir / "meta.json", payload)


def pid_is_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def terminate_pid(pid: int, sig: int) -> bool:
    try:
        os.kill(pid, sig)
        return True
    except OSError:
        return False


def terminate_process_group(pid: int, sig: int) -> bool:
    try:
        pgid = os.getpgid(pid)
    except OSError:
        return False
    try:
        os.killpg(pgid, sig)
        return True
    except OSError:
        return False


def refresh_runtime_status(meta: dict[str, Any]) -> dict[str, Any]:
    runtime = dict(meta)
    pid = runtime.get("pid")
    status = str(runtime.get("status", "created"))
    returncode = runtime.get("returncode")
    if status == "running" and not pid_is_alive(int(pid) if isinstance(pid, int) else None):
        runtime["status"] = "finished"
        if returncode is None:
            runtime["status"] = "unknown-finished"
    return runtime


def latest_run_dir(config_path: str | None = None) -> Path:
    base = cli_runs_dir(config_path)
    candidates = [path for path in base.iterdir() if path.is_dir() and (path / "meta.json").exists()]
    if not candidates:
        raise SystemExit("Нет сохранённых запусков CLI")
    return max(candidates, key=lambda path: path.stat().st_mtime)


def resolve_run_dir(value: str | None, config_path: str | None = None) -> Path:
    if not value or value == "latest":
        return latest_run_dir(config_path)
    path = Path(value)
    if path.is_dir():
        return path
    candidate = cli_runs_dir(config_path) / value
    if candidate.is_dir():
        return candidate
    raise SystemExit(f"Не найден запуск: {value}")


def default_report_path(mode: str, run_id: str, config_path: str | None = None) -> Path:
    config = load_runtime_config(config_path)
    dirs = ensure_runtime_dirs(config)
    suffix = "json"
    return dirs["reports_dir"] / f"cli_{safe_mode_name(mode)}_{run_id}.{suffix}"


def build_command(args: argparse.Namespace, run_id: str) -> tuple[list[str], Path | None, dict[str, str]]:
    output_path = Path(args.output) if args.output else default_report_path(args.mode, run_id, args.config)
    base_env = {
        "PYTHONUNBUFFERED": "1",
    }

    if args.mode in {"live-shared", "namespace-demo", "curated-external"}:
        base_env["PROTO_LIVE_DEBUG_PROGRESS"] = "1"

    if args.mode == "live-shared":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_live_shared_comparison.py"),
            "--incluster-runtime",
            "--namespace",
            args.namespace,
            "--capture-scope",
            args.capture_scope,
            "--macro-runtime-mode",
            args.macro_runtime_mode,
            "--local-model-type",
            "syscall2vec_1dcnn_deepsvdd",
            "--local-runtime-mode",
            "local",
            "--detection-window",
            str(args.detection_window),
            "--output",
            str(output_path),
        ]
        for value in args.scenario_id:
            command.extend(["--scenario-id", value])
        for value in args.benchmark_block:
            command.extend(["--benchmark-block", value])
    elif args.mode == "namespace-demo":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_namespace_wide_demo.py"),
            "--namespace",
            args.namespace,
            "--macro-runtime-mode",
            "macro-context-only",
            "--detection-window",
            str(args.detection_window),
            "--output",
            str(output_path),
        ]
    elif args.mode == "atomic":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_atomic_red_validation.py"),
            "--incluster-runtime",
            "--namespace",
            args.atomic_namespace,
            "--capture-scope",
            args.capture_scope,
            "--macro-runtime-mode",
            args.macro_runtime_mode,
            "--local-model-type",
            "syscall2vec_1dcnn_deepsvdd",
            "--local-runtime-mode",
            "local",
            "--detection-window",
            str(args.detection_window),
            "--output",
            str(output_path),
        ]
        for value in args.atomic_block:
            command.extend(["--block", value])
        if args.test_id:
            command.extend(["--test-id", args.test_id])
    elif args.mode == "curated-external":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_curated_external_validation.py"),
            "--capture-scope",
            args.capture_scope,
            "--macro-runtime-mode",
            args.macro_runtime_mode if args.macro_runtime_mode != "macro-graph-fusion" else "macro-context-only",
            "--detection-window",
            str(args.detection_window),
            "--output",
            str(output_path),
        ]
        for value in args.curated_block:
            command.extend(["--blocks", value])
    elif args.mode == "overhead-idle":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_overhead_benchmark.py"),
            "--runtime-namespace",
            args.runtime_namespace,
            "--workload-namespace",
            args.namespace,
            "--workload-mode",
            "idle",
            "--capture-scope",
            args.capture_scope,
            "--duration",
            str(args.duration),
            "--sample-interval",
            str(args.sample_interval),
            "--output",
            str(output_path),
        ]
    elif args.mode == "overhead-namespace-demo":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_overhead_benchmark.py"),
            "--runtime-namespace",
            args.runtime_namespace,
            "--workload-namespace",
            args.namespace,
            "--workload-mode",
            "namespace-wide-demo",
            "--capture-scope",
            "namespace-wide",
            "--duration",
            str(args.duration),
            "--sample-interval",
            str(args.sample_interval),
            "--output",
            str(output_path),
        ]
    elif args.mode == "overhead-shared-macro":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_overhead_benchmark.py"),
            "--runtime-namespace",
            args.runtime_namespace,
            "--workload-namespace",
            args.namespace,
            "--workload-mode",
            "shared-macro-value",
            "--capture-scope",
            args.capture_scope,
            "--duration",
            str(args.duration),
            "--sample-interval",
            str(args.sample_interval),
            "--output",
            str(output_path),
        ]
    elif args.mode == "drift":
        command = [
            sys.executable,
            str(ROOT_DIR / "prototype" / "scripts" / "run_drift_adaptation_validation.py"),
            "--runtime-namespace",
            args.runtime_namespace,
            "--workload-namespace",
            args.namespace,
            "--output",
            str(output_path),
        ]
    else:
        raise SystemExit(f"Неподдерживаемый режим: {args.mode}")

    if args.config:
        command.extend(["--config", str(Path(args.config))])
    return command, output_path, base_env


def summarize_detection_report(report: dict[str, Any]) -> list[str]:
    metrics = report.get("metrics", {})
    dual = metrics.get("dual_path_detection", {})
    mode = str(report.get("macro_runtime_mode", ""))
    lines = [f"macro={mode}"]
    if isinstance(dual, dict) and dual:
        lines.append(
            "dual_path_detection: "
            f"tp={dual.get('tp', 0)} fp={dual.get('fp', 0)} tn={dual.get('tn', 0)} fn={dual.get('fn', 0)} "
            f"precision={dual.get('precision', 0)} recall={dual.get('recall', 0)} fpr={dual.get('fpr', 0)}"
        )
    records = report.get("records", [])
    if isinstance(records, list) and records:
        suspicious = sum(1 for item in records if str(item.get("label", "")) == "suspicious")
        benign = sum(1 for item in records if str(item.get("label", "")) == "benign")
        valid = sum(1 for item in records if bool(item.get("scenario_valid", True)))
        lines.append(f"records={len(records)} suspicious={suspicious} benign={benign} valid={valid}")
    return lines


def summarize_overhead_report(report: dict[str, Any]) -> list[str]:
    runtime = report.get("runtime_pods", {})
    total = runtime.get("runtime_total", {}) if isinstance(runtime, dict) else {}
    cpu = total.get("cpu_mcores", {}) if isinstance(total, dict) else {}
    mem = total.get("memory_mib", {}) if isinstance(total, dict) else {}
    return [
        f"workload_mode={report.get('workload_mode')} sample_count={report.get('sample_count')} duration_s={report.get('duration_s')}",
        (
            "runtime_total: "
            f"cpu_mean={cpu.get('mean', 0)}m cpu_max={cpu.get('max', 0)}m "
            f"mem_mean={mem.get('mean', 0)}Mi mem_max={mem.get('max', 0)}Mi"
        ),
        f"workload_returncode={report.get('workload_returncode')} terminated_by_harness={report.get('workload_terminated_by_harness')}",
    ]


def summarize_drift_report(report: dict[str, Any]) -> list[str]:
    return [
        f"status_keys={', '.join(sorted(report.keys())[:8])}",
        f"duration_s={report.get('duration_s', 'n/a')}",
    ]


def summarize_report(path: Path | None, mode: str) -> list[str]:
    if path is None or not path.exists():
        return ["Отчёт ещё не сформирован"]
    try:
        report = read_json(path)
    except Exception as exc:  # pragma: no cover
        return [f"Не удалось прочитать отчёт: {exc}"]

    kind = MODE_SPECS.get(mode, {}).get("kind")
    if kind == "detection":
        return summarize_detection_report(report)
    if kind == "overhead":
        return summarize_overhead_report(report)
    if kind == "drift":
        return summarize_drift_report(report)
    return [f"keys={', '.join(sorted(report.keys())[:10])}"]


def format_command(command: list[str]) -> str:
    return " ".join(subprocess.list2cmdline([part]) if " " in part else part for part in command)


def tail_lines(path: Path, max_lines: int = 8) -> list[str]:
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[-max_lines:]


def parse_live_progress(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    started: dict[str, dict[str, Any]] = {}
    completed: list[dict[str, Any]] = []
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        match = LIVE_PROGRESS_RE.search(raw_line)
        if not match:
            continue
        info = match.groupdict()
        phase = str(info.get("phase", "")).strip()
        scenario_id = str(info.get("scenario_id", "")).strip()
        if not scenario_id:
            continue
        parsed = {
            "phase": phase,
            "scenario_id": scenario_id,
            "index": int(info.get("index") or 0),
            "total": int(info.get("total") or 0),
            "label": str(info.get("label") or "").strip(),
            "block": str(info.get("block") or "").strip(),
            "namespace": str(info.get("namespace") or "").strip(),
            "pod": str(info.get("pod") or "").strip(),
            "local_alert": int(info.get("local_alert") or 0),
            "dual_path_detected": int(info.get("dual_path_detected") or 0),
            "dual_path_action": str(info.get("dual_path_action") or "").strip(),
            "scenario_valid": int(info.get("scenario_valid") or 0),
            "local_windows": int(info.get("local_windows") or 0),
            "macro_decisions": int(info.get("macro_decisions") or 0),
            "replay_graphs": int(info.get("replay_graphs") or 0),
        }
        if phase == "start":
            started[scenario_id] = parsed
        elif phase == "done":
            completed.append(parsed)

    if not started and not completed:
        return {}

    total = 0
    if completed:
        total = max(item["total"] for item in completed)
    elif started:
        total = max(item["total"] for item in started.values())

    last_started = max(started.values(), key=lambda item: item["index"]) if started else None
    last_completed = completed[-1] if completed else None
    suspicious_done = sum(1 for item in completed if item.get("label") == "suspicious")
    benign_done = sum(1 for item in completed if item.get("label") == "benign")
    local_alerts = sum(int(item.get("local_alert", 0)) for item in completed)
    dual_detects = sum(int(item.get("dual_path_detected", 0)) for item in completed)
    invalid = sum(1 for item in completed if int(item.get("scenario_valid", 0)) == 0)

    return {
        "total": total,
        "completed_count": len(completed),
        "started_count": len(started),
        "suspicious_completed": suspicious_done,
        "benign_completed": benign_done,
        "local_alerts": local_alerts,
        "dual_detects": dual_detects,
        "invalid_completed": invalid,
        "last_started": last_started,
        "last_completed": last_completed,
    }


def summarize_live_progress(path: Path | None, mode: str) -> list[str]:
    if path is None or mode not in {"namespace-demo", "live-shared"}:
        return []
    progress = parse_live_progress(path)
    if not progress:
        return []
    total = int(progress.get("total", 0))
    completed = int(progress.get("completed_count", 0))
    lines = [
        (
            "live_progress: "
            f"completed={completed}/{total or '?'} suspicious={progress.get('suspicious_completed', 0)} "
            f"benign={progress.get('benign_completed', 0)} local_alerts={progress.get('local_alerts', 0)} "
            f"dual_detects={progress.get('dual_detects', 0)} invalid={progress.get('invalid_completed', 0)}"
        )
    ]
    last_completed = progress.get("last_completed")
    if isinstance(last_completed, dict) and last_completed:
        lines.append(
            "last_completed: "
            f"{last_completed.get('scenario_id')} action={last_completed.get('dual_path_action') or 'ALLOW'} "
            f"local_alert={last_completed.get('local_alert', 0)} "
            f"macro_decisions={last_completed.get('macro_decisions', 0)} "
            f"replay_graphs={last_completed.get('replay_graphs', 0)}"
        )
    last_started = progress.get("last_started")
    if isinstance(last_started, dict) and last_started and completed < total:
        lines.append(
            "current_scenario: "
            f"{last_started.get('scenario_id')} index={last_started.get('index')}/{last_started.get('total')} "
            f"label={last_started.get('label') or 'n/a'} block={last_started.get('block') or 'n/a'}"
        )
    return lines


def compact_live_progress(path: Path | None, mode: str) -> str | None:
    if path is None or mode not in {"namespace-demo", "live-shared"}:
        return None
    progress = parse_live_progress(path)
    if not progress:
        return None
    total = int(progress.get("total", 0))
    completed = int(progress.get("completed_count", 0))
    current = progress.get("last_started") if completed < total else None
    current_id = ""
    if isinstance(current, dict) and current:
        current_id = str(current.get("scenario_id", "")).strip()
    current_short = current_id[:32] if current_id else "-"
    return (
        f"LIVE | done {completed}/{total or '?'} | susp {progress.get('suspicious_completed', 0)} "
        f"| benign {progress.get('benign_completed', 0)} | local {progress.get('local_alerts', 0)} "
        f"| macro {progress.get('dual_detects', 0)} | invalid {progress.get('invalid_completed', 0)} "
        f"| current {current_short}"
    )


def compact_report_summary(path: Path | None, mode: str) -> str | None:
    if path is None or not path.exists():
        return None
    try:
        report = read_json(path)
    except Exception:
        return None

    kind = MODE_SPECS.get(mode, {}).get("kind")
    if kind == "detection":
        dual = report.get("metrics", {}).get("dual_path_detection", {})
        if isinstance(dual, dict) and dual:
            return (
                f"REPORT | tp {dual.get('tp', 0)} fp {dual.get('fp', 0)} tn {dual.get('tn', 0)} fn {dual.get('fn', 0)} "
                f"| precision {dual.get('precision', 0)} | recall {dual.get('recall', 0)} | fpr {dual.get('fpr', 0)}"
            )
        return "REPORT | detection summary unavailable"
    if kind == "overhead":
        runtime = report.get("runtime_pods", {})
        total = runtime.get("runtime_total", {}) if isinstance(runtime, dict) else {}
        cpu = total.get("cpu_mcores", {}) if isinstance(total, dict) else {}
        mem = total.get("memory_mib", {}) if isinstance(total, dict) else {}
        return (
            f"REPORT | mode {report.get('workload_mode')} | samples {report.get('sample_count')} "
            f"| cpu_mean {cpu.get('mean', 0)}m | mem_mean {mem.get('mean', 0)}Mi"
        )
    if kind == "drift":
        return f"REPORT | duration {report.get('duration_s', 'n/a')}"
    return None


def compact_status_line(meta: dict[str, Any]) -> str:
    return (
        f"STATUS | run {meta.get('run_id')} | mode {meta.get('mode')} | state {meta.get('status')} "
        f"| pid {meta.get('pid') if meta.get('pid') is not None else '-'}"
    )


def child_run(run_dir: Path, follow: bool = False) -> int:
    meta = load_metadata(run_dir)
    log_path = Path(meta["log_path"])
    output_path = Path(meta["output_path"]) if meta.get("output_path") else None
    env = os.environ.copy()
    env.update(meta.get("env", {}))
    command = [str(part) for part in meta.get("command", [])]

    proc = subprocess.Popen(
        command,
        cwd=ROOT_DIR,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    )
    meta["pid"] = proc.pid
    meta["status"] = "running"
    meta["started_at"] = meta.get("started_at") or now_iso()
    save_metadata(run_dir, meta)

    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as log_handle:
        if proc.stdout is not None:
            for line in proc.stdout:
                log_handle.write(line)
                log_handle.flush()
                if follow:
                    print(line, end="")

    returncode = proc.wait()
    meta = load_metadata(run_dir)
    if str(meta.get("status")) == "stopped":
        if meta.get("returncode") is None:
            meta["returncode"] = returncode
        meta["finished_at"] = meta.get("finished_at") or now_iso()
        save_metadata(run_dir, meta)
        if follow:
            print("")
            print(f"[prototype-cli] run_id={meta['run_id']} status={meta['status']} returncode={meta.get('returncode')}")
            for line in summarize_report(output_path, str(meta["mode"])):
                print(f"[prototype-cli] {line}")
        return returncode
    meta["returncode"] = returncode
    meta["finished_at"] = now_iso()
    meta["status"] = "completed" if returncode == 0 else "failed"
    save_metadata(run_dir, meta)

    if follow:
        print("")
        print(f"[prototype-cli] run_id={meta['run_id']} status={meta['status']} returncode={returncode}")
        for line in summarize_report(output_path, str(meta["mode"])):
            print(f"[prototype-cli] {line}")
    return returncode


def launch_background(run_dir: Path) -> int:
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "_child-run",
        "--run-dir",
        str(run_dir),
    ]
    proc = subprocess.Popen(
        command,
        cwd=ROOT_DIR,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    meta = load_metadata(run_dir)
    meta["launcher_pid"] = proc.pid
    meta["status"] = "starting"
    save_metadata(run_dir, meta)
    return proc.pid


def print_run_summary(meta: dict[str, Any], include_report: bool = True) -> None:
    log_path = Path(str(meta.get("log_path", "")))
    output_path = Path(str(meta["output_path"])) if meta.get("output_path") else None
    pid = meta.get("pid")
    print(f"run_id: {meta.get('run_id')}")
    print(f"mode: {meta.get('mode')}")
    print(f"status: {meta.get('status')}")
    print(f"pid: {pid if pid is not None else 'n/a'}")
    print(f"started_at: {meta.get('started_at', 'n/a')}")
    print(f"finished_at: {meta.get('finished_at', 'n/a')}")
    print(f"log: {log_path}")
    print(f"output: {output_path if output_path else 'n/a'}")
    for line in summarize_live_progress(log_path, str(meta.get("mode", ""))):
        print(f"progress: {line}")
    if include_report:
        for line in summarize_report(output_path, str(meta.get("mode", ""))):
            print(f"summary: {line}")
    last = tail_lines(log_path, max_lines=5)
    if last:
        print("log_tail:")
        for line in last:
            print(f"  {line}")


def stop_run(meta: dict[str, Any], grace_s: float) -> tuple[dict[str, Any], bool]:
    updated = dict(meta)
    pid_value = updated.get("pid")
    if not isinstance(pid_value, int) or pid_value <= 0:
        updated["status"] = "stopped"
        updated["finished_at"] = updated.get("finished_at") or now_iso()
        updated["stop_reason"] = "pid_missing"
        return updated, False

    pid = int(pid_value)
    if not pid_is_alive(pid):
        updated["status"] = "stopped"
        updated["finished_at"] = updated.get("finished_at") or now_iso()
        updated["stop_reason"] = "already_not_running"
        return updated, False

    sent = terminate_process_group(pid, signal.SIGTERM)
    if not sent:
        sent = terminate_pid(pid, signal.SIGTERM)

    deadline = time.time() + max(0.5, grace_s)
    while time.time() < deadline:
        if not pid_is_alive(pid):
            updated["status"] = "stopped"
            updated["finished_at"] = now_iso()
            updated["returncode"] = updated.get("returncode", -15)
            updated["stop_reason"] = "terminated"
            return updated, sent
        time.sleep(0.2)

    killed = terminate_process_group(pid, signal.SIGKILL)
    if not killed:
        killed = terminate_pid(pid, signal.SIGKILL)

    deadline = time.time() + 3.0
    while time.time() < deadline:
        if not pid_is_alive(pid):
            break
        time.sleep(0.2)

    updated["status"] = "stopped"
    updated["finished_at"] = now_iso()
    updated["returncode"] = updated.get("returncode", -9)
    updated["stop_reason"] = "killed" if killed else "kill_failed"
    return updated, sent or killed


def command_modes(_: argparse.Namespace) -> int:
    for mode, spec in MODE_SPECS.items():
        print(f"{mode}: {spec['description']}")
    return 0


def command_run(args: argparse.Namespace) -> int:
    run_id = args.run_id or build_run_id(args.mode)
    run_dir = cli_runs_dir(args.config) / run_id
    if run_dir.exists():
        raise SystemExit(f"Каталог запуска уже существует: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    command, output_path, env = build_command(args, run_id)
    meta = {
        "run_id": run_id,
        "mode": args.mode,
        "status": "created",
        "created_at": now_iso(),
        "started_at": None,
        "finished_at": None,
        "pid": None,
        "returncode": None,
        "command": command,
        "env": env,
        "log_path": str(run_dir / "run.log"),
        "output_path": str(output_path) if output_path is not None else None,
    }
    save_metadata(run_dir, meta)

    print(f"run_id={run_id}")
    print(f"mode={args.mode}")
    print(f"log={run_dir / 'run.log'}")
    if output_path is not None:
        print(f"output={output_path}")
    print(f"command={format_command(command)}")

    if args.background:
        pid = launch_background(run_dir)
        print(f"background_launcher_pid={pid}")
        print(f"Для просмотра: python prototype/scripts/prototype_cli.py watch --run {run_id}")
        return 0
    return child_run(run_dir, follow=True)


def command_child_run(args: argparse.Namespace) -> int:
    return child_run(Path(args.run_dir), follow=False)


def command_status(args: argparse.Namespace) -> int:
    run_dir = resolve_run_dir(args.run, args.config)
    meta = refresh_runtime_status(load_metadata(run_dir))
    print_run_summary(meta, include_report=True)
    return 0


def command_watch(args: argparse.Namespace) -> int:
    run_dir = resolve_run_dir(args.run, args.config)
    meta = load_metadata(run_dir)
    log_path = Path(meta["log_path"])
    output_path = Path(meta["output_path"]) if meta.get("output_path") else None
    print(f"watching run_id={meta['run_id']} mode={meta['mode']}")
    print(f"log={log_path}")
    cursor = 0
    last_heartbeat = 0.0
    while True:
        meta = refresh_runtime_status(load_metadata(run_dir))
        if log_path.exists():
            with log_path.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(cursor)
                chunk = handle.read()
                cursor = handle.tell()
            if chunk:
                print(chunk, end="")
        now_ts = time.time()
        if now_ts - last_heartbeat >= args.heartbeat_s:
            print("", flush=True)
            if args.view == "compact":
                print(f"[prototype-cli] {compact_status_line(meta)}", flush=True)
                live_line = compact_live_progress(log_path, str(meta.get("mode", "")))
                if live_line:
                    print(f"[prototype-cli] {live_line}", flush=True)
                report_line = compact_report_summary(output_path, str(meta.get("mode", "")))
                if report_line:
                    print(f"[prototype-cli] {report_line}", flush=True)
                elif not live_line:
                    for line in summarize_report(output_path, str(meta.get("mode", ""))):
                        print(f"[prototype-cli] {line}", flush=True)
            else:
                print(
                    f"[prototype-cli] status={meta.get('status')} pid={meta.get('pid')} "
                    f"started_at={meta.get('started_at')}",
                    flush=True,
                )
                for line in summarize_live_progress(log_path, str(meta.get("mode", ""))):
                    print(f"[prototype-cli] {line}", flush=True)
                for line in summarize_report(output_path, str(meta.get("mode", ""))):
                    print(f"[prototype-cli] {line}", flush=True)
            last_heartbeat = now_ts
        if str(meta.get("status")) in {"completed", "failed", "unknown-finished", "stopped"}:
            print("")
            print(f"[prototype-cli] finished status={meta.get('status')} returncode={meta.get('returncode')}")
            for line in summarize_report(output_path, str(meta.get("mode", ""))):
                print(f"[prototype-cli] {line}")
            if meta.get("status") == "stopped":
                return 0
            return 0 if meta.get("returncode") in {0, None} else int(meta["returncode"])
        time.sleep(args.poll_interval_s)


def command_list_runs(args: argparse.Namespace) -> int:
    base = cli_runs_dir(args.config)
    rows: list[dict[str, Any]] = []
    for run_dir in sorted(base.iterdir(), key=lambda item: item.stat().st_mtime, reverse=True):
        meta_path = run_dir / "meta.json"
        if not meta_path.exists():
            continue
        meta = refresh_runtime_status(read_json(meta_path))
        rows.append(meta)
    if not rows:
        print("Нет сохранённых запусков")
        return 0
    for item in rows[: args.limit]:
        print(
            f"{item.get('run_id')} | mode={item.get('mode')} | status={item.get('status')} "
            f"| started_at={item.get('started_at')} | output={item.get('output_path')}"
        )
    return 0


def command_stop(args: argparse.Namespace) -> int:
    run_dir = resolve_run_dir(args.run, args.config)
    meta = load_metadata(run_dir)
    stopped_meta, changed = stop_run(meta, grace_s=args.grace_s)
    save_metadata(run_dir, stopped_meta)
    print(f"run_id: {stopped_meta.get('run_id')}")
    print(f"status: {stopped_meta.get('status')}")
    print(f"stop_reason: {stopped_meta.get('stop_reason')}")
    print(f"signal_sent: {changed}")
    print(f"pid: {stopped_meta.get('pid')}")
    print(f"finished_at: {stopped_meta.get('finished_at')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Управляющий CLI для запуска и мониторинга актуальных режимов прототипа"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    modes_parser = subparsers.add_parser("modes", help="Показать доступные режимы")
    modes_parser.set_defaults(func=command_modes)

    run_parser = subparsers.add_parser("run", help="Запустить один из поддерживаемых режимов")
    run_parser.add_argument("--mode", required=True, choices=sorted(MODE_SPECS.keys()))
    run_parser.add_argument("--config", default=None)
    run_parser.add_argument("--run-id", default=None)
    run_parser.add_argument("--output", default=None)
    run_parser.add_argument("--background", action="store_true")
    run_parser.add_argument("--namespace", default="google-boutique")
    run_parser.add_argument("--atomic-namespace", default="atomic-red")
    run_parser.add_argument("--runtime-namespace", default="prototype-runtime")
    run_parser.add_argument("--macro-runtime-mode", default="macro-context-only")
    run_parser.add_argument("--capture-scope", choices=["scenario-only", "namespace-wide"], default="scenario-only")
    run_parser.add_argument("--detection-window", type=float, default=15.0)
    run_parser.add_argument("--duration", type=float, default=60.0)
    run_parser.add_argument("--sample-interval", type=float, default=3.0)
    run_parser.add_argument("--scenario-id", action="append", default=[])
    run_parser.add_argument("--benchmark-block", action="append", default=[])
    run_parser.add_argument("--atomic-block", action="append", default=[])
    run_parser.add_argument("--curated-block", action="append", default=[])
    run_parser.add_argument("--test-id", default=None)
    run_parser.set_defaults(func=command_run)

    status_parser = subparsers.add_parser("status", help="Показать состояние сохранённого запуска")
    status_parser.add_argument("--run", default="latest")
    status_parser.add_argument("--config", default=None)
    status_parser.set_defaults(func=command_status)

    watch_parser = subparsers.add_parser("watch", help="Наблюдать за логом и состоянием запуска")
    watch_parser.add_argument("--run", default="latest")
    watch_parser.add_argument("--config", default=None)
    watch_parser.add_argument("--poll-interval-s", type=float, default=1.0)
    watch_parser.add_argument("--heartbeat-s", type=float, default=5.0)
    watch_parser.add_argument("--view", choices=["compact", "verbose"], default="compact")
    watch_parser.set_defaults(func=command_watch)

    list_parser = subparsers.add_parser("list-runs", help="Показать последние сохранённые запуски")
    list_parser.add_argument("--config", default=None)
    list_parser.add_argument("--limit", type=int, default=20)
    list_parser.set_defaults(func=command_list_runs)

    stop_parser = subparsers.add_parser("stop", help="Остановить активный запуск")
    stop_parser.add_argument("--run", default="latest")
    stop_parser.add_argument("--config", default=None)
    stop_parser.add_argument("--grace-s", type=float, default=5.0)
    stop_parser.set_defaults(func=command_stop)

    child_parser = subparsers.add_parser("_child-run")
    child_parser.add_argument("--run-dir", required=True)
    child_parser.set_defaults(func=command_child_run)

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
