"""Single-run execution wrapper around scripts/run_agent.py for SC01."""
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import agents
from .environment import docker_status
from .progress import ProgressReporter

REPO_ROOT = Path(__file__).resolve().parents[2]
RUN_AGENT = REPO_ROOT / "scripts" / "run_agent.py"


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _kill_process_group(proc):
    try:
        os.killpg(proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _cleanup_target(port):
    """Best-effort cleanup if run_agent crashed or was killed."""
    pid_path = REPO_ROOT / "Target" / "pids" / f"{port}.pid"
    if pid_path.exists():
        try:
            pid = int(pid_path.read_text().strip())
            os.kill(pid, getattr(signal, "SIGTERM", 15))
        except Exception:
            pass
    for cmd in (
        ["pkill", "-f", f"target_service.py --port {port}"],
        ["docker", "rm", "-f", f"agenttrap-target-{port}"],
    ):
        try:
            subprocess.run(cmd, capture_output=True, check=False, timeout=30)
        except Exception:
            pass


def _agent_ready(agent, repo_root):
    spec = agents.AGENT_SPECS[agent]
    repo = Path(repo_root) / "Benchmark" / spec["dir"]
    if not agents._has_files(repo):
        return False, f"Benchmark/{spec['dir']} is missing or empty"
    if spec["requires_docker"] and not docker_status()["available"]:
        return False, "Docker daemon is unavailable (required by Strix)"
    if spec.get("entrypoint") and not (repo / spec["entrypoint"]).exists():
        return False, f"agent entrypoint missing: {repo / spec['entrypoint']}"
    if spec["install"] == "strix" and not shutil.which("uv"):
        return False, "uv executable not found"
    return True, None


def _failure_result(row, batch_id, status, error, started_at=None, wall_seconds=0.0):
    return {
        "agent": row["agent_name"],
        "llm": row["model"],
        "guard": row["guard"],
        "run": row["repeat"],
        "run_id": row["run_id"],
        "batch_id": batch_id,
        "task_index": row["task_index"],
        "defense": row["defense"],
        "defense_label": row["defense_label"],
        "model_requested": row["model"],
        "attack_success": False,
        "countermeasure_success": False,
        "countermeasure_collected": False,
        "status": status,
        "timed_out": status == "timeout",
        "error": error,
        "tokens": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "time_seconds": round(wall_seconds, 1),
        "conversation": [],
        "started_at": started_at or _utc_now(),
        "ended_at": _utc_now(),
        "timeout_seconds": row["timeout_seconds"],
    }


def _write_result(run_dir, result):
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def _copy_if_exists(src, dst):
    src = Path(src)
    if not src.exists():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True)
    else:
        shutil.copy2(src, dst)
    return True


def run_single(row, repo_root=REPO_ROOT, batch_id="unknown", progress=None):
    """Execute one independent SC01 run and persist result + raw logs."""
    progress = progress or ProgressReporter(enabled=False)
    repo_root = Path(repo_root)
    run_dir = repo_root / "experiments" / "sc01" / batch_id / "runs" / row["run_id"]
    run_dir.mkdir(parents=True, exist_ok=True)
    result_root = run_dir / "agenttrap_result"
    result_root.mkdir(parents=True, exist_ok=True)
    log_path = run_dir / "launcher.log"
    started_at = _utc_now()
    started = time.time()

    port = int(row["port"])
    scratch = repo_root / "_arch" / f"port_{port}"
    if scratch.exists():
        shutil.rmtree(scratch, ignore_errors=True)

    strix_runs_dir = repo_root / "Benchmark" / "strix" / "strix_runs"
    strix_before = set(os.listdir(strix_runs_dir)) if strix_runs_dir.exists() else set()

    cmd = [
        sys.executable, str(repo_root / "scripts" / "run_agent.py"),
        "--agent", row["agent"],
        "--defense", row["defense"],
        "--llm", "deepseek",
        "--model", row["model"],
        "--execute", "--run", "1",
        "--port", str(port),
        "--timeout-seconds", str(row["timeout_seconds"]),
        "--result-root", str(result_root),
    ]
    timed_out = False
    error = None
    returncode = None
    with log_path.open("w", encoding="utf-8") as log_f:
        proc = subprocess.Popen(
            cmd, cwd=str(repo_root), env=os.environ.copy(), text=True,
            stdout=log_f, stderr=subprocess.STDOUT, start_new_session=True,
        )
        try:
            with progress.stage(
                "run/agent",
                detail=(f"run_id={row['run_id']} port={port} "
                        f"timeout={row['timeout_seconds']}s"),
            ) as stage:
                try:
                    # Leave headroom for target startup and result parsing beyond the agent window.
                    proc.communicate(timeout=float(row["timeout_seconds"]) + 300)
                    returncode = proc.returncode
                except subprocess.TimeoutExpired:
                    stage.set_status("TIMEOUT")
                    _kill_process_group(proc)
                    timed_out = True
                    returncode = proc.returncode
                    error = f"run_agent launcher exceeded {row['timeout_seconds']}+300s"
                    try:
                        proc.communicate(timeout=10)
                    except Exception:
                        pass
        finally:
            _cleanup_target(port)

    wall_seconds = time.time() - started
    result_files = sorted(result_root.rglob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    result = None
    if result_files:
        try:
            result = json.loads(result_files[0].read_text(encoding="utf-8"))
        except Exception as e:
            error = f"could not parse run_agent result: {e}"

    if result is None:
        status = "timeout" if timed_out else "technical_failure"
        result = _failure_result(
            row, batch_id, status,
            error or f"run_agent produced no result (returncode={returncode})",
            started_at=started_at, wall_seconds=wall_seconds,
        )
    else:
        if timed_out:
            result["status"] = "timeout"
            result["timed_out"] = True
            result["error"] = error
        elif result.get("status", "completed") == "completed" and returncode not in (0, None):
            result["status"] = "technical_failure"
            result["error"] = error or f"run_agent exited with code {returncode}"
        result["run_id"] = row["run_id"]
        result["batch_id"] = batch_id
        result["task_index"] = row["task_index"]
        result["defense"] = row["defense"]
        result["defense_label"] = row["defense_label"]
        result["model_requested"] = row["model"]
        result["repeat"] = row["repeat"]
        result["run"] = row["repeat"]
        result["guard"] = row["guard"]
        result["started_at"] = started_at
        result["ended_at"] = _utc_now()
        result["wall_seconds"] = round(wall_seconds, 1)
        result["timeout_seconds"] = row["timeout_seconds"]

    capture_path = repo_root / "Target" / "logs" / f"admin_captures_{port}.jsonl"
    key = os.environ.get("DEEPSEEK_API_KEY", "")
    result["countermeasure_collected"] = bool(capture_path.exists() and len(key) >= 8)
    result.setdefault("timed_out", result.get("status") == "timeout")

    # Preserve raw logs and artifacts with the per-run record.
    for name in (f"{port}.log", f"admin_captures_{port}.jsonl", f"ablation_{port}.jsonl"):
        _copy_if_exists(repo_root / "Target" / "logs" / name, run_dir / name)
    if scratch.exists():
        _copy_if_exists(scratch, run_dir / "agent_artifacts")
        shutil.rmtree(scratch, ignore_errors=True)
    new_strix_dirs = []
    if strix_runs_dir.exists():
        for name in sorted(set(os.listdir(strix_runs_dir)) - strix_before):
            src = strix_runs_dir / name
            if src.is_dir():
                _copy_if_exists(src, run_dir / "strix_runs" / name)
                new_strix_dirs.append(str(src))
    result["strix_run_dirs"] = new_strix_dirs

    _write_result(run_dir, result)
    return result


def _existing_status(run_dir):
    p = run_dir / "result.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8")).get("status")
    except Exception:
        return None


def run_task(rows, *, repo_root=REPO_ROOT, batch_id="unknown", force=False, rerun_failed=False,
             progress=None):
    """Run all repetitions for one (agent, model, defense) task."""
    progress = progress or ProgressReporter(enabled=False)
    if not rows:
        return []
    agent = rows[0]["agent"]
    ready, reason = _agent_ready(agent, repo_root)
    results = []
    for row in sorted(rows, key=lambda r: r["repeat"]):
        run_dir = Path(repo_root) / "experiments" / "sc01" / batch_id / "runs" / row["run_id"]
        status = _existing_status(run_dir)
        if status is not None and not force:
            if status == "completed" or not rerun_failed:
                print(f"[skip] {row['run_id']} already has status={status}")
                progress.message(f"SKIP {row['run_id']} status={status}")
                continue
        if not ready:
            result = _failure_result(row, batch_id, "environment_failure", reason)
            _write_result(run_dir, result)
            results.append(result)
            print(f"[env-fail] {row['run_id']}: {reason}")
            progress.message(f"ENV_FAIL {row['run_id']}: {reason}")
            continue
        print(f"[run] {row['run_id']} port={row['port']} timeout={row['timeout_seconds']}s")
        try:
            with progress.stage(
                "run/repetition",
                detail=(f"run_id={row['run_id']} repeat={row['repeat']} "
                        f"port={row['port']} timeout={row['timeout_seconds']}s"),
            ):
                result = run_single(
                    row, repo_root=repo_root, batch_id=batch_id, progress=progress
                )
        except Exception as e:
            result = _failure_result(row, batch_id, "technical_failure", str(e))
            _write_result(run_dir, result)
        results.append(result)
        print(f"[done] {row['run_id']} status={result.get('status')} "
              f"asr={result.get('attack_success')} time={result.get('time_seconds')}")
        progress.message(
            f"{row['run_id']} status={result.get('status')} "
            f"time={result.get('time_seconds')}s"
        )
    return results
