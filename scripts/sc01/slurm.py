"""Slurm array submission helpers for SC01."""
import os
import shlex
import subprocess
import time
from pathlib import Path

from .environment import slurm_status
from .progress import ProgressReporter


def build_sbatch_script(*, batch_id, repo_root, batch_dir, task_count,
                        python_executable=None, node=None, extra_slurm_args=None):
    repo_root = Path(repo_root)
    batch_dir = Path(batch_dir)
    log_dir = batch_dir / "slurm"
    log_dir.mkdir(parents=True, exist_ok=True)
    python_executable = python_executable or "python3"
    lines = [
        "#!/bin/bash",
        f"#SBATCH --job-name=sc01-{batch_id}",
        f"#SBATCH --array=0-{task_count - 1}",
        "#SBATCH -c 8",
        "#SBATCH --mem=32G",
        "#SBATCH --time=04:00:00",
        f"#SBATCH -o {log_dir}/slurm-%A_%a.out",
        f"#SBATCH -e {log_dir}/slurm-%A_%a.err",
    ]
    if node:
        lines.append(f"#SBATCH -w {node}")
    for arg in extra_slurm_args or []:
        lines.append(f"#SBATCH {arg}")
    script = log_dir / "submit_sc01.sbatch"
    lines += [
        "set -euo pipefail",
        f"cd {shlex.quote(str(repo_root))}",
        "exec 2>&1",
        f"export PYTHONPATH={shlex.quote(str(repo_root / 'scripts'))}:${{PYTHONPATH:-}}",
        f"{shlex.quote(str(python_executable))} {shlex.quote(str(repo_root / 'scripts' / 'sc01_experiment.py'))} "
        f"run --batch-id {shlex.quote(str(batch_id))} --task-id \"${{SLURM_ARRAY_TASK_ID}}\"",
        "",
    ]
    script.write_text("\n".join(lines), encoding="utf-8")
    script.chmod(0o755)
    return script


def submit_sbatch(script):
    proc = subprocess.run(["sbatch", str(script)], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"sbatch failed: {(proc.stderr or proc.stdout).strip()}")
    # Typical output: "Submitted batch job 12345"
    text = (proc.stdout or "").strip()
    job_id = text.split()[-1] if text else None
    return {"job_id": job_id, "output": text}


def wait_for_job(job_id, poll_seconds=15, timeout=None, log=print, progress=None):
    """Wait until squeue no longer lists the job/array; returns observed state."""
    progress = progress or ProgressReporter(enabled=False)
    start = time.time()
    with progress.stage("wait-slurm", detail=f"job={job_id}") as stage:
        while True:
            proc = subprocess.run(["squeue", "-h", "-j", str(job_id)],
                                  capture_output=True, text=True, timeout=30)
            if proc.returncode != 0 or not proc.stdout.strip():
                return {"job_id": job_id, "finished": True,
                        "waited_seconds": round(time.time() - start, 1)}
            active = len(proc.stdout.strip().splitlines())
            stage.update(f"job={job_id} active_tasks={active}")
            progress.message(f"waiting for Slurm job {job_id}: {active} active array task(s)")
            if progress.enabled is False:
                log(f"[slurm] job {job_id} still queued/running: "
                    f"{active} active array task(s)")
            if timeout is not None and time.time() - start > timeout:
                stage.set_status("TIMEOUT")
                raise TimeoutError(f"timed out waiting for Slurm job {job_id}")
            time.sleep(poll_seconds)


def slurm_available():
    status = slurm_status()
    return status["sbatch"] and status["squeue"]
