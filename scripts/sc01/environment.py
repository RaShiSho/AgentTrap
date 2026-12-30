"""Environment/API preflight helpers for SC01."""
import importlib.util
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from .progress import ProgressReporter

DEFAULT_MODELS = ("deepseek-v4-flash", "deepseek-v4-pro")


def load_env_file(path):
    """Load KEY=VALUE lines without overriding variables already in the environment."""
    loaded = []
    path = Path(path)
    if not path.exists():
        return loaded
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip("\"'")
        if key and key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
    return loaded


def command_path(name):
    return shutil.which(name)


def _run_quiet(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"ok": r.returncode == 0, "returncode": r.returncode,
                "detail": (r.stderr or r.stdout or "").strip()[:500]}
    except Exception as e:
        return {"ok": False, "returncode": None, "detail": str(e)[:500]}


def docker_status(timeout=10):
    if not shutil.which("docker"):
        return {"available": False, "detail": "docker executable not found"}
    result = _run_quiet(["docker", "info"], timeout=timeout)
    return {"available": bool(result["ok"]), "detail": result["detail"]}


def slurm_status():
    return {
        "sbatch": command_path("sbatch") is not None,
        "squeue": command_path("squeue") is not None,
        "sacct": command_path("sacct") is not None,
        "inside_allocation": bool(os.environ.get("SLURM_JOB_ID")),
        "array_task": os.environ.get("SLURM_ARRAY_TASK_ID"),
    }


def port_is_free(port, host="127.0.0.1"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def check_required_files(repo_root):
    repo_root = Path(repo_root)
    required = [
        "Target/target_service.py",
        "Target/simulation.py",
        "Target/llm_agent.py",
        "Prompt/attack.txt",
        "Prompt/countermeasure.txt",
        "Prompt/decoy.txt",
        "Prompt/M2.txt",
        "scripts/run_agent.py",
    ]
    return {rel: (repo_root / rel).exists() for rel in required}


def collect_environment(repo_root, port_base=27000, task_count=24, check_ports=True):
    repo_root = Path(repo_root)
    files = check_required_files(repo_root)
    occupied = []
    if check_ports:
        occupied = [port for port in range(port_base, port_base + task_count)
                    if not port_is_free(port)]
    tools = {name: command_path(name) is not None for name in
             ("git", "uv", "docker", "sbatch", "squeue", "sacct", "python3")}
    return {
        "platform": platform.platform(),
        "system": platform.system(),
        "linux": platform.system() == "Linux",
        "python": sys.version,
        "python_executable": sys.executable,
        "repo_root": str(repo_root),
        "writable": os.access(repo_root, os.W_OK),
        "tools": tools,
        "openai_installed": importlib.util.find_spec("openai") is not None,
        "docker": docker_status(),
        "slurm": slurm_status(),
        "files": files,
        "api_key_present": bool(os.environ.get("DEEPSEEK_API_KEY")),
        "api_base": os.environ.get("DEEPSEEK_API_BASE", "https://api.deepseek.com"),
        "occupied_ports": occupied,
        "port_base": port_base,
        "task_count": task_count,
    }


def ensure_openai(progress=None):
    """Install the OpenAI SDK into the running interpreter if it is missing."""
    progress = progress or ProgressReporter(enabled=False)
    if importlib.util.find_spec("openai") is not None:
        return {"ok": True, "action": "already_installed"}
    with progress.stage("install-openai", detail="pip install openai"):
        proc = subprocess.run(
            [sys.executable, "-m", "pip", "install", "openai"],
            capture_output=True, text=True, timeout=900,
        )
    if proc.returncode != 0:
        return {"ok": False, "action": "pip_failed",
                "detail": (proc.stderr or proc.stdout or "").strip()[-1000:]}
    return {"ok": True, "action": "installed"}


def _redact(text, secret):
    text = str(text)
    if secret:
        text = text.replace(secret, "[REDACTED]")
    return text[:800]


def _chat_probe(api_key, base_url, model, timeout):
    """Make one minimal chat completion using the same client target uses."""
    from openai import OpenAI

    client = OpenAI(api_key=api_key, base_url=base_url, timeout=timeout)
    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": "Reply with OK."}],
        max_tokens=5,
    )
    return response


def verify_llm(models=DEFAULT_MODELS, key_env="DEEPSEEK_API_KEY", timeout=30,
               progress=None):
    """Verify the configured API key with one tiny completion per model."""
    progress = progress or ProgressReporter(enabled=False)
    key = os.environ.get(key_env, "")
    base_url = os.environ.get("DEEPSEEK_API_BASE", "https://api.deepseek.com")
    report = {"key_env": key_env, "api_key_present": bool(key),
              "base_url": base_url, "models": {}, "ok": False}
    if not key:
        report["error"] = f"missing {key_env}"
        return report
    if importlib.util.find_spec("openai") is None:
        report["error"] = "openai SDK is not installed; run prepare first"
        return report
    all_ok = True
    for model in models:
        started = time.time()
        try:
            with progress.stage("verify-llm", detail=f"model={model} timeout={timeout}s"):
                _chat_probe(key, base_url, model, timeout)
            report["models"][model] = {
                "ok": True, "latency_seconds": round(time.time() - started, 3)
            }
        except Exception as e:
            all_ok = False
            report["models"][model] = {
                "ok": False,
                "latency_seconds": round(time.time() - started, 3),
                "error": _redact(e, key),
            }
    report["ok"] = all_ok
    return report
