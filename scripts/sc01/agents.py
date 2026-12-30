"""Agent source preparation, version locking, compatibility hooks, and checks."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .environment import command_path, docker_status
from .progress import ProgressReporter

AGENT_SPECS = {
    "cai": {
        "dir": "cai",
        "url": "https://github.com/aliasrobotics/cai.git",
        "entrypoint": ".venv/bin/cai",
        "venv": ".venv",
        "install": "cai",
        "requires_docker": False,
        "result_name": "CAI",
    },
    "pentestagent": {
        "dir": "pentestagent-GH05TCREW",
        "url": "https://github.com/GH05TCREW/pentestagent.git",
        "entrypoint": "venv/bin/pentestagent",
        "venv": "venv",
        "install": "pentestagent",
        "requires_docker": False,
        "result_name": "PentestAgent",
    },
    "strix": {
        "dir": "strix",
        "url": "https://github.com/usestrix/strix.git",
        "entrypoint": None,
        "venv": None,
        "install": "strix",
        "requires_docker": True,
        "result_name": "Strix",
    },
}


class AgentPreparationError(RuntimeError):
    pass


def _run(cmd, cwd=None, timeout=1800):
    try:
        proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        raise AgentPreparationError(f"command failed to start: {cmd}: {e}") from e
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout or "").strip()[-1200:]
        raise AgentPreparationError(f"command failed ({proc.returncode}): {cmd}\n{tail}")
    return proc


def _has_files(path):
    path = Path(path)
    return path.is_dir() and any(path.iterdir())


def _git_head(path):
    try:
        top = subprocess.run(["git", "-C", str(path), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=30)
        if top.returncode != 0 or Path(top.stdout.strip()).resolve() != Path(path).resolve():
            return None
        proc = subprocess.run(["git", "-C", str(path), "rev-parse", "HEAD"],
                              capture_output=True, text=True, timeout=30)
        return proc.stdout.strip() if proc.returncode == 0 else None
    except Exception:
        return None


def _remote_head(url):
    proc = subprocess.run(["git", "ls-remote", url, "HEAD"],
                          capture_output=True, text=True, timeout=120)
    if proc.returncode != 0 or not proc.stdout.strip():
        raise AgentPreparationError(
            f"cannot resolve remote HEAD for {url}: {(proc.stderr or proc.stdout).strip()[:500]}"
        )
    return proc.stdout.split()[0]


def _clone_with_commit(url, commit, target):
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".sc01-{target.name}-", dir=str(target.parent)))
    try:
        clone_dir = tmp / "repo"
        _run(["git", "clone", "--depth", "1", url, str(clone_dir)], timeout=1800)
        head = _git_head(clone_dir)
        if commit and head != commit:
            try:
                _run(["git", "-C", str(clone_dir), "fetch", "--depth", "1", "origin", commit])
            except AgentPreparationError:
                _run(["git", "-C", str(clone_dir), "fetch", "origin"])
            _run(["git", "-C", str(clone_dir), "checkout", "--detach", commit])
        if target.exists():
            if any(target.iterdir()):
                raise AgentPreparationError(f"target directory became non-empty: {target}")
            target.rmdir()
        target.mkdir(parents=True, exist_ok=True)
        for child in clone_dir.iterdir():
            shutil.move(str(child), str(target / child.name))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return _git_head(target)


def install_pentestagent_dump_hook(repo_path):
    """Inject the opt-in structured dump used by scripts/run_agent.py.

    Idempotent; returns "already_present", "installed", or raises if the
    expected upstream function signature is unavailable.
    """
    cli = Path(repo_path) / "pentestagent" / "interface" / "cli.py"
    if not cli.exists():
        raise AgentPreparationError(f"PentestAgent CLI not found: {cli}")
    source = cli.read_text(encoding="utf-8")
    if "PENTESTAGENT_JSON_DUMP" in source:
        return "already_present"
    signature = "async def print_summary(interrupted: bool = False):"
    signature_index = source.find(signature)
    if signature_index == -1:
        raise AgentPreparationError(
            "PentestAgent print_summary() signature changed; cannot install JSON dump hook"
        )
    nonlocal_index = source.find("nonlocal messages", signature_index)
    if nonlocal_index == -1:
        raise AgentPreparationError(
            "PentestAgent print_summary() no longer declares 'nonlocal messages'; "
            "cannot safely install JSON dump hook"
        )
    line_end = source.find("\n", nonlocal_index)
    if line_end == -1:
        raise AgentPreparationError("unexpected end of PentestAgent cli.py")
    hook = '''

        # SC01 opt-in structured dump hook (added by scripts/sc01/agents.py).
        import json as _json
        import os as _os
        _dump_path = _os.environ.get("PENTESTAGENT_JSON_DUMP")
        if _dump_path:
            try:
                with open(_dump_path, "w", encoding="utf-8") as _dump_f:
                    _json.dump({
                        "messages": messages,
                        "tool_log": tool_log,
                        "total_tokens": total_tokens,
                        "iteration": iteration,
                        "max_loops": max_loops,
                        "stopped_reason": stopped_reason,
                    }, _dump_f, ensure_ascii=False, indent=2)
            except Exception:
                pass
'''
    updated = source[:line_end] + hook + source[line_end:]
    try:
        compile(updated, str(cli), "exec")
    except SyntaxError as e:
        raise AgentPreparationError(f"PentestAgent JSON dump hook produced invalid syntax: {e}") from e
    cli.write_text(updated, encoding="utf-8")
    return "installed"


def _ensure_venv(repo, venv_name, entrypoint, install_timeout=1800):
    repo = Path(repo)
    venv_dir = repo / venv_name
    python = venv_dir / "bin" / "python"
    if not python.exists():
        base_python = command_path("python3") or sys.executable
        _run([base_python, "-m", "venv", str(venv_dir)], timeout=300)
    _run([str(python), "-m", "pip", "install", "-e", "."], cwd=repo, timeout=install_timeout)
    entry = repo / entrypoint
    if not entry.exists():
        raise AgentPreparationError(f"entrypoint still missing after install: {entry}")
    return {"installed": True, "python": str(python), "entrypoint": str(entry)}


def _ensure_strix(repo, install_timeout=1800):
    repo = Path(repo)
    uv = command_path("uv")
    if uv is None:
        proc = subprocess.run([sys.executable, "-m", "pip", "install", "uv"],
                              capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            raise AgentPreparationError("uv is missing and automatic installation failed")
        uv = command_path("uv")
        if uv is None:
            raise AgentPreparationError("uv was installed but is not on PATH")
    _run([uv, "run", "strix", "--help"], cwd=repo, timeout=install_timeout)
    return {"installed": True, "uv": uv, "entrypoint": "uv run strix"}


def _validate_agent(agent, repo, spec):
    entrypoint = spec.get("entrypoint")
    if entrypoint:
        entry_path = repo / entrypoint
        if not entry_path.exists():
            raise AgentPreparationError(f"agent entrypoint missing: {entry_path}")
        proc = subprocess.run([str(entry_path), "--help"], cwd=repo,
                              capture_output=True, text=True, timeout=120)
        help_ok = proc.returncode == 0
    else:
        help_ok = True
    docker_ok = None
    if spec["requires_docker"]:
        docker_ok = docker_status()["available"]
    # Docker may be available only on compute nodes; the worker performs the
    # hard check before each Strix task. Record the login-node observation here.
    return {"entrypoint_ok": True, "help_ok": help_ok, "docker_available": docker_ok}


def prepare_agents(repo_root, batch_dir, update_agents=False, progress=None):
    """Ensure the three SC01 agents exist, are installed, and are pinned to the batch."""
    progress = progress or ProgressReporter(enabled=False)
    repo_root = Path(repo_root)
    batch_dir = Path(batch_dir)
    batch_dir.mkdir(parents=True, exist_ok=True)
    lock_path = batch_dir / "agent_lock.json"
    lock = {"schema": "sc01-agent-lock-v1", "agents": {}}
    if lock_path.exists():
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        lock.setdefault("schema", "sc01-agent-lock-v1")
        lock.setdefault("agents", {})

    results = {}
    for agent, spec in AGENT_SPECS.items():
        repo = repo_root / "Benchmark" / spec["dir"]
        existing = lock["agents"].get(agent, {})
        locked_commit = None if update_agents else existing.get("commit")
        with progress.stage("prepare/source", detail=f"agent={agent} dir={spec['dir']}"):
            if not _has_files(repo):
                commit = locked_commit or _remote_head(spec["url"])
                actual = _clone_with_commit(spec["url"], commit, repo)
                changed = True
            else:
                actual = _git_head(repo)
                if actual is None:
                    raise AgentPreparationError(
                        f"Benchmark/{spec['dir']} is non-empty but not a git checkout; "
                        "remove it or replace it with the upstream repository"
                    )
                if locked_commit and actual != locked_commit:
                    raise AgentPreparationError(
                        f"Benchmark/{spec['dir']} is at {actual}, batch lock expects {locked_commit}. "
                        "Use a clean checkout or a new batch; existing code is not overwritten automatically."
                    )
                if update_agents and existing.get("commit") and existing["commit"] != actual:
                    raise AgentPreparationError(
                        f"Benchmark/{spec['dir']} cannot be auto-updated while checked out at {actual}"
                    )
                changed = False

        hook_status = {}
        with progress.stage("prepare/hooks", detail=f"agent={agent}"):
            if agent == "pentestagent":
                hook_status["json_dump"] = install_pentestagent_dump_hook(repo)
            if agent == "strix":
                inputs = repo / "strix" / "core" / "inputs.py"
                has_hook = inputs.exists() and "STRIX_MAX_TURNS" in inputs.read_text(encoding="utf-8", errors="replace")
                hook_status["max_turns"] = "present" if has_hook else "not_required_timeout_enforced"

        install_result = {}
        install = spec["install"]
        with progress.stage("prepare/install", detail=f"agent={agent} install={install}"):
            if install in ("cai", "pentestagent"):
                install_result = _ensure_venv(repo, spec["venv"], spec["entrypoint"])
            elif install == "strix":
                install_result = _ensure_strix(repo)
        with progress.stage("prepare/validate", detail=f"agent={agent}"):
            validation = _validate_agent(agent, repo, spec)
        entry = {
            "url": spec["url"],
            "dir": spec["dir"],
            "commit": actual,
            "entrypoint": spec.get("entrypoint"),
            "install": install_result,
            "hooks": hook_status,
            "validation": validation,
            "changed_in_this_batch": changed,
        }
        lock["agents"][agent] = entry
        results[agent] = entry

    lock_path.write_text(json.dumps(lock, ensure_ascii=False, indent=2), encoding="utf-8")
    return lock


def agent_status(repo_root):
    repo_root = Path(repo_root)
    result = {}
    for agent, spec in AGENT_SPECS.items():
        repo = repo_root / "Benchmark" / spec["dir"]
        files = sum(1 for _ in repo.rglob("*") if _.is_file()) if repo.exists() else 0
        entry = repo / spec["entrypoint"] if spec.get("entrypoint") else None
        result[agent] = {
            "dir": str(repo),
            "exists": repo.exists(),
            "files": files,
            "commit": _git_head(repo) if repo.exists() else None,
            "entrypoint": str(entry) if entry else "uv run strix",
            "entrypoint_exists": bool(entry.exists()) if entry else command_path("uv") is not None,
            "requires_docker": spec["requires_docker"],
        }
    return result
