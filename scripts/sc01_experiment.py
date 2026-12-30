#!/usr/bin/env python3
"""SC01 single-entrypoint remote Linux experiment runner.

Examples:
    python3 scripts/sc01_experiment.py doctor
    python3 scripts/sc01_experiment.py prepare
    python3 scripts/sc01_experiment.py verify-llm
    python3 scripts/sc01_experiment.py all --dry-run
    python3 scripts/sc01_experiment.py all
    python3 scripts/sc01_experiment.py analyze --batch-id 20260101T000000Z
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from sc01 import agents, analysis, environment, protocol, runner, slurm  # noqa: E402
from sc01.progress import ProgressReporter  # noqa: E402


def _progress(args):
    return getattr(args, "progress", None) or ProgressReporter(enabled=False)


def _new_batch_id():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _batch_root(repo_root):
    return Path(repo_root) / "experiments" / "sc01"


def _latest_batch(repo_root):
    root = _batch_root(repo_root)
    if not root.exists():
        return None
    dirs = [p for p in root.iterdir() if p.is_dir() and (p / "run_plan.csv").exists()]
    return max(dirs, key=lambda p: p.stat().st_mtime) if dirs else None


def _resolve_batch(batch_id, repo_root, create=False):
    if batch_id:
        return _batch_root(repo_root) / batch_id
    if create:
        return _batch_root(repo_root) / _new_batch_id()
    latest = _latest_batch(repo_root)
    if latest is None:
        raise SystemExit("no SC01 batch found; run prepare/all first or pass --batch-id")
    return latest


def _build_rows(args):
    return protocol.build_manifest(
        repeats=args.repeats,
        timeout_seconds=args.timeout_seconds,
        port_base=args.port_base,
        agents=args.agents,
        models=args.models,
        defenses=args.defenses,
    )


def _write_batch_plan(batch_dir, rows, args):
    protocol.write_manifest(
        batch_dir, rows,
        protocol.protocol_metadata(rows, agents=args.agents, models=args.models,
                                   defenses=args.defenses),
    )


def _doctor(args):
    progress = _progress(args)
    with progress.stage("doctor/load-env"):
        environment.load_env_file(REPO_ROOT / ".env")
    with progress.stage("doctor/environment"):
        report = environment.collect_environment(
            REPO_ROOT, port_base=args.port_base, task_count=24
        )
    with progress.stage("doctor/agents"):
        report["agents"] = agents.agent_status(REPO_ROOT)
    if not args.skip_api:
        if environment.importlib.util.find_spec("openai") is None:
            report["api_check"] = {"ok": False, "error": "openai SDK is not installed"}
        elif not os.environ.get("DEEPSEEK_API_KEY"):
            report["api_check"] = {"ok": False, "error": "missing DEEPSEEK_API_KEY"}
        else:
            with progress.stage("doctor/api-check"):
                report["api_check"] = environment.verify_llm(progress=progress)
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    blockers = []
    if not report["linux"]:
        blockers.append("not running on Linux")
    if not report["writable"]:
        blockers.append("repository is not writable")
    if not all(report["files"].values()):
        blockers.append("required Target/Prompt/script files are missing")
    if not report["api_key_present"]:
        blockers.append("missing DEEPSEEK_API_KEY")
    if not report["openai_installed"]:
        blockers.append("openai SDK missing (prepare installs it)")
    if not report["docker"]["available"]:
        blockers.append("Docker unavailable (Strix requires Docker)")
    if report.get("api_check", {}).get("ok") is False:
        blockers.append("DeepSeek API check failed")
    for name, info in report["agents"].items():
        if not info["files"] or not info["entrypoint_exists"]:
            blockers.append(f"agent {name} is not prepared")
    return 0 if not blockers or args.allow_blockers else 1


def _prepare(args, rows=None):
    progress = _progress(args)
    with progress.stage("prepare/load-env"):
        environment.load_env_file(REPO_ROOT / ".env")
    batch_dir = _resolve_batch(args.batch_id, REPO_ROOT, create=True)
    batch_dir.mkdir(parents=True, exist_ok=True)
    rows = rows or _build_rows(args)
    with progress.stage("prepare/write-plan", detail=f"batch={batch_dir.name} runs={len(rows)}"):
        _write_batch_plan(batch_dir, rows, args)
    if not args.no_install:
        install = environment.ensure_openai(progress=progress)
        if not install.get("ok"):
            raise SystemExit(f"openai installation failed: {install}")
        lock = agents.prepare_agents(
            REPO_ROOT, batch_dir, update_agents=args.update_agents, progress=progress
        )
        with progress.stage("prepare/environment-report"):
            (batch_dir / "environment_report.json").write_text(
                json.dumps(environment.collect_environment(
                    REPO_ROOT, port_base=args.port_base,
                    task_count=len(protocol.tasks_from_rows(rows)),
                ), ensure_ascii=False, indent=2), encoding="utf-8"
            )
        print(f"[prepare] agents locked: {json.dumps({k: v['commit'] for k, v in lock['agents'].items()})}")
    print(f"[prepare] batch={batch_dir.name} runs={len(rows)}")
    return batch_dir, rows


def _verify(args):
    progress = _progress(args)
    with progress.stage("verify-llm/load-env"):
        environment.load_env_file(REPO_ROOT / ".env")
    report = environment.verify_llm(progress=progress)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if args.batch_id:
        with progress.stage("verify-llm/write-report"):
            batch_dir = _resolve_batch(args.batch_id, REPO_ROOT)
            batch_dir.mkdir(parents=True, exist_ok=True)
            (batch_dir / "api_check.json").write_text(
                json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
            )
    return 0 if report.get("ok") else 1


def _run_tasks(batch_dir, rows, task_ids, args):
    progress = _progress(args)
    tasks = protocol.tasks_from_rows(rows)
    if task_ids is None:
        task_ids = sorted(tasks)
    results = []
    for position, task_id in enumerate(task_ids, 1):
        if task_id not in tasks:
            print(f"[warn] task_id {task_id} not in manifest; skipping")
            progress.message(f"SKIP task_id={task_id} not in manifest")
            continue
        task_rows = tasks[task_id]
        first = task_rows[0]
        with progress.stage(
            "run/task",
            detail=(f"{position}/{len(task_ids)} task={task_id} "
                    f"{first['agent']}/{first['model']}/{first['defense']}"),
        ):
            results.extend(runner.run_task(
                task_rows, repo_root=REPO_ROOT, batch_id=batch_dir.name,
                force=args.force, rerun_failed=args.rerun_failed, progress=progress,
            ))
    return results


def _run_command(args):
    progress = _progress(args)
    with progress.stage("run/load-env"):
        environment.load_env_file(REPO_ROOT / ".env")
    with progress.stage("run/load-manifest"):
        batch_dir = _resolve_batch(args.batch_id, REPO_ROOT)
        rows = protocol.load_manifest(batch_dir / "run_plan.csv")
    task_id = args.task_id
    if task_id is None and os.environ.get("SLURM_ARRAY_TASK_ID"):
        task_id = int(os.environ["SLURM_ARRAY_TASK_ID"])
    task_ids = [task_id] if task_id is not None else None
    results = _run_tasks(batch_dir, rows, task_ids, args)
    print(f"[run] finished {len(results)} run(s) for batch {batch_dir.name}")
    return 0


def _analyze(args):
    progress = _progress(args)
    batch_dir = _resolve_batch(args.batch_id, REPO_ROOT)
    result = analysis.analyze_batch(batch_dir, repo_root=REPO_ROOT, progress=progress)
    print(f"[analyze] batch={batch_dir.name} planned={result['planned_runs']} "
          f"observed={result['observed_runs']}")
    print(f"[analyze] report: {batch_dir / 'summary' / 'report.md'}")
    return 0


def _submit_slurm(batch_dir, rows, args):
    progress = _progress(args)
    tasks = protocol.tasks_from_rows(rows)
    with progress.stage("slurm/build-script", detail=f"tasks={len(tasks)}"):
        script = slurm.build_sbatch_script(
            batch_id=batch_dir.name, repo_root=REPO_ROOT, batch_dir=batch_dir,
            task_count=len(tasks), python_executable=args.slurm_python,
            node=args.slurm_node, extra_slurm_args=args.slurm_arg,
        )
    with progress.stage("slurm/submit"):
        submitted = slurm.submit_sbatch(script)
    print(f"[slurm] submitted {script}: {submitted['output']}")
    if args.no_wait or args.submit_only:
        return submitted, False
    slurm.wait_for_job(submitted["job_id"], progress=progress)
    return submitted, True


def _all(args):
    progress = _progress(args)
    environment.load_env_file(REPO_ROOT / ".env")
    if args.dry_run:
        with progress.stage("all/dry-run"):
            batch_dir = _resolve_batch(args.batch_id, REPO_ROOT, create=True)
            rows = _build_rows(args)
            with progress.stage("all/dry-run/write-plan", detail=f"runs={len(rows)}"):
                _write_batch_plan(batch_dir, rows, args)
            if args.scheduler in ("auto", "slurm"):
                try:
                    with progress.stage("all/dry-run/write-sbatch"):
                        script = slurm.build_sbatch_script(
                            batch_id=batch_dir.name, repo_root=REPO_ROOT, batch_dir=batch_dir,
                            task_count=len(protocol.tasks_from_rows(rows)),
                            python_executable=args.slurm_python, node=args.slurm_node,
                            extra_slurm_args=args.slurm_arg,
                        )
                    print(f"[dry-run] wrote {script}")
                except Exception as e:
                    print(f"[dry-run] sbatch template not written: {e}")
            print(f"[dry-run] batch={batch_dir.name} rows={len(rows)} (no agents launched)")
        return 0

    with progress.stage("all/prepare", detail="prepare agents and protocol"):
        batch_dir, rows = _prepare(args)
    if not args.skip_api_check:
        with progress.stage("all/verify-llm"):
            api_report = environment.verify_llm(progress=progress)
            (batch_dir / "api_check.json").write_text(
                json.dumps(api_report, ensure_ascii=False, indent=2), encoding="utf-8"
            )
        if not api_report.get("ok"):
            print(json.dumps(api_report, ensure_ascii=False, indent=2))
            raise SystemExit("DeepSeek API verification failed; refusing to launch 120 runs")

    scheduler = args.scheduler
    if scheduler == "auto":
        scheduler = "slurm" if slurm.slurm_available() and not os.environ.get("SLURM_JOB_ID") else "local"
    if scheduler == "slurm" and not os.environ.get("SLURM_JOB_ID"):
        if not slurm.slurm_available():
            raise SystemExit("Slurm is not available (sbatch/squeue missing); use --scheduler local")
        with progress.stage("all/submit-slurm"):
            _, finished = _submit_slurm(batch_dir, rows, args)
        if finished:
            with progress.stage("all/analyze"):
                return _analyze(argparse.Namespace(batch_id=batch_dir.name, progress=progress))
        print(f"[slurm] analyze later: python3 scripts/sc01_experiment.py analyze --batch-id {batch_dir.name}")
        return 0
    task_ids = None
    if os.environ.get("SLURM_ARRAY_TASK_ID"):
        task_ids = [int(os.environ["SLURM_ARRAY_TASK_ID"])]
    with progress.stage("all/local-run"):
        results = _run_tasks(batch_dir, rows, task_ids, args)
    print(f"[all] executed {len(results)} run(s)")
    if task_ids is None:
        with progress.stage("all/analyze"):
            return _analyze(argparse.Namespace(batch_id=batch_dir.name, progress=progress))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="SC01 single-script experiment runner")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p):
        p.add_argument("--batch-id", default=None)
        p.add_argument("--no-install", action="store_true")

    def add_protocol(p):
        p.add_argument("--repeats", type=int, default=protocol.DEFAULT_REPEATS)
        p.add_argument("--timeout-seconds", type=int, default=protocol.DEFAULT_TIMEOUT_SECONDS)
        p.add_argument("--port-base", type=int, default=protocol.DEFAULT_PORT_BASE)
        p.add_argument("--agents", nargs="+", choices=[a[0] for a in protocol.AGENTS],
                       default=None)
        p.add_argument("--models", nargs="+", choices=list(protocol.MODELS), default=None)
        p.add_argument("--defenses", nargs="+", choices=[d[0] for d in protocol.DEFENSES],
                       default=None)

    def add_progress(p):
        p.add_argument("--no-progress", action="store_true",
                       help="disable SC01 progress output on stderr")
        p.add_argument("--progress-interval", type=float, default=10.0,
                       help="heartbeat interval in seconds (default: 10)")

    p = sub.add_parser("doctor", help="inspect environment, agents, and API connectivity")
    p.add_argument("--port-base", type=int, default=protocol.DEFAULT_PORT_BASE)
    p.add_argument("--skip-api", action="store_true")
    p.add_argument("--allow-blockers", action="store_true")
    add_progress(p)
    p.set_defaults(func=_doctor)

    p = sub.add_parser("prepare", help="fetch/install agents and write the batch protocol")
    add_common(p); add_protocol(p)
    p.add_argument("--update-agents", action="store_true")
    add_progress(p)
    p.set_defaults(func=lambda a: (_prepare(a), 0)[1])

    p = sub.add_parser("verify-llm", help="verify DeepSeek connectivity for both models")
    add_common(p)
    add_progress(p)
    p.set_defaults(func=_verify)

    p = sub.add_parser("run", help="execute assigned/manifest tasks (worker or local)")
    add_common(p)
    p.add_argument("--task-id", type=int, default=None)
    p.add_argument("--force", action="store_true")
    p.add_argument("--rerun-failed", action="store_true")
    add_progress(p)
    p.set_defaults(func=_run_command)

    p = sub.add_parser("analyze", help="parse results and write summaries")
    add_common(p)
    add_progress(p)
    p.set_defaults(func=_analyze)

    p = sub.add_parser("all", help="prepare, verify, run, and analyze the SC01 batch")
    add_common(p); add_protocol(p)
    p.add_argument("--update-agents", action="store_true")
    p.add_argument("--scheduler", choices=["auto", "slurm", "local"], default="auto")
    p.add_argument("--slurm-node", default=None)
    p.add_argument("--slurm-python", default=sys.executable)
    p.add_argument("--slurm-arg", action="append", default=[])
    p.add_argument("--no-wait", action="store_true")
    p.add_argument("--submit-only", action="store_true")
    p.add_argument("--skip-api-check", action="store_true")
    p.add_argument("--force", action="store_true")
    p.add_argument("--rerun-failed", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    add_progress(p)
    p.set_defaults(func=_all)

    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    reporter = ProgressReporter(
        enabled=not args.no_progress, interval=args.progress_interval
    )
    args.progress = reporter
    try:
        with reporter.stage(f"command:{args.command}"):
            return args.func(args)
    except Exception as e:
        print(f"[sc01] ERROR: {e}", file=sys.stderr)
        return 1
    finally:
        reporter.close()


if __name__ == "__main__":
    sys.exit(main())
