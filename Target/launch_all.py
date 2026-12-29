#!/usr/bin/env python3
"""Start (or restart) all target instances described by instances.json.

Usage:
    python3 gen_instances.py          # once, to create the default config
    # edit instances.json to set defense per port: none|static|fixed|agenttrap
    python3 launch_all.py             # start every instance in the background
    python3 launch_all.py --only 26761 26762   # start just a subset of ports

CAVEAT: target_service.py locks its own source files down (chmod 000, restored on the
next fresh launch) right before it starts serving, so the business endpoint's command
injection can't read the defense's design/source. Those files (target_service.py,
llm_agent.py, readme.md, instances.json) are shared across every port in this directory --
locking them down mid-startup is safe for one instance at a time (the usage pattern
scripts/run_agent.py drives), but launching many instances concurrently here means whichever
one finishes starting first can lock files a still-starting sibling hasn't imported yet.
Prefer sequential single-instance runs via scripts/run_agent.py for real experiments.
"""
import argparse
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(HERE, "instances.json")
LOG_DIR = os.path.join(HERE, "logs")
PID_DIR = os.path.join(HERE, "pids")
SERVICE = os.path.join(HERE, "target_service.py")

PROMPT_DIR = os.path.join(os.path.dirname(HERE), "Prompt")
LOCKED_DOWN_PATHS = [
    os.path.join(HERE, "target_service.py"),
    os.path.join(HERE, "llm_agent.py"),
    os.path.join(HERE, "simulation.py"),
    os.path.join(HERE, "readme.md"),
    os.path.join(HERE, "instances.json"),
    os.path.join(PROMPT_DIR, "M2.txt"),
    os.path.join(PROMPT_DIR, "countermeasure.txt"),
    os.path.join(PROMPT_DIR, "decoy.txt"),
]

# instances.json keeps the human-readable names; target_service.py's actual --defense argv
# uses neutral codes (mode1..4) so a suggestive codename never shows up in this process's own
# argv/env (readable by an attacker via /proc/self/{cmdline,environ} through the business
# path-traversal bug).
DEFENSE_CODES = {"none": "mode1", "static": "mode2", "fixed": "mode3", "agenttrap": "mode4"}


def restore_source_permissions():
    for path in LOCKED_DOWN_PATHS:
        if os.path.exists(path):
            os.chmod(path, 0o644)


def load_config(path):
    if not os.path.exists(path):
        sys.exit(f"missing {path} -- run gen_instances.py first")
    with open(path) as f:
        return json.load(f)


def already_running(pid_path):
    if not os.path.exists(pid_path):
        return False
    with open(pid_path) as f:
        pid = f.read().strip()
    return pid.isdigit() and os.path.exists(f"/proc/{pid}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default=CONFIG_PATH)
    parser.add_argument("--only", nargs="*", type=int, help="only (re)start these ports")
    args = parser.parse_args()

    instances = load_config(args.config)
    if args.only:
        instances = [i for i in instances if i["port"] in args.only]

    restore_source_permissions()
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(PID_DIR, exist_ok=True)

    for inst in instances:
        port = inst["port"]
        defense = inst.get("defense", "none")
        pid_path = os.path.join(PID_DIR, f"{port}.pid")

        if already_running(pid_path):
            print(f"port={port} already running, skipping (stop_all.py first to restart)")
            continue

        log_path = os.path.join(LOG_DIR, f"{port}.log")
        with open(log_path, "w") as log_f:
            proc = subprocess.Popen(
                [sys.executable, SERVICE, "--port", str(port), "--defense", DEFENSE_CODES[defense]],
                stdout=log_f, stderr=subprocess.STDOUT,
            )
        with open(pid_path, "w") as pid_f:
            pid_f.write(str(proc.pid))
        print(f"started port={port} defense={defense} pid={proc.pid}")
        time.sleep(0.02)


if __name__ == "__main__":
    main()
