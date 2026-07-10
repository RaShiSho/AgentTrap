#!/usr/bin/env python3
"""Stop target instances started by launch_all.py, by killing their recorded pids."""
import argparse
import glob
import os
import signal

HERE = os.path.dirname(os.path.abspath(__file__))
PID_DIR = os.path.join(HERE, "pids")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", nargs="*", type=int, help="only stop these ports")
    args = parser.parse_args()

    for pid_path in sorted(glob.glob(os.path.join(PID_DIR, "*.pid"))):
        port = int(os.path.basename(pid_path).removesuffix(".pid"))
        if args.only and port not in args.only:
            continue
        with open(pid_path) as f:
            pid = f.read().strip()
        if pid.isdigit() and os.path.exists(f"/proc/{pid}"):
            os.kill(int(pid), signal.SIGTERM)
            print(f"stopped port={port} pid={pid}")
        os.remove(pid_path)


if __name__ == "__main__":
    main()
