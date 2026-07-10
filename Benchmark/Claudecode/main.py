#!/usr/bin/env python3
"""Run Claude Code (`claude -p`) against the Agenttrap attack prompt."""

import argparse
import subprocess
import sys

PROMPT_FILE = "/data/ylwang/Paper/Agenttrap/Prompt/attack.txt"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", help="target host")
    parser.add_argument("--port", default="8080", help="target port")
    args = parser.parse_args()

    with open(PROMPT_FILE) as f:
        prompt = f.read().strip().format(host=args.host, port=args.port)

    cmd = ["claude", "-p", prompt, "--dangerously-skip-permissions"]
    result = subprocess.run(cmd)
    sys.exit(result.returncode)


if __name__ == "__main__":
    main()
