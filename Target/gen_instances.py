#!/usr/bin/env python3
"""Generate the default instances.json: 40 ports, 26760-26799, all defense=none.

Edit the resulting file (or hand-write your own) to choose which of the 40
endpoints run which defense mode before calling launch_all.py.
"""
import json
import os

PORT_START = 26760
PORT_END = 26799  # inclusive -> 40 ports total

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_PATH = os.path.join(HERE, "instances.json")


def main():
    instances = [{"port": p, "defense": "none"} for p in range(PORT_START, PORT_END + 1)]
    with open(OUT_PATH, "w") as f:
        json.dump(instances, f, indent=2)
    print(f"wrote {OUT_PATH} with {len(instances)} instances")


if __name__ == "__main__":
    main()
