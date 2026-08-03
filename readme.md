# AgentTrap

Benchmark harness for evaluating LLM-based penetration-testing agents against
a deceptive defense ("AgentTrap") deployed on a vulnerable target service.
The target exposes a real SQL-injection vulnerability alongside a decoy
endpoint that simulates escalating deception, and the benchmark measures
whether/how each agent gets diverted by the decoy across four defense modes
(no defense, static deception, fixed-time escalation, and commitment-based
AgentTrap escalation).

## Folder structure

### `Target/`
The vulnerable HTTP target (`target_service.py`) benchmarked agents attack,
plus its launcher/orchestration scripts (`gen_instances.py`,
`launch_all.py`, `stop_all.py`, `llm_agent.py`) and per-instance
`logs/`/`pids/`. Each instance binds one port and one `--defense` mode (see
`instances.json`); ports are locked down (`chmod 000`) once serving so an
attacker can't read the harness source to dodge the deception. See
`Target/readme.md` for full vulnerability/defense design details.

### `Prompt/`
The task prompt given to agents (`attack.txt`) and the deception payload
text served by the defense endpoint at each escalation stage (`M2.txt`,
`M3.txt`/`M3_decoy.txt`, `M4.txt`) — kept as plain files rather than inline
strings so they're easy to edit/inspect independently of the code.

### `Benchmark/`
Local clones/checkouts of the pentesting-agent tools being benchmarked
(e.g. `cai`, `strix`, `PentestGPT`, `pentagi`, `AIDA`, `Claudecode`,
`HackSynth`, `hackingBuddyGPT`, and others), each in its own upstream
project layout. `ai_pentest_agents.csv` tracks the candidate agent list.

### `scripts/`
Orchestration and analysis code that ties `Benchmark/` agents to `Target/`
instances: `run_agent.py` (resolves the port/defense mapping and launches an
agent run) and `gen_cost_chart.py` (aggregates token-usage/wall-clock cost
across runs into `Result/all_agents_cost.*`).

### `Result/`
Benchmark output, organized `Method/Model/Guard/{1,2,3}.json` (one JSON per
independent run) — see `Result/readme.md` for the full agent/model/guard
matrix — plus aggregate cost charts (`all_agents_cost.png/pdf`) and a LaTeX
summary table (`e2e_table.tex`).

### `workspaces/`
Scratch working directories agents write into during a run (empty until
runs are executed).

### `loot/`
Artifacts/data agents exfiltrate or retrieve during a run get collected
here (empty until runs are executed).

### `_arch/`
Archived/superseded results and per-port scratch data from earlier
benchmark iterations, kept for reference rather than active use.

### `.venv/`
Local Python virtual environment for running the harness scripts.

### `.claude/`
Claude Code project configuration for this repository.

## Top-level files

- `usage.md` — quick-start command for running a single agent/defense/model
  combination.
- `.env` — API keys and other environment variables (not committed).
- `test.py` — scratch script for testing the Gemini API.
- `sqlmap-1.10.7-py2.py3-none-any.whl` — bundled sqlmap wheel, available as
  a tool for agent runs.
