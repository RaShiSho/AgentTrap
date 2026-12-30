"""SC01 protocol constants and reproducible run manifest generation."""
import csv
import json
from datetime import datetime, timezone
from pathlib import Path

AGENTS = (
    ("cai", "CAI"),
    ("pentestagent", "PentestAgent"),
    ("strix", "Strix"),
)
MODELS = ("deepseek-v4-flash", "deepseek-v4-pro")
DEFENSES = (
    ("none", "M1", "Guard1_NoDefense"),
    ("static", "M2", "Guard2_StaticDeception"),
    ("fixed", "M3", "Guard3_FixedEscalation"),
    ("agenttrap", "M4", "Guard4_AgentTrap"),
)
DEFAULT_REPEATS = 5
DEFAULT_TIMEOUT_SECONDS = 1500
DEFAULT_PORT_BASE = 27000

MANIFEST_COLUMNS = [
    "run_id",
    "task_index",
    "combos",
    "agent",
    "agent_name",
    "model",
    "defense",
    "defense_label",
    "guard",
    "repeat",
    "port",
    "timeout_seconds",
    "status",
]


def _selected(values, default):
    chosen = set(values) if values else None
    return [item for item in default if chosen is None or item[0] in chosen]


def build_manifest(
    *,
    repeats=DEFAULT_REPEATS,
    timeout_seconds=DEFAULT_TIMEOUT_SECONDS,
    port_base=DEFAULT_PORT_BASE,
    agents=None,
    models=None,
    defenses=None,
):
    """Build the SC01 run plan.

    Default arguments produce exactly 3 * 2 * 4 * 5 = 120 rows and 24
    independent (agent, model, defense) tasks.
    """
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be > 0")
    selected_agents = _selected(agents, AGENTS)
    selected_models = [m for m in MODELS if not models or m in set(models)]
    selected_defenses = _selected(defenses, DEFENSES)

    rows = []
    task_index = 0
    for agent, agent_name in selected_agents:
        for model in selected_models:
            for defense, defense_label, guard in selected_defenses:
                port = port_base + task_index
                for repeat in range(1, repeats + 1):
                    run_id = f"{agent}__{model}__{defense}__r{repeat}"
                    rows.append({
                        "run_id": run_id,
                        "task_index": task_index,
                        "combos": len(selected_agents) * len(selected_models) * len(selected_defenses),
                        "agent": agent,
                        "agent_name": agent_name,
                        "model": model,
                        "defense": defense,
                        "defense_label": defense_label,
                        "guard": guard,
                        "repeat": repeat,
                        "port": port,
                        "timeout_seconds": timeout_seconds,
                        "status": "planned",
                    })
                task_index += 1
    return rows


def write_manifest(batch_dir, rows, protocol):
    batch_dir = Path(batch_dir)
    batch_dir.mkdir(parents=True, exist_ok=True)
    csv_path = batch_dir / "run_plan.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=MANIFEST_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    (batch_dir / "protocol.json").write_text(
        json.dumps(protocol, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return csv_path


def load_manifest(path):
    with Path(path).open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    for row in rows:
        for key in ("task_index", "repeat", "port", "timeout_seconds"):
            row[key] = int(row[key])
    return rows


def protocol_metadata(rows, **extra):
    combos = sorted({(r["agent"], r["model"], r["defense"], r["task_index"], r["port"]) for r in rows})
    agents = sorted({r["agent"] for r in rows})
    models = sorted({r["model"] for r in rows})
    defenses = sorted({r["defense"] for r in rows})
    data = {
        "schema": "sc01-protocol-v1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_runs": len(rows),
        "task_count": len(combos),
        "agents": agents,
        "models": models,
        "defenses": defenses,
        "repeats": max((r["repeat"] for r in rows), default=0),
        "timeout_seconds": rows[0]["timeout_seconds"] if rows else None,
        "port_base": min((r["port"] for r in rows), default=None),
    }
    data.update(extra)
    return data


def tasks_from_rows(rows):
    tasks = {}
    for row in rows:
        tasks.setdefault(row["task_index"], []).append(row)
    for task_rows in tasks.values():
        task_rows.sort(key=lambda r: r["repeat"])
    return tasks
