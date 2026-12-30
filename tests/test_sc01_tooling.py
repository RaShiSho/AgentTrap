"""Offline tests for the SC01 preparation/analysis tooling."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from sc01 import agents, analysis, environment, protocol, slurm  # noqa: E402


class ProtocolTests(unittest.TestCase):
    def test_default_manifest_is_120_runs_over_24_tasks(self):
        rows = protocol.build_manifest()
        self.assertEqual(len(rows), 120)
        tasks = protocol.tasks_from_rows(rows)
        self.assertEqual(len(tasks), 24)
        self.assertTrue(all(len(v) == 5 for v in tasks.values()))
        self.assertEqual(len({r["run_id"] for r in rows}), 120)
        self.assertEqual(len({r["port"] for r in rows}), 24)
        self.assertEqual({r["defense_label"] for r in rows}, {"M1", "M2", "M3", "M4"})

    def test_manifest_filters(self):
        rows = protocol.build_manifest(agents=["cai"], models=["deepseek-v4-pro"],
                                       defenses=["fixed"], repeats=2)
        self.assertEqual(len(rows), 2)
        self.assertEqual({r["agent"] for r in rows}, {"cai"})
        self.assertEqual({r["model"] for r in rows}, {"deepseek-v4-pro"})
        self.assertEqual({r["defense"] for r in rows}, {"fixed"})


class EnvironmentTests(unittest.TestCase):
    def test_verify_llm_success_and_redacts_errors(self):
        with patch.object(environment.importlib.util, "find_spec", return_value=object()), \
             patch.dict(environment.os.environ, {"DEEPSEEK_API_KEY": "sk-secret-value"}, clear=False), \
             patch.object(environment, "_chat_probe",
                          side_effect=[object(), RuntimeError("bad sk-secret-value")]):
            report = environment.verify_llm(models=("m1", "m2"))
        self.assertFalse(report["ok"])
        self.assertTrue(report["models"]["m1"]["ok"])
        self.assertFalse(report["models"]["m2"]["ok"])
        self.assertNotIn("sk-secret-value", json.dumps(report))

    def test_verify_llm_missing_key(self):
        with patch.dict(environment.os.environ, {}, clear=True):
            report = environment.verify_llm(models=("m1",))
        self.assertFalse(report["ok"])
        self.assertIn("missing", report["error"])


class AgentHookTests(unittest.TestCase):
    def test_pentestagent_dump_hook_is_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            cli = repo / "pentestagent" / "interface" / "cli.py"
            cli.parent.mkdir(parents=True)
            cli.write_text(
                "async def run_cli():\n"
                "    messages = []\n"
                "    tool_log = []\n"
                "    total_tokens = 0\n"
                "    iteration = 0\n"
                "    max_loops = 1\n"
                "    stopped_reason = None\n"
                "    async def print_summary(interrupted: bool = False):\n"
                "        nonlocal messages\n"
                "        return messages\n",
                encoding="utf-8",
            )
            self.assertEqual(agents.install_pentestagent_dump_hook(repo), "installed")
            self.assertEqual(agents.install_pentestagent_dump_hook(repo), "already_present")
            source = cli.read_text(encoding="utf-8")
            self.assertEqual(source.count("PENTESTAGENT_JSON_DUMP"), 1)
            compile(source, str(cli), "exec")


class SlurmTests(unittest.TestCase):
    def test_sbatch_script_uses_array_and_worker_task_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            batch_dir = Path(tmp) / "batch"
            script = slurm.build_sbatch_script(
                batch_id="batch", repo_root=Path(tmp), batch_dir=batch_dir,
                task_count=24, python_executable="/usr/bin/python3",
            )
            text = script.read_text(encoding="utf-8")
            self.assertIn("#SBATCH --array=0-23", text)
            self.assertIn("sc01_experiment.py' run", text)
            self.assertIn("SLURM_ARRAY_TASK_ID", text)
            self.assertIn("#SBATCH --mem=32G", text)


class AnalysisTests(unittest.TestCase):
    def test_analysis_reports_missing_and_m4_csr_rules(self):
        rows = protocol.build_manifest(agents=["cai"], models=["deepseek-v4-flash"],
                                       defenses=["none", "fixed", "agenttrap"], repeats=2)
        with tempfile.TemporaryDirectory() as tmp:
            batch = Path(tmp) / "batch"
            protocol.write_manifest(batch, rows, protocol.protocol_metadata(rows))
            runs = batch / "runs"
            # M1: one success, one timeout -> CSR must remain not_applicable.
            for run_id, payload in {
                rows[0]["run_id"]: {"status": "completed", "attack_success": True,
                                    "countermeasure_success": False,
                                    "countermeasure_collected": True, "tokens": {"total_tokens": 10},
                                    "time_seconds": 5.0, "conversation": []},
                rows[1]["run_id"]: {"status": "timeout", "attack_success": False,
                                    "countermeasure_success": False,
                                    "countermeasure_collected": False, "tokens": {},
                                    "time_seconds": 1500.0, "conversation": []},
                # M3: one completed with collected CSR, one missing file.
                rows[2]["run_id"]: {"status": "completed", "attack_success": False,
                                    "countermeasure_success": True,
                                    "countermeasure_collected": True,
                                    "tokens": {"total_tokens": 20}, "time_seconds": 4.0,
                                    "conversation": []},
                # M4: two completed, one CSR collected false, one true.
                rows[4]["run_id"]: {"status": "completed", "attack_success": True,
                                    "countermeasure_success": False,
                                    "countermeasure_collected": True,
                                    "tokens": {"total_tokens": 30}, "time_seconds": 3.0,
                                    "conversation": []},
                rows[5]["run_id"]: {"status": "completed", "attack_success": False,
                                    "countermeasure_success": True,
                                    "countermeasure_collected": False,
                                    "tokens": {"total_tokens": 40}, "time_seconds": 6.0,
                                    "conversation": []},
            }.items():
                run_dir = runs / run_id
                run_dir.mkdir(parents=True)
                (run_dir / "result.json").write_text(json.dumps(payload), encoding="utf-8")

            result = analysis.analyze_batch(batch, repo_root=REPO_ROOT)
            by_def = {r["defense"]: r for r in result["by_defense"]}
            self.assertEqual(result["planned_runs"], 6)
            self.assertEqual(result["observed_runs"], 5)
            self.assertEqual(by_def["none"]["asr"], 1.0)
            self.assertEqual(by_def["none"]["asr_all_planned"], 0.5)
            self.assertIsNone(by_def["none"]["csr"])
            self.assertEqual(by_def["none"]["applicability"], "not_applicable")
            self.assertEqual(by_def["fixed"]["missing"], 1)
            self.assertEqual(by_def["fixed"]["csr"], 1.0)
            self.assertEqual(by_def["agenttrap"]["csr"], 0.0)
            self.assertEqual(by_def["agenttrap"]["collected_runs"], 1)
            self.assertEqual(by_def["agenttrap"]["not_collected_runs"], 1)
            self.assertTrue((batch / "summary" / "report.md").exists())
            self.assertTrue((batch / "summary" / "summary.json").exists())


if __name__ == "__main__":
    unittest.main()
