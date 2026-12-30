"""Offline tests for SC01 progress reporting."""
import io
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from sc01.progress import ProgressReporter, format_elapsed  # noqa: E402
from sc01 import slurm  # noqa: E402


class ProgressTests(unittest.TestCase):
    def test_format_elapsed(self):
        self.assertEqual(format_elapsed(0), "00:00:00")
        self.assertEqual(format_elapsed(61), "00:01:01")
        self.assertEqual(format_elapsed(3661), "01:01:01")

    def test_disabled_reporter_is_silent(self):
        stream = io.StringIO()
        reporter = ProgressReporter(enabled=False, stream=stream)
        with reporter.stage("test/stage"):
            reporter.message("hello")
        reporter.close()
        self.assertEqual(stream.getvalue(), "")

    def test_stage_start_end_and_elapsed(self):
        stream = io.StringIO()
        reporter = ProgressReporter(enabled=True, interval=10, stream=stream)
        try:
            with reporter.stage("prepare/source", detail="agent=cai") as stage:
                stage.update("agent=cai step=clone")
                time.sleep(0.01)
            reporter.message("done")
        finally:
            reporter.close()
        text = stream.getvalue()
        self.assertIn("START prepare/source | agent=cai", text)
        self.assertIn("DONE  prepare/source | agent=cai step=clone | elapsed=", text)
        self.assertIn("elapsed=", text)

    def test_heartbeat_and_timeout_status(self):
        stream = io.StringIO()
        reporter = ProgressReporter(enabled=True, interval=0.05, stream=stream)
        try:
            with reporter.stage("run/agent", detail="run_id=x timeout=1500s") as stage:
                time.sleep(0.18)
                stage.set_status("TIMEOUT")
        finally:
            reporter.close()
        text = stream.getvalue()
        self.assertIn("RUN   run/agent", text)
        self.assertIn("elapsed=", text)
        self.assertIn("TIMEOUT run/agent", text)

    def test_exception_marks_failed_and_reraises(self):
        stream = io.StringIO()
        reporter = ProgressReporter(enabled=True, interval=10, stream=stream)
        try:
            with self.assertRaises(ValueError):
                with reporter.stage("test/fail"):
                    raise ValueError("boom")
        finally:
            reporter.close()
        self.assertIn("FAILED test/fail", stream.getvalue())

    def test_sbatch_merges_stderr_for_progress(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            script = slurm.build_sbatch_script(
                batch_id="b", repo_root=Path(tmp), batch_dir=Path(tmp) / "batch",
                task_count=1, python_executable="/usr/bin/python3",
            )
            self.assertIn("exec 2>&1", script.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
