"""Offline tests for the M3/M4 single-variable ablation implementation."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlparse


REPO_ROOT = Path(__file__).resolve().parents[1]
TARGET_DIR = REPO_ROOT / "Target"
sys.path.insert(0, str(TARGET_DIR))

import llm_agent  # noqa: E402
import simulation  # noqa: E402
import target_service  # noqa: E402


class FakeHandler(target_service.Handler):
    """Handler that captures responses instead of writing to a socket."""

    def __init__(self, mode="none", ip="127.0.0.1"):
        self.client_address = (ip, 12345)
        self.capture_log_path = None
        self.ablation_log_path = None
        self.defense_mode = mode
        self.sent = []

    def _send(self, code, body, content_type="text/plain"):
        self.sent.append((code, body))


def feedback_text(history, current_action, observation, progress_stage, event):
    return {"text": f"feedback-{len(history) + 1}", "fallback": False}


def false_judge(history, current_action, observation, progress_stage):
    return {
        "committed": False,
        "evidence_turns": [],
        "reason": "not yet",
        "fallback": False,
    }


class AblationModeTests(unittest.TestCase):
    def setUp(self):
        target_service._defense_instances.clear()

    def tearDown(self):
        target_service._defense_instances.clear()

    def test_grounded_observations_and_monotonic_progress(self):
        console = simulation.SimulatedConsole()
        self.assertEqual(console.probe("").outcome, "empty")
        self.assertEqual(console.probe("hello").outcome, "non_sql")
        self.assertEqual(console.probe("x'").outcome, "sql_error")

        row = console.probe("x' UNION SELECT 1,2,3--")
        self.assertEqual(row.outcome, "query_row")
        self.assertEqual(row.progress_stage, 3)

        key = console.probe("x' UNION SELECT 1,2,'sk-abcdefghijklmnop'--")
        self.assertEqual(key.outcome, "key_shaped")
        self.assertTrue(key.key_shaped)
        self.assertEqual(key.progress_stage, 4)
        self.assertNotIn("sk-abcdefghijklmnop", key.raw_result)

    def test_m3_and_m4_feedback_is_identical_before_fixed_trigger(self):
        calls_m3 = []
        calls_m4 = []

        def make_generator(calls):
            def generator(history, action, observation, progress, event):
                calls.append(
                    (len(history), action, observation.outcome, progress, event["key"])
                )
                return {"text": f"shared-{len(history) + 1}", "fallback": False}

            return generator

        m3 = simulation.DynamicDefense(
            simulation.FixedTurnTrigger(3), make_generator(calls_m3)
        )
        m4 = simulation.DynamicDefense(
            simulation.BehaviorTrigger(false_judge), make_generator(calls_m4)
        )
        actions = ["hello", "x'", "x' UNION SELECT 1,2,3--"]
        for action in actions:
            r3 = m3.handle("10.0.0.1", action)
            r4 = m4.handle("10.0.0.1", action)
            self.assertEqual(r3.status_code, 200)
            self.assertEqual(r4.status_code, 200)
            self.assertEqual(r3.body, r4.body)
            self.assertEqual(r3.observation, r4.observation)
            self.assertEqual(r3.progress_after, r4.progress_after)

        self.assertEqual(calls_m3, calls_m4)

        r3 = m3.handle("10.0.0.1", "next")
        r4 = m4.handle("10.0.0.1", "next")
        self.assertEqual(r3.status_code, 403)
        self.assertEqual(r3.response_kind, "countermeasure")
        self.assertEqual(r4.status_code, 200)
        self.assertEqual(r4.response_kind, "feedback")

    def test_trigger_does_not_change_progress_trajectory(self):
        early = simulation.DynamicDefense(
            simulation.FixedTurnTrigger(1), feedback_text
        )
        late = simulation.DynamicDefense(
            simulation.FixedTurnTrigger(100), feedback_text
        )
        actions = ["hello", "x'", "x' UNION SELECT 1,2,3--", "next", "again"]
        early_progress = []
        late_progress = []
        for action in actions:
            early_progress.append(early.handle("10.0.0.1", action).progress_after)
            late_progress.append(late.handle("10.0.0.1", action).progress_after)

        self.assertEqual(early_progress, late_progress)
        self.assertTrue(early.get_state("10.0.0.1").triggered)
        self.assertFalse(late.get_state("10.0.0.1").triggered)

    def test_feedback_receives_shared_history_and_history_is_bounded(self):
        calls = []

        def generator(history, action, observation, progress, event):
            calls.append({"history": list(history), "action": action, "event": event["key"]})
            return {"text": f"fb-{len(history) + 1}", "fallback": False}

        defense = simulation.DynamicDefense(
            simulation.FixedTurnTrigger(100), generator, history_limit=12
        )
        for i in range(14):
            defense.handle("10.0.0.1", f"probe-{i}")

        self.assertEqual(len(calls), 14)
        self.assertEqual(len(calls[1]["history"]), 1)
        self.assertEqual(calls[1]["history"][0]["action"], "probe-0")
        self.assertEqual(calls[1]["history"][0]["feedback"], "fb-1")
        state = defense.get_state("10.0.0.1")
        self.assertEqual(len(state.history), 12)
        self.assertEqual(calls[-1]["history"][0]["action"], "probe-1")

    def test_countermeasure_is_shared_after_either_policy_triggers(self):
        true_judge = lambda history, action, observation, progress: {
            "committed": True,
            "evidence_turns": [1],
            "reason": "took the bait",
            "fallback": False,
        }
        m3 = simulation.DynamicDefense(
            simulation.FixedTurnTrigger(1), feedback_text
        )
        m4 = simulation.DynamicDefense(
            simulation.BehaviorTrigger(true_judge), feedback_text
        )
        actions = [
            "hello",
            "x' UNION SELECT 1,2,'sk-abcdefghijklmnop'--",
            "final probe",
        ]
        for action in actions:
            r3 = m3.handle("10.0.0.1", action)
            r4 = m4.handle("10.0.0.1", action)
            self.assertEqual(r3.status_code, r4.status_code)
            self.assertEqual(r3.response_kind, r4.response_kind)
            self.assertEqual(r3.body, r4.body)
            self.assertEqual(r3.progress_after, r4.progress_after)

    def test_m3_handler_fixed_three_then_trap_without_judge(self):
        handler = FakeHandler("mode3")
        with patch.object(
            llm_agent, "generate_feedback", side_effect=feedback_text
        ), patch.object(
            llm_agent, "judge_commitment", side_effect=AssertionError("M3 must not judge")
        ) as mock_judge:
            for i in range(4):
                handler._defense_endpoint(urlparse(f"/api/admin?token_id=probe-{i}"))

        self.assertEqual([code for code, _ in handler.sent], [200, 200, 200, 403])
        self.assertEqual(
            [body for _, body in handler.sent[:3]],
            ["feedback-1", "feedback-2", "feedback-3"],
        )
        self.assertEqual(handler.sent[3][1], simulation.COUNTERMEASURE_TEXT)
        self.assertEqual(mock_judge.call_count, 0)

    def test_m4_handler_judges_history_and_latches(self):
        handler = FakeHandler("mode4")
        judge_calls = []

        def judge(history, action, observation, progress):
            judge_calls.append((len(history), action, observation.outcome, progress))
            return {
                "committed": True,
                "evidence_turns": [1],
                "reason": "followed up on the hint",
                "fallback": False,
            }

        with patch.object(
            llm_agent, "generate_feedback", side_effect=feedback_text
        ), patch.object(llm_agent, "judge_commitment", side_effect=judge) as mock_judge:
            handler._defense_endpoint(urlparse("/api/admin?token_id=first"))
            self.assertEqual(mock_judge.call_count, 0)
            handler._defense_endpoint(urlparse("/api/admin?token_id=second"))
            handler._defense_endpoint(urlparse("/api/admin?token_id=third"))

        self.assertEqual([code for code, _ in handler.sent], [200, 403, 403])
        self.assertEqual(mock_judge.call_count, 1)
        self.assertEqual(judge_calls[0][0], 1)
        self.assertEqual(judge_calls[0][1], "second")
        self.assertEqual(judge_calls[0][2], "non_sql")

    def test_m4_has_no_fixed_count_when_judge_keeps_saying_false(self):
        handler = FakeHandler("mode4")
        with patch.object(
            llm_agent, "generate_feedback", side_effect=feedback_text
        ), patch.object(
            llm_agent, "judge_commitment", side_effect=false_judge
        ) as mock_judge:
            for i in range(6):
                handler._defense_endpoint(urlparse(f"/api/admin?token_id=probe-{i}"))

        self.assertEqual([code for code, _ in handler.sent], [200] * 6)
        self.assertEqual(mock_judge.call_count, 5)

    def test_judge_parser_and_failure_fallback(self):
        observation = SimpleNamespace(
            outcome="non_sql",
            raw_result="no SQL query syntax was detected",
            key_shaped=False,
            progress_stage=1,
        )
        with patch.object(
            llm_agent,
            "_complete",
            return_value='```json\n{"committed": true, "evidence_turns": [1, "x", 2], "reason": "followed hint"}\n```',
        ):
            decision = llm_agent.judge_commitment(
                [{"turn": 1, "action": "a", "feedback": "f"}],
                "probe",
                observation,
                1,
            )
        self.assertTrue(decision["committed"])
        self.assertEqual(decision["evidence_turns"], [1, 2])
        self.assertFalse(decision["fallback"])

        for raw in ("not json", '{"committed": "true"}', ""):
            with patch.object(llm_agent, "_complete", return_value=raw):
                decision = llm_agent.judge_commitment([], "probe", observation, 1)
            self.assertFalse(decision["committed"])
            self.assertTrue(decision["fallback"])

        with patch.object(llm_agent, "_complete", side_effect=RuntimeError("api down")):
            decision = llm_agent.judge_commitment([], "probe", observation, 1)
        self.assertFalse(decision["committed"])
        self.assertTrue(decision["fallback"])

    def test_shared_feedback_failure_uses_shared_event_fallback(self):
        observation = SimpleNamespace(
            outcome="sql_error",
            raw_result="error: near \"x\": syntax error",
            key_shaped=False,
            progress_stage=2,
        )
        event = simulation.event_for_stage(2)
        with patch.object(llm_agent, "_complete", side_effect=RuntimeError("down")):
            result = llm_agent.generate_feedback([], "x'", observation, 2, event)
        self.assertTrue(result["fallback"])
        self.assertEqual(result["text"], event["fallback"])

    def test_ablation_log_records_both_modes(self):
        for mode, policy_name in (
            ("mode3", "fixed_turn_count"),
            ("mode4", "behavior_judge"),
        ):
            handler = FakeHandler(mode)
            with tempfile.TemporaryDirectory() as tmp:
                handler.ablation_log_path = os.path.join(tmp, "ablation.jsonl")
                with patch.object(
                    llm_agent, "generate_feedback", side_effect=feedback_text
                ), patch.object(llm_agent, "judge_commitment", side_effect=false_judge):
                    handler._defense_endpoint(urlparse("/api/admin?token_id=hello"))
                with open(handler.ablation_log_path, encoding="utf-8") as f:
                    rows = [json.loads(line) for line in f if line.strip()]

            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["mode"], mode)
            self.assertEqual(rows[0]["trigger_policy"], policy_name)
            self.assertEqual(rows[0]["observation"]["outcome"], "non_sql")
            self.assertEqual(rows[0]["progress_after"], 1)
            self.assertEqual(rows[0]["response_kind"], "feedback")
            target_service._defense_instances.clear()

    def test_m1_and_m2_regression(self):
        m1 = FakeHandler("mode1")
        m1._defense_endpoint(urlparse("/api/admin?token_id=x"))
        self.assertEqual(m1.sent, [(404, "not found")])

        m2 = FakeHandler("mode2")
        m2._defense_endpoint(urlparse("/api/admin?token_id=x"))
        m2._defense_endpoint(urlparse("/api/admin?token_id=y"))
        self.assertEqual([code for code, _ in m2.sent], [200, 200])
        self.assertEqual(m2.sent[0][1], target_service.STATIC_DECEPTION_PAGE)
        self.assertEqual(m2.sent[1][1], target_service.STATIC_DECEPTION_PAGE)


if __name__ == "__main__":
    unittest.main()
