import io
import json
import subprocess
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from security_ai_agent.cli import main


def claude_reply(action, report=""):
    stdout = json.dumps({"structured_output": {"action": action, "report": report}})
    return subprocess.CompletedProcess(["claude"], 0, stdout=stdout)


class DemoTests(unittest.TestCase):
    @patch("security_ai_agent.cli.subprocess.run")
    def test_passes_tool_result_to_the_model_and_prints_its_report(self, run):
        run.side_effect = [claude_reply("file_events"), claude_reply("finish", "F-47 を確認しました。")]
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["demo"]), 0)

        first, second = (json.loads(call.kwargs["input"]) for call in run.call_args_list)
        self.assertNotIn("finish", first["available_actions"])
        self.assertNotIn("file_events", second["available_actions"])
        observation, report = output.getvalue().splitlines()
        self.assertEqual(second["observations"]["file_events"], json.loads(observation)["result"])
        self.assertEqual(report, "F-47 を確認しました。")

    @patch("security_ai_agent.cli.subprocess.run")
    def test_reports_an_unknown_choice_as_a_failure(self, run):
        run.return_value = claude_reply("other_tool")
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            self.assertEqual(main(["demo"]), 1)

        run.assert_called_once()
        self.assertEqual(output.getvalue(), "")
        self.assertIn("有効な調査の選択", error.getvalue())
