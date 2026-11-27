"""离线验证源码搜索的硬超时、枚举上限和正常搜索。"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent_scan.tools.file.grep import grep
from agent_scan.tools.file.ls import ls
from agent_scan.utils.tool_context import ToolContext


class RepoLimitsTests(unittest.TestCase):
    def test_listing_and_search_output_are_bounded(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for index in range(250):
                (root / f"file{index:03}.txt").write_text("needle\n", encoding="utf-8")
            context = ToolContext(folder=name)
            listing = ls(context=context)
            self.assertTrue(listing["success"])
            self.assertTrue(listing["truncated"])
            self.assertLessEqual(listing["count"], 200)
            result = grep("needle", max_results=100000, context=context)
            self.assertTrue(result["success"])
            self.assertTrue(result["truncated"])
            self.assertLessEqual(result["match_count"], 200)
            self.assertIn("needle", result["matches"])

    def test_pathological_regex_is_terminated(self):
        with tempfile.TemporaryDirectory() as name:
            (Path(name) / "data.txt").write_text("a" * 35 + "!\n", encoding="utf-8")
            source = (
                "import json,sys; from agent_scan.tools.file.grep import grep; "
                "from agent_scan.utils.tool_context import ToolContext; "
                "print(json.dumps(grep('(a+)+$', context=ToolContext(folder=sys.argv[1]))))"
            )
            try:
                result = subprocess.run([sys.executable, "-c", source, name], capture_output=True,
                                        text=True, timeout=8, env=os.environ.copy(), check=True)
            except subprocess.TimeoutExpired:
                self.fail("pathological regex was not terminated")
            response = json.loads(result.stdout)
            self.assertFalse(response["success"])
            self.assertIn("timed out", response["message"].lower())

    def test_timed_out_worker_is_reaped(self):
        with tempfile.TemporaryDirectory() as name:
            (Path(name) / "data.txt").write_text("a" * 35 + "!\n", encoding="utf-8")
            spawned = []
            real_popen = subprocess.Popen

            def track(*args, **kwargs):
                process = real_popen(*args, **kwargs)
                spawned.append(process)
                return process

            with patch("agent_scan.tools.file.grep.subprocess.Popen", side_effect=track):
                response = grep("(a+)+$", context=ToolContext(folder=name))
            self.assertFalse(response["success"])
            self.assertEqual(len(spawned), 1)
            self.assertIsNotNone(spawned[0].poll(), "timed out worker is still alive")

    def test_unicode_and_invalid_regex(self):
        with tempfile.TemporaryDirectory() as name:
            (Path(name) / "说明.txt").write_text("中文搜索\n", encoding="utf-8")
            context = ToolContext(folder=name)
            result = grep("中文", context=context)
            self.assertTrue(result["success"])
            self.assertIn("中文搜索", result["matches"])
            self.assertFalse(grep("[", context=context)["success"])


if __name__ == "__main__":
    unittest.main()
