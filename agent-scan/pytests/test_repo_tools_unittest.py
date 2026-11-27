"""验证 Agent 扫描的源码读取工具及其仓库边界。"""

import asyncio
import tempfile
import unittest
from pathlib import Path

import agent_scan.tools  # noqa: F401
from agent_scan.tools.dispatcher import ToolDispatcher
from agent_scan.utils.tool_context import ToolContext


class RepoToolTests(unittest.TestCase):
    def test_reads_repository_files_and_rejects_parent_traversal(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            repo = base / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("def safe(): pass\n", encoding="utf-8")
            (base / "secret.txt").write_text("outside-secret", encoding="utf-8")
            dispatcher = ToolDispatcher()
            ctx = ToolContext(folder=str(repo))

            async def check():
                allowed = await dispatcher.call_tool("read_file", {"file_path": "app.py"}, ctx)
                denied = await dispatcher.call_tool("read_file", {"file_path": "../secret.txt"}, ctx)
                self.assertIn("def safe", allowed)
                self.assertNotIn("outside-secret", denied)
                self.assertIn("<success>False</success>", denied)

            asyncio.run(check())


if __name__ == "__main__":
    unittest.main()
