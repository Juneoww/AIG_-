"""验证 Agent 用户提示词传给扫描器但不写入常规日志。"""

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import agent_scan.main as entry


class PromptPrivacyTests(unittest.TestCase):
    def test_prompt_passes_to_scan_without_being_logged(self):
        secret = "private-user-instruction-92318"
        args = SimpleNamespace(aig_mode=True, prompt=secret, language="en", agent_provider="",
                               debug=False, skills="", repo="", output="")
        scanner = MagicMock()
        scanner.scan = AsyncMock(return_value={})
        scanner.dispatcher.close = AsyncMock()
        with patch.object(entry, "parse_args", return_value=args), \
             patch.object(entry, "resolve_runtime_override", return_value=("key", "model", "http://127.0.0.1:9")), \
             patch.object(entry, "LLM"), patch.object(entry, "LLMManager"), \
             patch.object(entry, "Agent", return_value=scanner), patch.object(entry.logger, "info") as info:
            asyncio.run(entry.main())
        self.assertIn(secret, scanner.scan.await_args.args[1])
        self.assertNotIn(secret, "\n".join(str(call) for call in info.call_args_list))


if __name__ == "__main__":
    unittest.main()
