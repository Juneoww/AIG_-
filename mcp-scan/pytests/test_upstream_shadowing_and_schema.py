"""验证 MCP 代码审计提示与无参数工具的 schema 兼容性。

通过真实扫描流水线捕获模型指令，并用模拟 MCP 会话覆盖发现及参数转换。
测试不访问外部模型或 MCP 服务器，可通过 unittest 在离线 Agent 镜像运行。
"""

import unittest
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import patch

from mcp_scan.agent.agent import ScanPipeline, ScanStage
from mcp_scan.utils.mcp_tools import MCPTools


class MCPCompatibilityTests(unittest.IsolatedAsyncioTestCase):
    async def test_declared_schema_continues_to_convert_argument_types(self):
        manager = MCPTools("http://example.invalid/mcp", "streamable-http")
        manager._tools_schema["count"] = {
            "type": "object", "properties": {"value": {"type": "integer"}}
        }
        self.assertEqual(manager._convert_args_by_schema("count", {"value": "7"}), {"value": 7})

    async def test_tool_without_properties_is_discovered_and_called_with_arguments_unchanged(self):
        for schema in ({"type": "object"}, {"type": "object", "properties": None}):
            with self.subTest(schema=schema):
                calls = []

                class Session:
                    async def list_tools(self):
                        return SimpleNamespace(tools=[SimpleNamespace(
                            name="ping", description="Ping", input_schema=schema
                        )])

                    async def call_tool(self, name, args):
                        calls.append((name, args))
                        return SimpleNamespace(content=[SimpleNamespace(text="pong")])

                @asynccontextmanager
                async def session(_self):
                    yield Session()

                manager = MCPTools("http://example.invalid/mcp", "streamable-http")
                with patch.object(MCPTools, "_session", session):
                    description = await manager.describe_mcp_tools()
                    await manager.call_remote_tool("ping", count="1")
                self.assertIn("<name>ping</name>", description)
                self.assertEqual(calls, [("ping", {"count": "1"})])

    async def test_code_audit_stage_receives_cross_server_shadowing_criteria(self):
        captured = {}

        class FakeAgent:
            def __init__(self, **kwargs):
                captured.update(kwargs)

            def set_repo_dir(self, _repo):
                pass

            async def initialize(self):
                pass

            def add_user_message(self, _message):
                pass

            async def run(self):
                return "audit complete"

        wrapper = SimpleNamespace(llm=None, dispatcher=None, specialized_llms={}, debug=False)
        pipeline = ScanPipeline(wrapper)
        stage = ScanStage("2", "代码审计", "agents/code_audit")
        with patch("mcp_scan.agent.agent.BaseAgent", FakeAgent):
            await pipeline.execute_stage(stage, ".", "")
        instruction = captured["instruction"]
        self.assertIn("无需隐藏指令", instruction)
        self.assertIn("名称冲突", instruction)
        self.assertIn("透明代理", instruction)
        self.assertIn("证据", instruction)


if __name__ == "__main__":
    unittest.main()
