"""功能：验证真实镜像联验夹具的受控现场构造。
实现：模拟 Docker 与数据库边界，核对夹具写入用户和编排行为。
输入：仓库内夹具模块；输出：标准 unittest 结果，无外部服务或文件修改。
"""

import importlib.util
import ast
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch


PLATFORM = Path(__file__).resolve().parent
sys.path.insert(0, str(PLATFORM))
SPEC = importlib.util.spec_from_file_location("real_v112_fixture", PLATFORM / "fixture/run_real_v112_inside.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class BaselineFixtureTests(unittest.TestCase):
    def test_failure_diagnostics_collect_bounded_logs_and_maintenance_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            base, evidence = root / 'aig', root / 'evidence'
            work = base / '.aig-rule-contract.test'
            (work / 'nested').mkdir(parents=True)
            (work / 'candidate').mkdir()
            evidence.mkdir()
            (work / 'acceptance-0.log').write_bytes(b'x' * (2 * 1024 * 1024) + b' failure tail')
            (work / 'nested/state.json').write_text('{"state":"failure"}')
            (work / 'MAINTENANCE.txt').write_text('maintenance record')
            (work / 'candidate/secret.json').write_text('excluded rules data')
            (work / 'image.tar').write_bytes(b'excluded image')
            (base / '.rules-platform-handoff.json').write_text('{"phase":"failed"}')
            FIXTURE.collect_failure_diagnostics(base, evidence)
            target = evidence / 'diagnostics/.aig-rule-contract.test'
            self.assertTrue((target / 'acceptance-0.log').read_bytes().endswith(b' failure tail'))
            self.assertLessEqual((target / 'acceptance-0.log').stat().st_size, 1024 * 1024)
            self.assertTrue((target / 'nested/state.json').is_file())
            self.assertTrue((target / 'MAINTENANCE.txt').is_file())
            self.assertTrue((evidence / 'diagnostics/.rules-platform-handoff.json').is_file())
            self.assertFalse((target / 'candidate').exists())
            self.assertFalse((target / 'image.tar').exists())

    def test_missing_fault_marker_includes_actual_output_tail(self):
        output = 'X' * 15000 + '\n真实规则入口失败原因'
        with self.assertRaisesRegex(RuntimeError, '真实规则入口失败原因') as caught:
            FIXTURE.require_fault_marker(output)
        self.assertLess(len(str(caught.exception)), 14000)

    def test_each_reported_service_phase_checks_live_agent(self):
        source = (PLATFORM / "fixture/run_real_v112_inside.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        labels = {
            "real_source_healthy_agent_registered_and_knowledge_read",
            "platform_upgrade_preserves_history_rules_checker_and_installs_mcp",
            "rule_failure_after_swap_recovers_rules_and_services",
            "rule_update_and_repeat",
            "platform_rollback_after_rules_update",
        }
        live_checked = False
        seen = set()
        for node in main.body:
            if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
                continue
            call = node.value
            if isinstance(call.func, ast.Name) and call.func.id == "wait_live_agent":
                live_checked = True
            if isinstance(call.func, ast.Name) and call.func.id == "stage" and call.args and isinstance(call.args[0], ast.Constant):
                label = call.args[0].value
                if label in labels:
                    self.assertTrue(live_checked, label)
                    seen.add(label)
                    live_checked = False
        self.assertEqual(seen, labels)

    def test_setup_creates_checker_fixture_as_agent(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary) / "aig"
            root = base / "v1.1.1"
            seen = []

            def fake_run(args, *unused, **kwargs):
                args = list(map(str, args))
                if args[:2] == ["docker", "exec"]:
                    seen.append(args)
                    self.assertEqual(args[2:4], ["--user", "1000:1000"])
                if args[:2] == ["docker", "logs"]:
                    return "Agent注册成功"
                return ""

            database = MagicMock()
            with patch.object(FIXTURE, "BASE", base), patch.object(FIXTURE, "ROOT", root), \
                 patch.object(FIXTURE, "run", side_effect=fake_run), \
                 patch.object(FIXTURE, "restore_rules"), patch.object(FIXTURE.shutil, "copyfile"), \
                 patch.object(FIXTURE.sqlite3, "connect", return_value=database), \
                 patch.object(FIXTURE.p, "inspect", return_value={"State": {"Health": {"Status": "healthy"}}}), \
                 patch.object(FIXTURE.d, "discover_pair", return_value={}):
                FIXTURE.setup()
            self.assertEqual(len(seen), 1)

    def test_rule_lifecycle_keeps_default_official_deletion_guard(self):
        source = (PLATFORM / "fixture/run_real_v112_inside.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        calls = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name) or node.func.id != "entry":
                continue
            if len(node.args) < 2 or not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[1], ast.List):
                continue
            label = node.args[0].value
            if label in {"rules-injected-failure", "rules-update", "rules-repeat"}:
                calls[label] = [value.value for value in node.args[1].elts if isinstance(value, ast.Constant)]
        self.assertEqual(set(calls), {"rules-injected-failure", "rules-update", "rules-repeat"})
        for label, arguments in calls.items():
            self.assertNotIn("--allow-official-deletions", arguments, label)


if __name__ == "__main__":
    unittest.main()
