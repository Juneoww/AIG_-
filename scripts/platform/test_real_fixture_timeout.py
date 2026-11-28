"""功能：验证真实联验超时计时与有限诊断采集。
实现：模拟休眠跨越与 Docker 边界，并使用真实子进程检查超时。
输入：真实联验模块；输出：unittest 结果，不运行 Docker。
"""
import importlib.util
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    'real_fixture_timeout', Path(__file__).with_name('docker_real_v112_fixture_test.py'))
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class FakeProcess:
    def __init__(self):
        self.poll_count = 0
        self.returncode = 0
        self.killed = False

    def poll(self):
        self.poll_count += 1
        return None if self.poll_count <= 2 else 0

    def kill(self):
        self.killed = True

    def wait(self):
        return 0


class TimeoutTests(unittest.TestCase):
    def test_sleep_crossing_does_not_spend_awake_budget(self):
        process = FakeProcess()
        self.assertTrue(hasattr(FIXTURE, 'activity_time'), '缺少不计休眠活动时钟')
        with patch.object(FIXTURE, 'activity_time', side_effect=[10, 11, 12], create=True), \
             patch.object(FIXTURE.time, 'monotonic', side_effect=[0, 10000, 10001]), \
             patch.object(FIXTURE.time, 'sleep'), \
             patch.object(FIXTURE.subprocess, 'Popen', return_value=process):
            FIXTURE.run(['fake'], timeout=5)
        self.assertFalse(process.killed)

    def test_windows_clock_failure_fails_closed(self):
        self.assertTrue(hasattr(FIXTURE, 'activity_time'), '缺少不计休眠活动时钟')
        with patch.object(FIXTURE.os, 'name', 'nt'), \
             patch.object(FIXTURE, '_query_windows_awake_ticks', side_effect=OSError('clock unavailable'), create=True):
            with self.assertRaisesRegex(RuntimeError, '活动时间'):
                FIXTURE.activity_time()

    def test_real_child_is_terminated_on_awake_timeout(self):
        with self.assertRaises(TimeoutError):
            FIXTURE.run([sys.executable, '-c', 'import time; time.sleep(30)'], timeout=0.2)

    def test_timeout_collects_before_client_is_killed(self):
        process = FakeProcess()
        calls = []
        self.assertIn('on_timeout', inspect.signature(FIXTURE.run).parameters)
        with patch.object(FIXTURE, 'activity_time', side_effect=[0, 10], create=True), \
             patch.object(FIXTURE.subprocess, 'Popen', return_value=process):
            with self.assertRaises(TimeoutError):
                FIXTURE.run(['fake'], timeout=1,
                            on_timeout=lambda: calls.append(('collected', process.killed)))
        self.assertEqual(calls, [('collected', False)])
        self.assertTrue(process.killed)

    def test_clock_failure_after_start_terminates_child(self):
        process = FakeProcess()
        with patch.object(FIXTURE, 'activity_time', side_effect=[0, RuntimeError('活动时间不可用')]), \
             patch.object(FIXTURE.subprocess, 'Popen', return_value=process):
            with self.assertRaisesRegex(RuntimeError, '活动时间'):
                FIXTURE.run(['fake'])
        self.assertTrue(process.killed)

    def test_diagnostic_failure_does_not_hide_original_timeout(self):
        process = FakeProcess()
        with patch.object(FIXTURE, 'activity_time', side_effect=[0, 10]), \
             patch.object(FIXTURE.subprocess, 'Popen', return_value=process):
            with self.assertRaises(TimeoutError) as raised:
                FIXTURE.run(['fake'], timeout=1,
                            on_timeout=lambda: (_ for _ in ()).throw(ValueError('采集失败')))
        self.assertTrue(process.killed)
        self.assertIn('采集失败', ''.join(raised.exception.__notes__))

    def test_collection_is_bounded_and_targets_exact_container_id(self):
        self.assertTrue(hasattr(FIXTURE, 'collect_timeout_diagnostics'), '缺少超时诊断采集')
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(FIXTURE.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, b'collected')) as command:
                FIXTURE.collect_timeout_diagnostics('a' * 64, Path(tmp))
            args, kwargs = command.call_args
            self.assertEqual(args[0][:4], ['docker', 'exec', 'a' * 64, 'python3'])
            self.assertLessEqual(kwargs['timeout'], 60)
            snippet = args[0][-1]
            self.assertIn('AIG_ISOLATED_TEST_ONLY', snippet)
            self.assertIn('/proc/1/cmdline', snippet)
            self.assertIn('collect_failure_diagnostics', snippet)
            self.assertTrue((Path(tmp) / 'timeout-diagnostics.log').is_file())

    def test_diagnostics_reject_nonisolated_environment(self):
        with patch.dict(os.environ, {'AIG_ISOLATED_TEST_ONLY': '0'}):
            with self.assertRaisesRegex(RuntimeError, '隔离测试容器外'):
                exec(FIXTURE.TIMEOUT_DIAGNOSTIC_CODE, {})

    def test_diagnostics_snapshot_records_next_unfinished_stage(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / 'evidence'
            evidence.mkdir()
            (evidence / 'report.json').write_text(json.dumps({
                'real_source_healthy_agent_registered_and_knowledge_read': True,
                'platform_upgrade_preserves_history_rules_checker_and_installs_mcp': True,
            }), encoding='utf-8')
            cmdline = root / 'cmdline'
            cmdline.write_bytes(b'dockerd')
            called = []
            helper = types.ModuleType('run_real_v112_inside')
            helper.BASE = root / 'base'
            helper.collect_failure_diagnostics = lambda base, target: called.append((base, target))
            original_path = Path

            def path_factory(value):
                mapped = {'/evidence': evidence, '/proc/1/cmdline': cmdline}
                return mapped[value] if value in mapped else original_path(value)

            fake_pathlib = types.ModuleType('pathlib')
            fake_pathlib.Path = path_factory
            with patch.dict(os.environ, {'AIG_ISOLATED_TEST_ONLY': '1'}), \
                 patch.dict(sys.modules, {'run_real_v112_inside': helper, 'pathlib': fake_pathlib}), \
                 patch.object(sys, 'path', sys.path[:]):
                exec(FIXTURE.TIMEOUT_DIAGNOSTIC_CODE, {})
            self.assertEqual(called, [(helper.BASE, evidence)])
            snapshot = json.loads((evidence / 'timeout-stage.json').read_text(encoding='utf-8'))
            self.assertEqual(snapshot['status'], 'partial-live-snapshot')
            self.assertEqual(snapshot['next_required_stage'], 'rule_failure_after_swap_recovers_rules_and_services')

    def test_unfinished_report_does_not_block_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            evidence = root / 'evidence'
            evidence.mkdir()
            (evidence / 'report.json').write_text('{"partially-written":', encoding='utf-8')
            cmdline = root / 'cmdline'
            cmdline.write_bytes(b'dockerd')
            called = []
            helper = types.ModuleType('run_real_v112_inside')
            helper.BASE = root / 'base'
            helper.collect_failure_diagnostics = lambda base, target: called.append(True)
            original_path = Path

            def path_factory(value):
                mapped = {'/evidence': evidence, '/proc/1/cmdline': cmdline}
                return mapped[value] if value in mapped else original_path(value)

            fake_pathlib = types.ModuleType('pathlib')
            fake_pathlib.Path = path_factory
            with patch.dict(os.environ, {'AIG_ISOLATED_TEST_ONLY': '1'}), \
                 patch.dict(sys.modules, {'run_real_v112_inside': helper, 'pathlib': fake_pathlib}), \
                 patch.object(sys, 'path', sys.path[:]):
                try:
                    exec(FIXTURE.TIMEOUT_DIAGNOSTIC_CODE, {})
                except (ValueError, OSError) as error:
                    self.fail('未完成报告不能阻断诊断采集: ' + str(error))
            self.assertEqual(called, [True])
            snapshot = json.loads((evidence / 'timeout-stage.json').read_text(encoding='utf-8'))
            self.assertEqual(snapshot['report_status'], 'unreadable')

    def test_evidence_copy_timeout_is_bounded_and_recorded(self):
        self.assertTrue(hasattr(FIXTURE, 'copy_evidence'), '缺少有限等待的证据复制')
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(FIXTURE.subprocess, 'run', side_effect=subprocess.TimeoutExpired('docker cp', 45)) as command:
                self.assertFalse(FIXTURE.copy_evidence('a' * 64, Path(tmp)))
            self.assertLessEqual(command.call_args.kwargs['timeout'], 60)
            self.assertIn('超时', (Path(tmp) / 'evidence-copy-error.log').read_text(encoding='utf-8'))

    def test_cleanup_verifies_full_id_label_and_name_before_exact_removal(self):
        self.assertTrue(hasattr(FIXTURE, 'cleanup_owned_container'), '缺少受限容器清理')
        info = {'Id': 'b' * 64, 'Name': '/fixture-name',
                'Config': {'Labels': {'aig.fixture.owner': 'fixture-name'}}}
        inspect_result = subprocess.CompletedProcess([], 0, json.dumps([info]).encode())
        remove_result = subprocess.CompletedProcess([], 0, b'')
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(FIXTURE.subprocess, 'run', side_effect=[inspect_result, remove_result]) as command:
            self.assertTrue(FIXTURE.cleanup_owned_container('fixture-name', Path(tmp)))
            self.assertEqual(command.call_args_list[1].args[0], ['docker', 'rm', '-f', '-v', 'b' * 64])
            self.assertTrue(all(call.kwargs['timeout'] <= 60 for call in command.call_args_list))

    def test_cleanup_refuses_unproven_owner_and_unavailable_daemon(self):
        self.assertTrue(hasattr(FIXTURE, 'cleanup_owned_container'), '缺少受限容器清理')
        info = {'Id': 'b' * 64, 'Name': '/fixture-name',
                'Config': {'Labels': {'aig.fixture.owner': 'someone-else'}}}
        mismatch = subprocess.CompletedProcess([], 0, json.dumps([info]).encode())
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(FIXTURE.subprocess, 'run', return_value=mismatch) as command:
                self.assertFalse(FIXTURE.cleanup_owned_container('fixture-name', Path(tmp)))
                self.assertEqual(command.call_count, 1)
            with patch.object(FIXTURE.subprocess, 'run', side_effect=subprocess.TimeoutExpired('docker inspect', 45)) as command:
                self.assertFalse(FIXTURE.cleanup_owned_container('fixture-name', Path(tmp)))
                self.assertEqual(command.call_count, 1)
            self.assertTrue((Path(tmp) / 'cleanup-error.log').exists())

    def test_cleanup_refuses_changed_full_container_id(self):
        info = {'Id': 'b' * 64, 'Name': '/fixture-name',
                'Config': {'Labels': {'aig.fixture.owner': 'fixture-name'}}}
        inspected = subprocess.CompletedProcess([], 0, json.dumps([info]).encode())
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(FIXTURE.subprocess, 'run', return_value=inspected) as command:
            self.assertFalse(FIXTURE.cleanup_owned_container('fixture-name', Path(tmp), expected_id='c' * 64))
            self.assertEqual(command.call_count, 1)

    @unittest.skipUnless(os.name == 'nt', '需要 Windows 不计休眠活动时钟')
    def test_windows_activity_clock_is_available(self):
        self.assertTrue(hasattr(FIXTURE, 'activity_time'), '缺少不计休眠活动时钟')
        self.assertGreaterEqual(FIXTURE.activity_time(), 0)


if __name__ == '__main__':
    unittest.main()
