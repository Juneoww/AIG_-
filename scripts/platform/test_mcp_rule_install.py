#!/usr/bin/env python3
"""功能：检验 MCP 知识规则的增量安装、冲突保护和有条件撤销。
实现：使用独立临时 data 目录验证真实文件操作与安全拒绝，不访问部署目录。
输入：同仓固定规则和安装模块；输出：unittest 结果；依赖：Linux Python 3 标准库。
"""
import importlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

try:
    installer = importlib.import_module('mcp_rule_install')
except ModuleNotFoundError as exc:
    if exc.name != 'mcp_rule_install':
        raise
    installer = None

RULE = Path(__file__).resolve().parents[2] / 'data/mcp/mcp_tool_shadowing.yaml'


class MCPRuleInstallTest(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(installer, '缺少 MCP 规则安装器')
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data = Path(self.temp.name) / 'data'
        self.rules = self.data / 'mcp'
        self.rules.mkdir(parents=True)
        self.payload = RULE.read_bytes()

    def test_first_install_then_repeat_preserves_original(self):
        plan = installer.plan(self.data, self.payload)
        self.assertEqual(plan['status'], 'ready')
        self.assertEqual(list(self.rules.iterdir()), [])
        result = installer.install(self.data, self.payload)
        path = self.rules / 'mcp_tool_shadowing.yaml'
        self.assertEqual(result['status'], 'installed')
        self.assertEqual(path.read_bytes(), self.payload)
        repeated = installer.install(self.data, self.payload)
        self.assertEqual(repeated['status'], 'conflict')
        self.assertEqual(path.read_bytes(), self.payload)
        self.assertEqual(result['inode'], path.stat().st_ino)

    def test_existing_repository_rules_do_not_block_install(self):
        for source in RULE.parent.glob('*.yaml'):
            if source.name != RULE.name:
                (self.rules / source.name).write_bytes(source.read_bytes())
        before = {path.name: path.read_bytes() for path in self.rules.iterdir()}
        result = installer.install(self.data, self.payload)
        self.assertEqual(result['status'], 'installed')
        self.assertEqual({name: (self.rules / name).read_bytes() for name in before}, before)

    def test_unrelated_complex_yaml_does_not_allow_uncertain_id(self):
        existing = self.rules / 'custom.yaml'
        existing.write_text('info:\n  id: &some_id mcp_tool_shadowing\n', encoding='utf-8')
        result = installer.plan(self.data, self.payload)
        self.assertEqual(result['status'], 'conflict')
        self.assertEqual(result['conflicts'][0]['reason'], 'unverifiable_id')

    def test_quoted_duplicate_info_key_is_not_ignored(self):
        existing = self.rules / 'custom.yaml'
        existing.write_text('info:\n  id: other\n"info": {id: mcp_tool_shadowing}\n', encoding='utf-8')
        self.assertEqual(installer.plan(self.data, self.payload)['status'], 'conflict')

    def test_escaped_duplicate_id_key_is_not_ignored(self):
        existing = self.rules / 'custom.yaml'
        existing.write_text('info:\n  id: other\n  "\\u0069d": mcp_tool_shadowing\n', encoding='utf-8')
        self.assertEqual(installer.plan(self.data, self.payload)['status'], 'conflict')

    def test_failed_atomic_link_does_not_leave_temp_or_target(self):
        with patch.object(installer.os, 'link', side_effect=OSError('injected error')):
            with self.assertRaises(OSError):
                installer.install(self.data, self.payload)
        self.assertEqual(list(self.rules.iterdir()), [])

    def test_replaced_temporary_file_is_never_treated_as_own(self):
        original_link = os.link
        def replace_then_link(source, destination, **kwargs):
            path = self.rules / source
            path.unlink()
            path.write_bytes(b'user data')
            return original_link(source, destination, **kwargs)
        with patch.object(installer.os, 'link', side_effect=replace_then_link):
            with self.assertRaises(ValueError):
                installer.install(self.data, self.payload)
        self.assertEqual((self.rules / 'mcp_tool_shadowing.yaml').read_bytes(), b'user data')

    def test_changed_content_at_publish_is_not_recorded_as_installed(self):
        original_link = os.link
        def link_then_modify(source, destination, **kwargs):
            result = original_link(source, destination, **kwargs)
            (self.rules / destination).write_bytes(b'user data')
            return result
        with patch.object(installer.os, 'link', side_effect=link_then_modify):
            with self.assertRaises(ValueError):
                installer.install(self.data, self.payload)
        self.assertEqual((self.rules / 'mcp_tool_shadowing.yaml').read_bytes(), b'user data')

    def test_different_file_with_same_id_is_preserved(self):
        existing = self.rules / 'custom.yaml'
        original = b'info:\n  id: "mcp_tool_shadowing"\n  name: local\n'
        existing.write_bytes(original)
        result = installer.install(self.data, self.payload)
        self.assertEqual(result['status'], 'conflict')
        self.assertEqual(existing.read_bytes(), original)
        self.assertFalse((self.rules / 'mcp_tool_shadowing.yaml').exists())

    def test_nested_file_with_same_id_is_detected(self):
        nested = self.rules / 'private'
        nested.mkdir()
        (nested / 'custom.yaml').write_text('info:\n  id: mcp_tool_shadowing\n', encoding='utf-8')
        self.assertEqual(installer.plan(self.data, self.payload)['status'], 'conflict')

    def test_rollback_refuses_metadata_change(self):
        result = installer.install(self.data, self.payload)
        target = self.rules / 'mcp_tool_shadowing.yaml'
        target.chmod(0o600)
        self.assertEqual(installer.rollback(self.data, result)['status'], 'conflict')
        self.assertTrue(target.exists())

    def test_ambiguous_yaml_identity_fails_closed(self):
        existing = self.rules / 'aliased.yaml'
        existing.write_text('info: {id: "mcp_tool_\\u0073hadowing"}\n', encoding='utf-8')
        result = installer.install(self.data, self.payload)
        self.assertEqual(result['status'], 'conflict')
        self.assertFalse((self.rules / 'mcp_tool_shadowing.yaml').exists())

    def test_rollback_removes_only_installed_unchanged_file(self):
        result = installer.install(self.data, self.payload)
        self.assertEqual(installer.rollback(self.data, result)['status'], 'removed')
        self.assertFalse((self.rules / 'mcp_tool_shadowing.yaml').exists())
        self.assertEqual(installer.rollback(self.data, result)['status'], 'already_absent')

    def test_rollback_refuses_changed_content(self):
        result = installer.install(self.data, self.payload)
        target = self.rules / 'mcp_tool_shadowing.yaml'
        target.write_bytes(b'user modification')
        self.assertEqual(installer.rollback(self.data, result)['status'], 'conflict')
        self.assertEqual(target.read_bytes(), b'user modification')

    def test_rollback_refuses_replaced_inode_even_same_content(self):
        result = installer.install(self.data, self.payload)
        target = self.rules / 'mcp_tool_shadowing.yaml'
        replacement = self.rules / 'replacement'
        replacement.write_bytes(self.payload)
        replacement.replace(target)
        self.assertEqual(installer.rollback(self.data, result)['status'], 'conflict')
        self.assertEqual(target.read_bytes(), self.payload)

    def test_rule_payload_must_match_fixed_digest(self):
        with self.assertRaises(ValueError):
            installer.install(self.data, self.payload + b'\n')
        self.assertEqual(list(self.rules.iterdir()), [])

    def test_symlinked_rule_directory_or_existing_rule_rejected(self):
        self.rules.rmdir()
        outside = Path(self.temp.name) / 'outside'
        outside.mkdir()
        self.rules.symlink_to(outside, target_is_directory=True)
        with self.assertRaises((ValueError, OSError)):
            installer.install(self.data, self.payload)
        self.rules.unlink()
        self.rules.mkdir()
        (self.rules / 'other.yaml').symlink_to(outside / 'other.yaml')
        with self.assertRaises((ValueError, OSError)):
            installer.install(self.data, self.payload)
        self.assertEqual(list(outside.iterdir()), [])

    def test_install_requires_existing_real_data_directory(self):
        self.rules.rmdir()
        with self.assertRaises((ValueError, OSError)):
            installer.install(self.data, self.payload)
        self.assertFalse(self.rules.exists())

    def test_failed_temp_create_does_not_delete_existing_file(self):
        existing = self.rules / '.aig-mcp-fixed'
        existing.write_bytes(b'user content')
        with patch.object(installer.uuid, 'uuid4') as generate:
            generate.return_value.hex = 'fixed'
            with self.assertRaises(FileExistsError):
                installer.install(self.data, self.payload)
        self.assertEqual(existing.read_bytes(), b'user content')


if __name__ == '__main__':
    unittest.main()
