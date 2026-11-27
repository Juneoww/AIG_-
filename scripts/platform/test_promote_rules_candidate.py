#!/usr/bin/env python3
"""验证规则入口晋级仅在两轮真实验收均通过后交付，并保持字节对应。"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import promote_rules_candidate as promote


class PromoteTest(unittest.TestCase):
    def test_failed_fixture_retains_only_bounded_diagnostics_and_never_promotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate, rules, delivery, output = self.fixture(root)
            failure = root / 'explicit-failure-evidence'
            def fixture(tools, source_rules, platform, package, evidence, formal):
                evidence.mkdir()
                (evidence / 'report.json').write_text('{"stage": true}')
                (evidence / 'rules-injected-failure.log').write_text('x' * (2 * 1024 * 1024) + ' actual failure')
                (evidence / 'diagnostics/work').mkdir(parents=True)
                (evidence / 'diagnostics/work/acceptance-0.log').write_text('runtime cause')
                (evidence / 'diagnostics/work/MAINTENANCE.txt').write_text('maintenance')
                (evidence / 'diagnostics/work/images.tar').write_bytes(b'exclude')
                (evidence / 'images.tar').write_bytes(b'large archive must not survive')
                raise RuntimeError('验收失败')
            with patch.object(promote, 'run_fixture', side_effect=fixture):
                with self.assertRaisesRegex(RuntimeError, '验收失败'):
                    promote.promote(candidate, rules, delivery, output, failure_evidence=failure)
            self.assertFalse(output.exists())
            self.assertEqual((failure / 'candidate-evidence/report.json').read_text(), '{"stage": true}')
            log = failure / 'candidate-evidence/rules-injected-failure.log'
            self.assertTrue(log.read_text().endswith(' actual failure'))
            self.assertLessEqual(log.stat().st_size, 1024 * 1024)
            self.assertFalse((failure / 'candidate-evidence/images.tar').exists())
            self.assertEqual((failure / 'candidate-evidence/diagnostics/work/acceptance-0.log').read_text(), 'runtime cause')
            self.assertTrue((failure / 'candidate-evidence/diagnostics/work/MAINTENANCE.txt').is_file())
            self.assertFalse((failure / 'candidate-evidence/diagnostics/work/images.tar').exists())
            self.assertFalse(list(root.glob('.aig-promotion-*')))

    def test_reject_existing_failure_evidence_without_touching_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate, rules, delivery, output = self.fixture(root)
            failure = root / 'existing'
            failure.mkdir()
            (failure / 'keep.txt').write_text('keep')
            with self.assertRaises(ValueError):
                promote.promote(candidate, rules, delivery, output, failure_evidence=failure)
            self.assertEqual((failure / 'keep.txt').read_text(), 'keep')
            self.assertFalse(output.exists())

    def test_formal_fixture_failure_retains_both_rounds_of_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            candidate, rules, delivery, output = self.fixture(root)
            failure = root / 'failure-evidence'
            def fixture(tools, source_rules, platform, package, evidence, formal):
                evidence.mkdir()
                report = {s: True for s in promote.REQUIRED_STAGES} if not formal else {'partial': True}
                (evidence / 'report.json').write_text(json.dumps(report))
                if formal:
                    (evidence / 'fixture.log').write_text('formal failure detail')
                    raise RuntimeError('正式验收失败')
            with patch.object(promote, 'run_fixture', side_effect=fixture):
                with self.assertRaisesRegex(RuntimeError, '正式验收失败'):
                    promote.promote(candidate, rules, delivery, output, failure_evidence=failure)
            self.assertFalse(output.exists())
            self.assertTrue((failure / 'candidate-evidence/report.json').is_file())
            self.assertEqual((failure / 'formal-evidence/fixture.log').read_text(), 'formal failure detail')

    def test_failed_candidate_never_delivers(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate, rules, delivery, output = self.fixture(Path(tmp))
            with patch.object(promote, 'run_fixture', side_effect=RuntimeError('验收失败')):
                with self.assertRaisesRegex(RuntimeError, '验收失败'):
                    promote.promote(candidate, rules, delivery, output)
            self.assertFalse(output.exists())
            self.assertFalse(list(Path(tmp).glob('.aig-promotion-*')))

    def test_both_runs_required_and_exact_guard_difference(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate, rules, delivery, output = self.fixture(Path(tmp))
            calls = []
            def fixture(tools, source_rules, platform, package, evidence, formal):
                calls.append(formal)
                evidence.mkdir()
                (evidence / 'report.json').write_text(json.dumps({s: True for s in promote.REQUIRED_STAGES}))
            with patch.object(promote, 'run_fixture', side_effect=fixture):
                promote.promote(candidate, rules, delivery, output)
            self.assertEqual(calls, [False, True])
            before = (candidate / promote.SCRIPT).read_bytes()
            after = (output / promote.SCRIPT).read_bytes()
            expected = before.replace(promote.GUARD, b'', 1)
            for old, new in promote.TEXT_REPLACEMENTS:
                expected = expected.replace(old, new, 1)
            self.assertEqual(expected, after)
            self.assertEqual((candidate / promote.RESOURCE).read_bytes(), (output / promote.RESOURCE).read_bytes())
            self.assertNotIn(b'AIG_ISOLATED_TEST_ONLY', after)
            record = json.loads((output / 'PROMOTION-RECORD.json').read_text(encoding='utf-8'))
            for name in ('candidate', 'formal'):
                self.assertEqual(record[name + '_report_sha256'], hashlib.sha256((output / (name + '-evidence') / 'report.json').read_bytes()).hexdigest())

    def test_missing_report_stage_never_delivers(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate, rules, delivery, output = self.fixture(Path(tmp))
            def fixture(tools, source_rules, platform, package, evidence, formal):
                evidence.mkdir()
                (evidence / 'report.json').write_text('{}')
            with patch.object(promote, 'run_fixture', side_effect=fixture):
                with self.assertRaisesRegex(ValueError, '阶段'):
                    promote.promote(candidate, rules, delivery, output)
            self.assertFalse(output.exists())

    def test_mutated_baseline_never_delivers(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate, rules, delivery, output = self.fixture(Path(tmp))
            def fixture(tools, source_rules, platform, package, evidence, formal):
                evidence.mkdir()
                (evidence / 'report.json').write_text(json.dumps({s: True for s in promote.REQUIRED_STAGES}))
                source_rules.write_bytes(b'changed during test')
            with patch.object(promote, 'run_fixture', side_effect=fixture):
                with self.assertRaisesRegex(ValueError, '输入'):
                    promote.promote(candidate, rules, delivery, output)
            self.assertFalse(output.exists())

    def test_formal_failure_never_delivers(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate, rules, delivery, output = self.fixture(Path(tmp))
            def fixture(tools, source_rules, platform, package, evidence, formal):
                if formal:
                    raise RuntimeError('正式验收失败')
                evidence.mkdir()
                (evidence / 'report.json').write_text(json.dumps({s: True for s in promote.REQUIRED_STAGES}))
            with patch.object(promote, 'run_fixture', side_effect=fixture):
                with self.assertRaisesRegex(RuntimeError, '正式验收失败'):
                    promote.promote(candidate, rules, delivery, output)
            self.assertFalse(output.exists())

    @staticmethod
    def fixture(root):
        candidate, delivery, output = root / 'candidate', root / 'delivery', root / 'output'
        candidate.mkdir(); delivery.mkdir()
        rules = root / 'rules.tgz'; rules.write_bytes(b'baseline')
        (delivery / 'platform.sh').write_bytes(b'platform')
        script = b'#!/usr/bin/env bash\n' + promote.GUARD + b'\n'.join(old for old, _ in promote.TEXT_REPLACEMENTS) + b'\n'
        resource = b'fixture-resource'
        (candidate / promote.SCRIPT).write_bytes(script)
        (candidate / promote.RESOURCE).write_bytes(resource)
        digest = lambda b: hashlib.sha256(b).hexdigest()
        (candidate / 'TEST-ONLY-RECORD.json').write_text(json.dumps({'status': 'isolated-test-only', 'script_sha256': digest(script), 'resource_sha256': digest(resource)}))
        return candidate, rules, delivery, output


if __name__ == '__main__':
    unittest.main()
