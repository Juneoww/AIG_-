"""规则更新与平台回执交接的离线事务回归测试。"""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


PATH = Path(__file__).with_name('rules_platform_handoff.py')


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.marker = self.root / 'marker.json'
        self.receipt = self.root / 'receipt.json'
        self.mirror = self.root / 'mirror.json'
        self.journal = self.root / 'journal.json'
        self.old = 'a' * 64
        self.new = 'b' * 64
        self.agent = 'c' * 64
        self.web = {'Id': self.old, 'Image': 'sha256:' + '1' * 64}
        self.worker = {'Id': self.agent, 'Image': 'sha256:' + '2' * 64}
        state = {'version': 'v1.1.2', 'operation': 'upgrade', 'phase': 'complete',
                 'backup': str(self.root), 'new_web': self.web, 'new_agent': self.worker,
                 'config_after': {'compose': '123'}, 'manifest': {'source_commit': 'x'}}
        marker = {'new_web': self.web, 'new_agent': self.worker,
                  'dual_patch': {'backup': str(self.root)}}
        self.marker.write_text(json.dumps(marker), encoding='utf-8')
        for path in (self.receipt, self.mirror):
            path.write_text(json.dumps(state), encoding='utf-8')
        if not PATH.is_file():
            self.mod = None
            return
        spec = importlib.util.spec_from_file_location('rules_platform_handoff', PATH)
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)
        locks = patch.object(self.mod, '_require_locks')
        locks.start()
        self.addCleanup(locks.stop)

    def module(self):
        self.assertIsNotNone(self.mod, '缺少受控规则/平台回执交接模块')
        return self.mod

    def prepare(self):
        return self.module().prepare(self.marker, self.receipt, self.mirror, self.journal,
                                     self.web, self.worker, {'compose': '123'})

    def test_prepare_requires_matching_receipt_and_records_old_identity(self):
        state = self.prepare()
        self.assertEqual(state['old_web']['Id'], self.old)
        self.assertTrue(self.journal.is_file())
        with self.assertRaises(ValueError):
            self.prepare()

    def test_commit_updates_all_receipts_after_validated_proof(self):
        self.prepare()
        self.module().commit(self.journal, {'Id': self.new, 'Image': self.web['Image']},
                             self.worker, {'compose': '123'}, lambda: True)
        for path in (self.marker, self.receipt, self.mirror):
            self.assertEqual(json.loads(path.read_text())['new_web']['Id'], self.new)
        self.assertFalse(self.journal.exists())

    def test_unverified_or_changed_configuration_never_changes_receipts(self):
        self.prepare()
        before = [p.read_bytes() for p in (self.marker, self.receipt, self.mirror)]
        with self.assertRaises(ValueError):
            self.module().commit(self.journal, {'Id': self.new, 'Image': self.web['Image']},
                                 self.worker, {'compose': 'wrong'}, lambda: True)
        with self.assertRaises(ValueError):
            self.module().commit(self.journal, {'Id': self.new, 'Image': self.web['Image']},
                                 self.worker, {'compose': '123'}, lambda: False)
        self.assertEqual(before, [p.read_bytes() for p in (self.marker, self.receipt, self.mirror)])

    def test_partial_write_can_resume_but_conflicting_change_is_rejected(self):
        self.prepare()
        def crash(index):
            if index == 1:
                raise RuntimeError('模拟断电')
        new = {'Id': self.new, 'Image': self.web['Image']}
        with self.assertRaises(RuntimeError):
            self.module().commit(self.journal, new, self.worker, {'compose': '123'}, lambda: True, crash)
        self.receipt.write_text('{"unexpected": true}', encoding='utf-8')
        with self.assertRaises(ValueError):
            self.module().commit(self.journal, new, self.worker, {'compose': '123'}, lambda: True)
        self.assertTrue(self.journal.exists())

    def test_resume_after_first_write_completes_same_transaction(self):
        self.prepare()
        def crash(index):
            if index == 1:
                raise RuntimeError('模拟断电')
        new = {'Id': self.new, 'Image': self.web['Image']}
        with self.assertRaises(RuntimeError):
            self.module().commit(self.journal, new, self.worker, {'compose': '123'}, lambda: True, crash)
        self.module().commit(self.journal, new, self.worker, {'compose': '123'}, lambda: True)
        self.assertFalse(self.journal.exists())
        for path in (self.marker, self.receipt, self.mirror):
            self.assertEqual(json.loads(path.read_text())['new_web']['Id'], self.new)

    def test_mismatching_agent_or_receipt_is_rejected(self):
        state = json.loads(self.mirror.read_text())
        state['new_agent']['Id'] = 'd' * 64
        self.mirror.write_text(json.dumps(state), encoding='utf-8')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.journal.exists())


@unittest.skipUnless(os.name == 'posix', 'flock 仅支持 Linux')
class LinuxLockTest(unittest.TestCase):
    def test_open_descriptors_without_flock_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            code = '''
import importlib.util, os, pathlib, sys
spec = importlib.util.spec_from_file_location("handoff", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
root = pathlib.Path(sys.argv[2]); paths = [root / "one", root / "two"]
fds = [os.open(p, os.O_CREAT | os.O_RDWR, 0o600) for p in paths]
m._LOCK_PATHS = tuple(zip(fds, map(str, paths)))
try:
    m._require_locks()
except (ValueError, BlockingIOError):
    pass
else:
    raise AssertionError("unlocked descriptors must not pass as inherited locks")
'''
            result = subprocess.run([sys.executable, '-c', code, str(PATH), directory],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_inherited_locks_and_competing_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            code = '''
import fcntl, importlib.util, os, pathlib, sys
spec = importlib.util.spec_from_file_location("handoff", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
root = pathlib.Path(sys.argv[2]); first = root / "one"; second = root / "two"
first.touch(); second.touch()
m._LOCK_PATHS = ((9, str(first)), (8, str(second)))
one = os.open(first, os.O_RDWR); two = os.open(second, os.O_RDWR)
os.dup2(one, 9); os.dup2(two, 8)
fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB); fcntl.flock(8, fcntl.LOCK_EX | fcntl.LOCK_NB)
m._require_locks()
fcntl.flock(9, fcntl.LOCK_UN)
other = os.open(first, os.O_RDWR); fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
try:
    m._require_locks()
except (ValueError, BlockingIOError):
    pass
else:
    raise AssertionError("another owner must block handoff")
'''
            result = subprocess.run([sys.executable, '-c', code, str(PATH), directory],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_inherited_open_description_and_competing_process(self):
        import fcntl
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory) / name for name in ('one', 'two')]
            fds = [os.open(path, os.O_CREAT | os.O_RDWR, 0o600) for path in paths]
            self.addCleanup(lambda: [os.close(fd) for fd in fds])
            for fd in fds:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            code = '''
import importlib.util, os, sys
spec = importlib.util.spec_from_file_location("handoff", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
m._LOCK_PATHS = ((int(sys.argv[2]), sys.argv[3]), (int(sys.argv[4]), sys.argv[5]))
if sys.argv[6] == "competitor":
    m._LOCK_PATHS = tuple((os.open(path, os.O_RDWR), path) for _, path in m._LOCK_PATHS)
    try:
        m._require_locks()
    except ValueError:
        pass
    else:
        raise AssertionError("competitor descriptors must not inherit another owner's locks")
else:
    m._require_locks()
'''
            args = [sys.executable, '-c', code, str(PATH), str(fds[0]), str(paths[0]),
                    str(fds[1]), str(paths[1])]
            for mode in ('inherited', 'competitor'):
                result = subprocess.run(args + [mode], pass_fds=fds, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
