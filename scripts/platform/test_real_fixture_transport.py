"""功能：验证真实镜像联验归档的只读传输和异常清理。
实现：模拟 Docker 边界，检查归档生命周期、挂载权限和所有权清理。
输入：仓库内真实联验入口；输出：标准 unittest 结果，不调用 Docker。
"""
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch


PLATFORM = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("real_fixture_transport", PLATFORM / "docker_real_v112_fixture_test.py")
FIXTURE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURE)


class TransportTests(unittest.TestCase):
    def exercise_transport(self, fail_load=False, fail_cleanup=False, fail_copy=False):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rules = root / "rules.tar.gz"
            rules.write_bytes(b"rules")
            events = []
            saved = {}

            def run(args, **kwargs):
                args = list(map(str, args))
                events.append(args)
                if args[1:3] == ["image", "inspect"]:
                    return json.dumps([{"Id": FIXTURE.IMAGES[args[3]]}])
                if args[1] == "save":
                    archive = Path(args[args.index("-o") + 1])
                    archive.write_bytes(b"images")
                    saved["archive"] = archive
                elif args[1] == "run":
                    self.assertIn("archive", saved, "归档应在容器启动前准备")
                    saved["name"] = args[args.index("--name") + 1]
                    self.assertIn('--entrypoint', args, '必须显式启用隔离 overlay2 daemon')
                    self.assertEqual(args[args.index('--entrypoint') + 1], 'dockerd')
                    self.assertEqual(args[-4:], ['aig-dual-harness:task-v112',
                                                 '--host=unix:///var/run/docker.sock',
                                                 '--storage-driver=overlay2', '--iptables=true'])
                    mounts = [args[i + 1] for i, value in enumerate(args) if value == "--mount"]
                    self.assertIn(f'type=bind,src={saved["archive"].parent},dst=/images,readonly', mounts)
                elif args[1] == "inspect":
                    return json.dumps([{"Id": "a" * 64, "HostConfig": {"NetworkMode": "none"}, "Mounts": [
                        {"Type": "bind", "Destination": "/images", "RW": False},
                        {"Type": "volume", "Destination": "/var/lib/docker", "RW": True},
                    ]}])
                elif args[1:3] == ["exec", saved.get("name")]:
                    if "load" in args:
                        self.assertEqual(args[-2:], ["-i", "/images/images.tar"])
                        if fail_load:
                            raise RuntimeError("注入导入失败")
                return ""

            def subprocess_run(args, **kwargs):
                args = list(map(str, args))
                events.append(args)
                if args[1] == "inspect":
                    info = {'Id': 'a' * 64, 'Name': '/' + saved['name'],
                            'Config': {'Labels': {'aig.fixture.owner': 'other' if fail_cleanup else saved['name']}}}
                    return type("Result", (), {"returncode": 0, "stdout": json.dumps([info]).encode()})()
                if args[1] == "rm":
                    self.assertTrue(saved["archive"].exists(), "先删除容器，再清理挂载目录")
                if args[1] == 'cp' and fail_copy:
                    return type('Result', (), {'returncode': 1, 'stdout': b'copy failed'})()
                return type("Result", (), {"returncode": 0, "stdout": b""})()

            argv = ["fixture", "--rules", str(rules), "--baseline-only", "--evidence", str(root / "evidence")]
            with patch.object(sys, "argv", argv), patch.object(FIXTURE, "run", side_effect=run), \
                 patch.object(FIXTURE.subprocess, "run", side_effect=subprocess_run):
                if fail_load:
                    with self.assertRaisesRegex(RuntimeError, "注入导入失败") as raised:
                        FIXTURE.main()
                    if fail_cleanup:
                        self.assertIn('清理失败', ''.join(raised.exception.__notes__))
                elif fail_cleanup:
                    with self.assertRaisesRegex(RuntimeError, '隔离容器清理失败'):
                        FIXTURE.main()
                elif fail_copy:
                    with self.assertRaisesRegex(RuntimeError, '证据复制失败'):
                        FIXTURE.main()
                else:
                    FIXTURE.main()
            self.assertEqual(saved["archive"].exists(), fail_cleanup,
                             '容器身份无法确认时保留仍可能被挂载的归档')
            self.assertEqual(any(args[1:4] == ["rm", "-f", "-v"] for args in events), not fail_cleanup)
            self.assertFalse(any(args[1] == "cp" and ":/images.tar" in args[-1] for args in events))

    def test_read_only_mount_and_cleanup_on_success(self):
        self.exercise_transport()

    def test_read_only_mount_and_cleanup_on_load_failure(self):
        self.exercise_transport(fail_load=True)

    def test_cleanup_failure_is_nonzero_and_keeps_archive(self):
        self.exercise_transport(fail_cleanup=True)

    def test_cleanup_failure_does_not_hide_original_failure(self):
        self.exercise_transport(fail_load=True, fail_cleanup=True)

    def test_evidence_copy_failure_is_nonzero_but_container_is_cleaned(self):
        self.exercise_transport(fail_copy=True)


if __name__ == "__main__":
    unittest.main()
