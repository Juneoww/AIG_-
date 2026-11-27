"""验证离线补丁构建上下文只包含允许交付的运行文件。"""

import importlib.util
import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path


SPEC = importlib.util.spec_from_file_location("build_v112", Path(__file__).with_name("build-v112-images.py"))
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class BuildContextTests(unittest.TestCase):
    def test_runtime_copy_excludes_cache(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "__init__.py").write_text("", encoding="utf-8")
            (source / "schema.xml").write_text("<tool/>", encoding="utf-8")
            (source / "__pycache__").mkdir()
            (source / "__pycache__" / "old.pyc").write_bytes(b"old")
            destination = root / "destination"
            MODULE.copy_runtime_tree(source, destination)
            self.assertTrue((destination / "schema.xml").is_file())
            self.assertFalse((destination / "__pycache__").exists())

    def test_runtime_copy_rejects_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            link = source / "link"
            try:
                link.symlink_to(root, target_is_directory=True)
            except OSError:
                self.skipTest("当前操作系统不允许创建符号链接")
            with self.assertRaises(ValueError):
                MODULE.copy_runtime_tree(source, root / "second")

    def test_runtime_copy_includes_only_explicit_tracked_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir()
            (source / "main.py").write_text("pass\n", encoding="utf-8")
            (source / "private.log").write_text("private", encoding="utf-8")
            MODULE.copy_runtime_tree(source, root / "destination", tracked=["main.py"])
            self.assertTrue((root / "destination" / "main.py").is_file())
            self.assertFalse((root / "destination" / "private.log").exists())

    def test_checks_every_saved_image_layer_for_rule_files(self):
        def write_image(path, member_name, link_target=None):
            layer = io.BytesIO()
            with tarfile.open(fileobj=layer, mode="w") as archive:
                entry = tarfile.TarInfo(member_name)
                if link_target:
                    entry.type = tarfile.SYMTYPE
                    entry.linkname = link_target
                    archive.addfile(entry)
                else:
                    entry.size = 1
                    archive.addfile(entry, io.BytesIO(b"x"))
            with tarfile.open(path, mode="w") as archive:
                for name, data in (("manifest.json", json.dumps([{"Layers": ["layer.tar"]}]).encode()),
                                   ("layer.tar", layer.getvalue())):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(data)
                    archive.addfile(entry, io.BytesIO(data))

        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "image.tar"
            write_image(image, "app/runtime/file.py")
            MODULE.assert_no_infra_rules(image)
            write_image(image, "app/data/vuln/hidden.yaml")
            with self.assertRaises(ValueError):
                MODULE.assert_no_infra_rules(image)
            write_image(image, "app/other/link", "/app/data/fingerprints")
            with self.assertRaises(ValueError):
                MODULE.assert_no_infra_rules(image)
            write_image(image, "app/data", "/external-rules")
            with self.assertRaises(ValueError):
                MODULE.assert_no_infra_rules(image)

    def test_snapshot_rejects_archive_traversal(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "source.tar"
            with tarfile.open(archive, "w") as source:
                info = tarfile.TarInfo("../outside")
                info.size = 1
                source.addfile(info, io.BytesIO(b"x"))
            with self.assertRaises(ValueError):
                MODULE.extract_git_archive(archive, root / "snapshot")
            self.assertFalse((root / "outside").exists())


if __name__ == "__main__":
    unittest.main()
