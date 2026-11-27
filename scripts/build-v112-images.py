#!/usr/bin/env python3
"""功能：从固定的已交付双服务镜像构建 v1.1.2 离线补丁镜像。
实现：验证源码和父镜像身份，隔离编译并只复制白名单运行文件，核验后导出。
输入：干净的源码提交、本地固定父镜像、Go 工具链和新输出目录。
输出：两个镜像归档及身份记录；不会更新现场容器、规则或数据。
依赖：Python 3、Git、Go、Docker；构建镜像时不联网。
"""


import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile
import tarfile


ROOT = Path(__file__).resolve().parent.parent
BASES = {
    "web": ("ai-infra-guard-webserver:v1.1.1-ui1", "sha256:8436d1ea6585c09578dcab1bed783215894c29cfa007bea671e22987dd9272e8"),
    "agent": ("ai-infra-guard-agent:v1.1.1", "sha256:4243bdc214fba86533fa2036b2de851d9697c0bcd5aeb73660341b2e25e4db4f"),
}
TARGETS = {"web": "aig-v112-7b30f2a1-web:v1.1.2", "agent": "aig-v112-7b30f2a1-agent:v1.1.2"}


def copy_runtime_tree(source, destination, tracked=None):
    """只复制应用源码；缓存和链接均不进入镜像构建上下文。"""
    source, destination = Path(source), Path(destination)
    if source.is_symlink() or not source.is_dir() or destination.exists():
        raise ValueError("运行源码目录无效或输出已存在")
    for path in source.rglob("*"):
        if path.is_symlink():
            raise ValueError("运行源码包含符号链接: " + str(path))
    if tracked is None:
        shutil.copytree(source, destination, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache"))
        return
    destination.mkdir()
    for name in tracked:
        relative = Path(name)
        if relative.is_absolute() or ".." in relative.parts or not relative.parts:
            raise ValueError("非法源码路径: " + name)
        path = source / relative
        if not path.is_file() or path.is_symlink():
            raise ValueError("已跟踪源码不是普通文件: " + str(path))
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, target)


def run(args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True, text=True, **kwargs)


def output(args):
    return run(args, capture_output=True).stdout.strip()


def inspect(reference):
    return json.loads(output(["docker", "image", "inspect", reference]))[0]


def digest(path):
    value = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def extract_git_archive(archive, destination):
    """将固定提交快照解到私有目录，拒绝链接及越界成员。"""
    destination = Path(destination)
    destination.mkdir()
    with tarfile.open(archive, "r:") as source:
        for entry in source:
            relative = PurePosixPath(entry.name)
            if relative.is_absolute() or ".." in relative.parts or not relative.parts:
                raise ValueError("源码快照包含非法路径: " + entry.name)
            target = destination.joinpath(*relative.parts)
            if entry.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif entry.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                with source.extractfile(entry) as input_file, target.open("xb") as output_file:
                    shutil.copyfileobj(input_file, output_file)
            else:
                raise ValueError("源码快照包含链接或特殊文件: " + entry.name)


def assert_no_infra_rules(image_archive):
    """检查 Docker save 的每一层，避免被后续层删除的规则仍进入交付。"""
    def is_rule_path(name):
        parts = PurePosixPath(name.lstrip("/")).parts
        return len(parts) >= 3 and parts[:2] == ("app", "data") and parts[2] in {"fingerprints", "vuln", "vuln_en"}

    with tarfile.open(image_archive, "r:") as saved:
        manifests = [m for m in saved.getmembers() if m.name == "manifest.json" and m.isfile()]
        if len(manifests) != 1:
            raise ValueError("Docker 镜像归档的清单不唯一")
        manifest = json.load(saved.extractfile(manifests[0]))
        if len(manifest) != 1 or not manifest[0].get("Layers"):
            raise ValueError("Docker 镜像归档的层清单无效")
        for layer_name in manifest[0]["Layers"]:
            member = saved.getmember(layer_name)
            if not member.isfile():
                raise ValueError("镜像层不是普通文件")
            with saved.extractfile(member) as source, tarfile.open(fileobj=source, mode="r:*") as layer:
                for entry in layer:
                    linked = entry.issym() or entry.islnk()
                    path_parts = PurePosixPath(entry.name.lstrip("/")).parts
                    ancestor_link = linked and path_parts in (("app",), ("app", "data"))
                    if is_rule_path(entry.name) or ancestor_link or (linked and is_rule_path(entry.linkname)):
                        raise ValueError("镜像层包含独立规则: " + entry.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", required=True, help="Go 可执行文件的绝对路径")
    parser.add_argument("--output-dir", required=True, type=Path, help="不存在的新输出目录")
    args = parser.parse_args()
    go = Path(args.go).resolve(strict=True)
    destination = args.output_dir.resolve()
    if destination.exists():
        raise ValueError("输出目录已存在，拒绝覆盖")
    revision = output(["git", "-C", ROOT, "rev-parse", "HEAD"])
    if output(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=all"]):
        raise ValueError("源码工作树不干净；先固定并验证提交")
    bases = {}
    for role, (tag, expected_id) in BASES.items():
        base = inspect(tag)
        if base["Id"] != expected_id or base["Os"] != "linux" or base["Architecture"] != "amd64":
            raise ValueError("源镜像身份或架构不匹配: " + tag)
        exists = subprocess.run(["docker", "image", "inspect", TARGETS[role]], capture_output=True)
        if exists.returncode == 0:
            raise ValueError("目标镜像标签已存在，拒绝覆盖: " + TARGETS[role])
        bases[role] = base

    with tempfile.TemporaryDirectory(prefix="aig-v112-build-") as temp:
        temporary = Path(temp)
        snapshot_archive = temporary / "source.tar"
        with snapshot_archive.open("xb") as stream:
            run(["git", "-C", ROOT, "archive", "--format=tar", revision, "--", "go.mod", "go.sum",
                 "cmd", "common", "internal", "pkg", "docs", "scripts/verify_embedded_frontend.py",
                 "agent-scan/agent_scan", "mcp-scan/mcp_scan", "skill-scan/skill_scan"], stdout=stream)
        snapshot = temporary / "source"
        extract_git_archive(snapshot_archive, snapshot)
        env = os.environ.copy()
        env.update({"CGO_ENABLED": "0", "GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "GO111MODULE": "on",
                    "GOROOT": str(go.parent.parent), "GOPROXY": "off", "GOSUMDB": "off", "GOENV": "off",
                    "GOFLAGS": "-mod=readonly", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOEXPERIMENT": ""})
        for role, target in (("web", "./cmd/cli/main.go"), ("agent", "./cmd/agent")):
            run([go, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", temporary / role, target], cwd=snapshot, env=env)
        run([sys.executable, snapshot / "scripts/verify_embedded_frontend.py", "--static", snapshot / "common/websocket/static", "--binary", temporary / "web"])
        context = temporary / "context"
        context.mkdir()
        for role in ("web", "agent"):
            shutil.copy2(temporary / role, context / role)
        for name, package in (("agent-scan", "agent_scan"), ("mcp-scan", "mcp_scan"), ("skill-scan", "skill_scan")):
            pathspec = name + "/" + package + "/"
            files = subprocess.check_output(["git", "-C", str(ROOT), "ls-tree", "-r", "--name-only", "-z", revision, "--", pathspec]).decode("utf-8").split("\0")
            tracked = [item[len(pathspec):] for item in files if item.startswith(pathspec)]
            if not tracked:
                raise ValueError("缺少已跟踪的运行源码: " + pathspec)
            copy_runtime_tree(snapshot / name / package, context / package, tracked=tracked)

        recipes = {
            "web": [f"FROM {BASES['web'][0]}", f'LABEL org.opencontainers.image.version="v1.1.2" org.opencontainers.image.revision="{revision}"',
                    "COPY --chmod=755 web /app/ai-infra-guard", "COPY --chown=root:root agent_scan /app/agent-scan/agent_scan"],
            "agent": [f"FROM {BASES['agent'][0]}", f'LABEL org.opencontainers.image.version="v1.1.2" org.opencontainers.image.revision="{revision}"',
                      "COPY --chmod=755 agent /app/agent", "COPY --chown=agent:agent agent_scan /app/agent-scan/agent_scan",
                      "COPY --chown=agent:agent mcp_scan /app/mcp-scan/mcp_scan", "COPY --chown=agent:agent skill_scan /app/skill-scan/skill_scan"],
        }
        target_info = {}
        for role in ("web", "agent"):
            recipe = context / ("Dockerfile." + role)
            recipe.write_text("\n".join(recipes[role]) + "\n", encoding="utf-8")
            run(["docker", "build", "--network=none", "--pull=false", "-f", recipe, "-t", TARGETS[role], context])
            if inspect(BASES[role][0])["Id"] != BASES[role][1]:
                raise ValueError(role + " 构建过程中源镜像标签已改变")
            image = inspect(TARGETS[role])
            keys = ("Env", "User", "WorkingDir", "Entrypoint", "Cmd", "ExposedPorts", "Volumes", "Healthcheck")
            if image["Os"] != "linux" or image["Architecture"] != "amd64" or any(image["Config"].get(k) != bases[role]["Config"].get(k) for k in keys):
                raise ValueError(role + " 镜像运行配置改变")
            old_layers = bases[role]["RootFS"]["Layers"]
            if image["RootFS"]["Layers"][:len(old_layers)] != old_layers:
                raise ValueError(role + " 镜像未继承固定父层")
            target_info[role] = image["Id"]

        destination.mkdir(parents=True)
        for role in ("web", "agent"):
            run(["docker", "save", "-o", destination / (role + ".tar"), TARGETS[role]])
            assert_no_infra_rules(destination / (role + ".tar"))
        record = {"source_commit": revision, "go_version": output([go, "version"]), "go_target": "linux/amd64/v1", "build_source": "git-archive",
                  "base_ids": {k: v["Id"] for k, v in bases.items()},
                  "target_ids": target_info, "infra_rules_absent_from_all_layers": True,
                  "archive_sha256": {k: digest(destination / (k + ".tar")) for k in TARGETS}}
        (destination / "PROVENANCE.json").write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(record, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
