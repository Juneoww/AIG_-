#!/usr/bin/env python3
"""功能：生成 v1.1.2 双服务离线资源包与固定摘要的一键入口。
实现：枚举白名单文件和镜像身份，验证包并把已审阅的工具内嵌到 Bash 入口。
输入：两个已验证 Docker 镜像归档、镜像ID、源码提交、兼容工具及文档。
输出：新目录内的两个配套交付文件；依赖：Python 标准库。
用法：python scripts/platform/package_dual_upgrade.py --help。
"""
import argparse
import base64
import hashlib
import datetime
import io
import json
from pathlib import Path
import re
import tarfile
import dual_upgrade as d

PACKAGE = 'AIG-platform-v1.1.2-linux-amd64.tar.gz'
ENTRY = 'deploy-platform-v1.1.2.sh'


def wrapper(digest, dual, web, platform, mcp=b''):
    template = '''#!/usr/bin/env bash
# 功能：校验配套资源包并执行 v1.1.2 双服务补丁、预检或回退。
# 输入：同目录固定摘要的资源包；--check 或 --rollback --backup 绝对路径。
# 输出：运行目录的配置、容器、备份和状态；不覆盖规则或业务数据。
# 依赖：Linux amd64 root、Python3.8+、本机 Docker/Compose、iptables。
set -euo pipefail
if [[ ${1:-} == --help ]]; then
  cat <<'HELP'
用法：sudo bash deploy-platform-v1.1.2.sh [--check | --rollback --backup /opt/aig/backups/本次备份]
适用：已安装 v1.1.1-ui1 的固定 Web/Agent 双服务、Linux amd64 和已解耦共享规则。
--check 只读核验；无参数在维护窗口备份并更新两个服务；--rollback 保留当前业务数据。
维护前须结束全部扫描和 API Checker，停止人工规则编辑；保留脚本打印的备份位置。
HELP
  exit 0
fi
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
command -v python3 >/dev/null || { echo '缺少 Python3，禁止联网安装' >&2; exit 1; }
exec python3 - "$SCRIPT_DIR/PACKAGE_NAME" "$@" <<'PY'
import base64, hashlib, os, pathlib, sys, tempfile, types
bundle = pathlib.Path(sys.argv[1])
if bundle.is_symlink() or not bundle.is_file():
    raise SystemExit('配套包缺失或为链接')
# 同一份匿名私有快照用于验证、读取清单与解包，避免路径被替换后导入不同内容。
snapshot = tempfile.TemporaryFile(mode='w+b')
try:
    hash_value = hashlib.sha256()
    fd = os.open(str(bundle), os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    with os.fdopen(fd, 'rb') as stream:
        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            hash_value.update(block)
            snapshot.write(block)
    snapshot.flush()
    if hash_value.hexdigest() != 'PACKAGE_DIGEST':
        raise SystemExit('配套包摘要不符，未执行部署操作')
    snapshot.seek(0)
    for name, payload in [('platform_upgrade', 'PLATFORM_BASE64'), ('web_ui_patch', 'WEB_BASE64'), ('mcp_rule_install', 'MCP_BASE64')]:
        module = types.ModuleType(name)
        module.__file__ = '<bundled-' + name + '>'
        sys.modules[name] = module
        exec(compile(base64.b64decode(payload), module.__file__, 'exec'), module.__dict__)
    sys.argv = ['dual_upgrade.py', '--bundle', '<private-snapshot>', *sys.argv[2:]]
    exec(compile(base64.b64decode('DUAL_BASE64'), '<bundled-dual_upgrade>', 'exec'),
         {'__name__': '__main__', '__file__': '<bundled-dual_upgrade>', 'PRIVATE_BUNDLE': snapshot})
finally:
    snapshot.close()
PY
'''
    return (template.replace('PACKAGE_NAME', PACKAGE).replace('PACKAGE_DIGEST', digest)
            .replace('PLATFORM_BASE64', base64.b64encode(platform).decode())
            .replace('WEB_BASE64', base64.b64encode(web).decode())
            .replace('MCP_BASE64', base64.b64encode(mcp).decode())
            .replace('DUAL_BASE64', base64.b64encode(dual).decode()))


def build(args):
    for value in (args.source_commit, args.image_source_commit):
        d.p.require(re.fullmatch('[0-9a-f]{40}', value) is not None, '源码提交须为完整40位')
    for value in (args.web_id, args.agent_id):
        d.p.require(re.fullmatch('sha256:[0-9a-f]{64}', value) is not None, '镜像ID须为完整摘要')
    output = Path(args.output_dir)
    d.p.require(not output.exists(), '拒绝覆盖已有交付目录')
    provenance_path = Path(args.provenance)
    d.p.require(provenance_path.is_file() and not provenance_path.is_symlink(), '构建来源记录缺失')
    provenance = json.loads(provenance_path.read_text(encoding='utf-8'))
    d.p.require(provenance.get('source_commit') == args.source_commit == args.image_source_commit and
                provenance.get('base_ids') == {'web':d.SOURCE_WEB,'agent':d.SOURCE_AGENT} and
                provenance.get('target_ids') == {'web':args.web_id,'agent':args.agent_id} and
                provenance.get('infra_rules_absent_from_all_layers') is True, '镜像来源记录不符')
    d.p.require(provenance.get('archive_sha256') == {'web':d.p.sha256(args.web_image),
                                                    'agent':d.p.sha256(args.agent_image)}, '镜像来源摘要不符')
    parent_layers = d.source_layers()
    d.validate_image_archive(args.web_image,d.WEB_TAG,args.web_id,args.image_source_commit,parent_layers['web'])
    d.validate_image_archive(args.agent_image,d.AGENT_TAG,args.agent_id,args.image_source_commit,parent_layers['agent'])
    here = Path(__file__).resolve().parent
    repo = here.parent.parent
    paths = {'payload/images/web.tar': Path(args.web_image), 'payload/images/agent.tar': Path(args.agent_image),
             'tools/dual_upgrade.py': here/'dual_upgrade.py', 'tools/web_ui_patch.py': here/'web_ui_patch.py',
             'tools/platform_upgrade.py': here/'platform_upgrade.py', 'tools/PROVENANCE.json': provenance_path,
             'tools/mcp_rule_install.py': here/'mcp_rule_install.py',
             'payload/data/mcp/mcp_tool_shadowing.yaml': repo/'data/mcp/mcp_tool_shadowing.yaml',
             d.CONVERTER: Path(args.converter),
             'LICENSE': repo/'LICENSE', 'NOTICE': repo/'NOTICE', 'OPERATIONS.md': Path(args.operations),
             'RELEASE-NOTES.md': Path(args.release_notes)}
    for path in paths.values():
        d.p.require(path.is_file() and not path.is_symlink(), '负载缺失或为链接: ' + str(path))
    rule_bytes = paths['payload/data/mcp/mcp_tool_shadowing.yaml'].read_bytes()
    d.p.require(hashlib.sha256(rule_bytes).hexdigest() == d.m.RULE_SHA256, 'MCP规则固定来源摘要不符')
    entries = [{'path': name, 'size': path.stat().st_size, 'sha256': d.p.sha256(path)} for name, path in sorted(paths.items())]
    manifest = {'format':'aig-dual-patch-v1', 'version':d.VERSION, 'source_web':d.SOURCE_WEB,
                'source_agent':d.SOURCE_AGENT, 'source_commit':args.source_commit,
                'image_source_commit':args.image_source_commit, 'built_at':datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'architecture':'linux/amd64', 'contains_infrastructure_rules':False, 'migration':{'required':False},
                'web_image':{'tag':d.WEB_TAG, 'id':args.web_id, 'archive':'payload/images/web.tar'},
                'agent_image':{'tag':d.AGENT_TAG, 'id':args.agent_id, 'archive':'payload/images/agent.tar'},
                'base_layers':parent_layers, 'files':entries}
    output.mkdir(parents=True, mode=0o700)
    bundle, entry = output/PACKAGE, output/ENTRY
    try:
        with tarfile.open(bundle, 'x:gz', compresslevel=1) as archive:
            for name, path in sorted(paths.items()):
                archive.add(path, arcname=name, recursive=False)
            for name, body in {'manifest.json':(json.dumps(manifest, ensure_ascii=False, indent=2)+'\n').encode(),
                'SHA256SUMS.txt':''.join(x['sha256']+'  '+x['path']+'\n' for x in entries).encode()}.items():
                info = tarfile.TarInfo(name)
                info.size, info.mode = len(body), 0o644
                archive.addfile(info, io.BytesIO(body))
        d.validate_bundle(bundle)
        entry.write_text(wrapper(d.p.sha256(bundle), paths['tools/dual_upgrade.py'].read_bytes(),
                                 paths['tools/web_ui_patch.py'].read_bytes(), paths['tools/platform_upgrade.py'].read_bytes(),
                                 paths['tools/mcp_rule_install.py'].read_bytes()),
                         encoding='utf-8', newline='\n')
        entry.chmod(0o755)
    except BaseException:
        # 只移除本次刚创建且未发布的两个文件。
        bundle.unlink(missing_ok=True)
        entry.unlink(missing_ok=True)
        raise
    return bundle, entry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ('web-image','agent-image','web-id','agent-id','source-commit','image-source-commit',
                 'output-dir','operations','release-notes','converter','provenance'):
        parser.add_argument('--'+item, required=True)
    bundle, entry = build(parser.parse_args())
    for path in (entry, bundle):
        print(d.p.sha256(path) + '  ' + str(path))

if __name__ == '__main__':
    main()
