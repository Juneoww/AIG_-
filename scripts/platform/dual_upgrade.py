#!/usr/bin/env python3
"""功能：对已安装 v1.1.1-ui1 的双服务执行离线补丁。
实现：校验精确容器身份和配套包，维护期间停止两个服务并冷备份后原位替换镜像。
输入：配套离线包，--check 或 --rollback --backup；输出：部署状态及备份。
依赖：Linux amd64、root、Python 3.8+、本机 Docker/Compose、iptables。
用法：由资源包摘要固定的一键入口执行。
"""
import json
import hashlib
import gzip
import bz2
import lzma
import argparse
import copy
import datetime
import signal
import sys
import time
import uuid
import re
import shutil
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
import platform_upgrade as p
import web_ui_patch as w
import mcp_rule_install as m

VERSION = 'v1.1.2'
SOURCE_WEB = 'sha256:8436d1ea6585c09578dcab1bed783215894c29cfa007bea671e22987dd9272e8'
SOURCE_AGENT = 'sha256:4243bdc214fba86533fa2036b2de851d9697c0bcd5aeb73660341b2e25e4db4f'


def write_images(path, web, agent):
    path = Path(path)
    document = json.loads(path.read_text(encoding='utf-8'))
    document['services']['webserver']['image'] = web
    document['services']['agent']['image'] = agent
    p.save(path, document)


def stop_pair(layout):
    for role in ('web', 'agent'):
        p.run(['docker', 'stop', layout[role]['Id']], timeout=120)
    for role, name in (('web', 'Web'), ('agent', 'Agent')):
        actual = p.inspect(layout[role]['Id'])
        p.require(actual['Id'] == layout[role]['Id'], name + '身份已改变')
        p.require(not actual['State']['Running'], name + '未停止')


WEB_TAG = 'aig-v112-7b30f2a1-web:' + VERSION
AGENT_TAG = 'aig-v112-7b30f2a1-agent:' + VERSION
CONVERTER = 'tools/rules-compatible/prepare_rules_v112.py'
REQUIRED = {'payload/images/web.tar', 'payload/images/agent.tar',
            'tools/dual_upgrade.py', 'tools/web_ui_patch.py', 'tools/platform_upgrade.py', 'tools/PROVENANCE.json',
            'tools/mcp_rule_install.py', 'payload/data/mcp/mcp_tool_shadowing.yaml',
            CONVERTER, 'LICENSE', 'NOTICE', 'OPERATIONS.md', 'RELEASE-NOTES.md'}



def target_image_present(tag, expected):
    found = p.run(['docker','image','ls','--no-trunc','--filter','reference=' + tag,'--format','{{.ID}}']).split()
    if not found:
        return False
    p.require(len(found) == 1 and found[0] == expected, '目标镜像标签被不同镜像占用: ' + tag)
    image = p.docker_json('image','inspect',tag)[0]
    p.require(image.get('Id') == expected and image.get('Os') == 'linux' and image.get('Architecture') == 'amd64',
              '目标镜像标签身份或架构漂移: ' + tag)
    return True


def ensure_target_images(manifest):
    for key in ('web_image','agent_image'):
        target_image_present(manifest[key]['tag'],manifest[key]['id'])


def load_target_image(path, tag, expected, revision, parent_layers):
    validate_image_archive(path, tag, expected, revision, parent_layers)
    if target_image_present(tag, expected):
        print('复用已存在的相同目标镜像: ' + tag)
        return
    p.run(['docker', 'load', '-i', path], timeout=3600)
    p.require(target_image_present(tag, expected), '导入后目标镜像身份不符')


def source_layers():
    result = {}
    for role, identity in (('web',SOURCE_WEB),('agent',SOURCE_AGENT)):
        info = p.docker_json('image','inspect',identity)[0]
        p.require(info.get('Id') == identity and info.get('Os') == 'linux' and
                  info.get('Architecture') == 'amd64', '本机父镜像身份或架构不符')
        layers = info.get('RootFS',{}).get('Layers')
        p.require(isinstance(layers,list) and layers and all(isinstance(x,str) and
                  re.fullmatch('sha256:[0-9a-f]{64}',x) for x in layers), '本机父镜像层信息无效')
        result[role] = layers
    return result


def discover_pair(web_id=SOURCE_WEB, agent_id=SOURCE_AGENT):
    # 原实现将 Agent 固定为常量；局部替换后立即恢复，避免影响其他检查。
    old = w.SOURCE_AGENT
    try:
        w.SOURCE_AGENT = agent_id
        return w.discover(web_id)
    finally:
        w.SOURCE_AGENT = old


def bundle_sha256(bundle):
    if not hasattr(bundle, 'read'):
        return p.sha256(bundle)
    position = bundle.tell()
    try:
        bundle.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda: bundle.read(4 * 1024 * 1024), b''):
            digest.update(block)
        return digest.hexdigest()
    finally:
        bundle.seek(position)


def validate_bundle(path, extract=None, verify_images=True):
    if hasattr(path, 'read'):
        path.seek(0)
        opened = tarfile.open(fileobj=path, mode='r:*')
    else:
        path = Path(path)
        p.require(path.is_file() and not path.is_symlink(), '配套包缺失或为链接')
        opened = tarfile.open(path, 'r:*')
    with opened as archive:
        members = {}
        for item in archive:
            p.require(item.isfile() and item.name not in members and
                      item.name in REQUIRED | {'manifest.json', 'SHA256SUMS.txt'},
                      '包包含未知、重复或链接路径: ' + item.name)
            members[item.name] = item
        p.require(set(members) == REQUIRED | {'manifest.json', 'SHA256SUMS.txt'}, '资源包文件集合不符')
        p.require(members['manifest.json'].size < 1024 * 1024, '清单过大')
        manifest = json.load(archive.extractfile(members['manifest.json']))
        p.require(manifest.get('format') == 'aig-dual-patch-v1' and manifest.get('version') == VERSION,
                  '补丁格式或版本不符')
        p.require(manifest.get('source_web') == SOURCE_WEB and manifest.get('source_agent') == SOURCE_AGENT,
                  '源镜像身份不符')
        p.require(manifest.get('architecture') == 'linux/amd64' and
                  manifest.get('contains_infrastructure_rules') is False and
                  manifest.get('migration') == {'required': False}, '规则、架构或迁移声明不符')
        for field in ('source_commit', 'image_source_commit'):
            p.require(re.fullmatch('[0-9a-f]{40}', manifest.get(field, '')) is not None, '源码提交不符')
        base_layers = manifest.get('base_layers')
        p.require(isinstance(base_layers,dict) and set(base_layers) == {'web','agent'} and
                  all(isinstance(v,list) and v and all(isinstance(x,str) and re.fullmatch('sha256:[0-9a-f]{64}',x)
                      for x in v) for v in base_layers.values()), '父镜像层记录无效')
        for key, tag, filename, source in (
            ('web_image', WEB_TAG, 'payload/images/web.tar', SOURCE_WEB),
            ('agent_image', AGENT_TAG, 'payload/images/agent.tar', SOURCE_AGENT),
        ):
            image = manifest[key]
            p.require(image.get('tag') == tag and image.get('archive') == filename and
                      re.fullmatch('sha256:[0-9a-f]{64}', image.get('id', '')) is not None and
                      image['id'] != source, '目标镜像身份不符: ' + key)
        entries = manifest['files']
        names = [entry['path'] for entry in entries]
        p.require(len(names) == len(set(names)) and set(names) == REQUIRED, '清单文件集合不符')
        for entry in entries:
            member = members[entry['path']]
            p.require(member.size == entry['size'], '负载大小不符')
            digest = hashlib.sha256()
            with archive.extractfile(member) as stream:
                for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                    digest.update(block)
            p.require(digest.hexdigest() == entry['sha256'], '负载摘要不符: ' + entry['path'])
        rule = archive.extractfile(members['payload/data/mcp/mcp_tool_shadowing.yaml']).read(m.MAX_RULE_SIZE + 1)
        p.require(hashlib.sha256(rule).hexdigest() == m.RULE_SHA256, 'MCP规则固定来源摘要不符')
        provenance = json.load(archive.extractfile(members['tools/PROVENANCE.json']))
        p.require(provenance.get('source_commit') == manifest['image_source_commit'] == manifest['source_commit'] and
                  provenance.get('base_ids') == {'web':SOURCE_WEB, 'agent':SOURCE_AGENT} and
                  provenance.get('target_ids') == {'web':manifest['web_image']['id'], 'agent':manifest['agent_image']['id']} and
                  provenance.get('infra_rules_absent_from_all_layers') is True, '镜像来源记录不符')
        entry_hash = {entry['path']:entry['sha256'] for entry in entries}
        p.require(provenance.get('archive_sha256') == {'web':entry_hash[manifest['web_image']['archive']],
                                                      'agent':entry_hash[manifest['agent_image']['archive']]}, '镜像来源摘要不符')
        if verify_images:
            for role, image in (('web',manifest['web_image']), ('agent',manifest['agent_image'])):
                with archive.extractfile(members[image['archive']]) as stream, tempfile.TemporaryFile(mode='w+b') as image_copy:
                    shutil.copyfileobj(stream, image_copy, 4*1024*1024)
                    image_copy.seek(0)
                    validate_image_archive(image_copy, image['tag'], image['id'], manifest['image_source_commit'], base_layers[role])
        sums = ''.join(entry['sha256'] + '  ' + entry['path'] + '\n' for entry in entries).encode()
        p.require(archive.extractfile(members['SHA256SUMS.txt']).read() == sums, '摘要清单不符')
        if extract is not None:
            destination = Path(extract)
            p.require(not destination.exists(), '负载展开目录已存在')
            destination.mkdir(mode=0o700)
            for name, member in members.items():
                target = destination / name
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                with archive.extractfile(member) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
                target.chmod(0o600)
    return manifest





def read_rule(bundle):
    if hasattr(bundle, 'read'):
        bundle.seek(0)
        opened = tarfile.open(fileobj=bundle, mode='r:*')
    else:
        opened = tarfile.open(bundle, 'r:*')
    with opened as archive:
        item = archive.getmember('payload/data/mcp/mcp_tool_shadowing.yaml')
        p.require(item.isfile() and item.size <= m.MAX_RULE_SIZE, 'MCP规则负载无效')
        data = archive.extractfile(item).read()
        p.require(hashlib.sha256(data).hexdigest() == m.RULE_SHA256, 'MCP规则摘要不符')
        return data


def validate_image_archive(path, expected_tag, expected_id, expected_revision=None, expected_parent=None):
    """验证 Docker save 的配置、所有层和唯一标签，禁止混入独立规则。"""
    opened = tarfile.open(fileobj=path, mode='r:*') if hasattr(path, 'read') else tarfile.open(path, 'r:*')
    with opened as archive:
        members = {}
        for item in archive:
            name = item.name.rstrip('/')
            parts = PurePosixPath(name)
            p.require(name and name == str(parts) and not parts.is_absolute() and '..' not in parts.parts and
                      '\\' not in name and name not in members and (item.isfile() or item.isdir()),
                      '镜像归档存在非法路径或链接')
            members[name] = item
        def content(name, max_size=8*1024*1024):
            p.require(name in members and members[name].isfile() and members[name].size <= max_size, '镜像元数据缺失或过大')
            return archive.extractfile(members[name]).read()
        records = json.loads(content('manifest.json'))
        p.require(isinstance(records,list) and len(records) == 1 and records[0].get('RepoTags') == [expected_tag],
                  '镜像归档包含额外镜像或标签')
        config = content(records[0]['Config'])
        p.require('sha256:' + hashlib.sha256(config).hexdigest() == expected_id, '镜像配置摘要不符')
        parsed = json.loads(config)
        p.require(parsed.get('os') == 'linux' and parsed.get('architecture') == 'amd64', '镜像架构不符')
        if expected_parent is not None:
            diffs = parsed.get('rootfs',{}).get('diff_ids')
            p.require(isinstance(diffs,list) and diffs[:len(expected_parent)] == expected_parent and
                      len(diffs) >= len(expected_parent), '目标镜像未继承固定父层')
        if expected_revision is not None:
            labels = parsed.get('config', {}).get('Labels') or {}
            p.require(labels.get('org.opencontainers.image.version') == VERSION and
                      labels.get('org.opencontainers.image.revision') == expected_revision, '镜像版本或源码标签不符')
        layers = records[0].get('Layers')
        p.require(isinstance(layers,list) and layers and len(set(layers)) == len(layers), '镜像层清单无效')
        diffs = parsed.get('rootfs',{}).get('diff_ids')
        p.require(isinstance(diffs,list) and len(diffs) == len(layers) and
                  all(isinstance(x,str) and re.fullmatch('sha256:[0-9a-f]{64}',x) for x in diffs), '镜像层 diff_id 清单无效')
        def rule_path(name):
            parts = PurePosixPath(name.lstrip('/')).parts
            return len(parts) >= 3 and parts[:2] == ('app','data') and parts[2] in p.SCOPES
        for layer_index, name in enumerate(layers):
            p.require(name in members and members[name].isfile(), '镜像层缺失或类型不符')
            with archive.extractfile(members[name]) as source:
                if name.startswith('blobs/sha256/'):
                    digest = hashlib.sha256()
                    for block in iter(lambda: source.read(4*1024*1024), b''):
                        digest.update(block)
                    p.require(digest.hexdigest() == name.rsplit('/',1)[-1], '镜像层摘要不符')
                    source.seek(0)
                magic = source.read(6)
                source.seek(0)
                compressed = magic.startswith((b'\x1f\x8b', b'BZh', b'\xfd7zXZ\x00'))
                if compressed:
                    target = tempfile.TemporaryFile(mode='w+b')
                    if magic.startswith(b'\x1f\x8b'):
                        decompressed = gzip.GzipFile(fileobj=source)
                    elif magic.startswith(b'BZh'):
                        decompressed = bz2.BZ2File(source)
                    else:
                        decompressed = lzma.LZMAFile(source)
                else:
                    target, decompressed = source, source
                try:
                    digest = hashlib.sha256()
                    for block in iter(lambda: decompressed.read(4*1024*1024), b''):
                        digest.update(block)
                        if compressed:
                            target.write(block)
                    p.require('sha256:' + digest.hexdigest() == diffs[layer_index], '镜像层实际内容摘要与配置不符')
                    target.seek(0)
                    with tarfile.open(fileobj=target, mode='r:') as layer:
                        for entry in layer:
                            ancestor = PurePosixPath(entry.name.lstrip('/')).parts in (('app',),('app','data'))
                            p.require(not (ancestor and (entry.issym() or entry.islnk())), '规则祖先路径不能是链接')
                            p.require(not rule_path(entry.name) and not ((entry.issym() or entry.islnk()) and rule_path(entry.linkname)),
                                      '镜像层包含独立规则: ' + entry.name)
                finally:
                    if compressed:
                        decompressed.close()
                        target.close()
        repo, tag = expected_tag.rsplit(':',1)
        if 'repositories' in members:
            repositories = json.loads(content('repositories'))
            p.require(set(repositories) == {repo} and set(repositories[repo]) == {tag}, '镜像归档存在其他仓库标签')
        if 'index.json' in members:
            index = json.loads(content('index.json'))
            descriptors = index.get('manifests', [])
            p.require(len(descriptors) == 1, 'OCI 镜像归档包含额外镜像')
            descriptor = descriptors[0]
            p.require(descriptor.get('annotations', {}).get('io.containerd.image.name') == 'docker.io/library/' + expected_tag,
                      'OCI 镜像标签不符')
            digest = descriptor.get('digest', '')
            p.require(re.fullmatch('sha256:[0-9a-f]{64}', digest) is not None, 'OCI 描述摘要不符')
            data = content('blobs/sha256/' + digest[7:])
            info = json.loads(data)
            p.require('sha256:' + hashlib.sha256(data).hexdigest() == digest and
                      info.get('config', {}).get('digest') == expected_id, 'OCI 配置摘要不符')
            p.require(['blobs/sha256/' + x.get('digest','')[7:] for x in info.get('layers', [])] == layers,
                      'OCI 与 Docker 镜像层不一致')


def resume_original(layout):
    """停止响应异常时先验证两个原容器，任何身份不明都不启动。"""
    observed = {}
    for role in ('web', 'agent'):
        actual = p.inspect(layout[role]['Id'])
        p.require(actual['Id'] == layout[role]['Id'] and actual['Image'] == layout[role]['Image'], role + '容器身份已改变')
        observed[role] = actual
    for role in ('agent', 'web'):
        if not observed[role]['State']['Running']:
            p.run(['docker', 'start', observed[role]['Id']], timeout=120)


def recreate_pair(layout):
    command = p.compose_command(w.PROJECT, layout['files']) + ['up', '-d', '--no-deps', '--pull', 'never']
    p.run(command + ['agent'], timeout=300)
    p.run(command + ['webserver'], timeout=300)


def accept_pair(layout, web_id, agent_id, expected_knowledge, timeout=180):
    deadline, error = time.monotonic() + timeout, None
    while time.monotonic() < deadline:
        try:
            web, agent = p.inspect(w.WEB_NAME), p.inspect(w.AGENT_NAME)
            for name, original, actual, image in (('Web', layout['web'], web, web_id),
                                                   ('Agent', layout['agent'], agent, agent_id)):
                p.require(actual['Image'] == image and actual['State']['Running'] and
                          actual['State'].get('Health', {}).get('Status') == 'healthy', name + '镜像或健康状态不符')
                w.assert_web_runtime(original, actual)
            p.require(p.docker_json('volume', 'inspect', layout['checker_volume']['Name'])[0] == layout['checker_volume'],
                      'Checker卷身份改变')
            p.run(['docker', 'exec', w.AGENT_NAME, '/app/api-checker-venv/bin/python', '-c',
                   "import urllib.request; urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://127.0.0.1:8000/healthz',timeout=3).read()"], timeout=10)
            p.fetch_agent_status(web['Id'])
            p.require(p.normalize_knowledge(p.knowledge(web['Id'])) == p.normalize_knowledge(expected_knowledge), '知识库内容改变')
            html = w.curl(web['Id'], '/')
            scripts = re.findall(r'<script\b[^>]*\bsrc=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', html)
            p.require(scripts and all(s.startswith('/') and not s.startswith('//') and '..' not in s for s in scripts), 'UI入口缺少合法JS')
            javascript = '\n'.join(w.curl(web['Id'], s) for s in scripts)
            p.require(all(token in javascript for token in ('scan-port-mode', 'full_tcp', 'fixed_ai', 'port_mode')), 'UI缺少端口选项')
            return web, agent
        except Exception as caught:
            error = caught
            time.sleep(2)
    raise RuntimeError('双服务补丁验收失败: ' + str(error))


def update_marker(layout, web, agent, state, rolled_back=False):
    marker = copy.deepcopy(layout['marker'])
    marker['new_web'], marker['new_agent'] = web, agent
    marker['dual_patch'] = {'version': VERSION, 'backup': state['backup'],
                            'bundle_sha256': state['bundle_sha256'], 'rolled_back': rolled_back,
                            'mcp_rule': state.get('mcp_rule', {'status':'preserved'})}
    p.save(w.ROOT / 'PLATFORM-DEPLOYED.json', marker)


def check_site(layout, manifest, rule=None):
    # 既有兼容工具必须可备份，避免失败恢复时留下原现场没有的新工具。
    p.real_path(w.ROOT / w.TOOL_TARGET, False)
    checker_path = p.real_path(layout['checker_volume']['Mountpoint'])
    ensure_checker_owner(w.checker_inventory(checker_path))
    if rule is not None:
        plan = m.plan(w.ROOT / 'data', rule)
        print('MCP规则预检: ' + json.dumps(plan, ensure_ascii=False))
    snapshot = w.check_site(layout, manifest)
    docker_root = p.docker_json('info', '--format', '{{json .}}')['DockerRootDir']
    sizes = sum(entry['size'] for entry in manifest['files'] if entry['path'] in
                (manifest['web_image']['archive'], manifest['agent_image']['archive']))
    p.require(shutil.disk_usage(docker_root).free > sizes * 3 + 512 * 1024 ** 2, '双镜像导入空间不足')
    return snapshot


def stop_current_pair(state):
    # Compose 失败可能已删除一个角色；仅停止仍存在且身份完整匹配的容器。
    layout = state['layout']
    ids = p.run(['docker', 'ps', '-aq', '--no-trunc', '--filter', 'label=' + p.LABEL + 'project=' + w.PROJECT]).split()
    observed, seen = [], set()
    for ident in ids:
        actual = p.inspect(ident)
        labels = actual['Config'].get('Labels') or {}
        service = labels.get(p.LABEL + 'service')
        p.require(service in ('webserver', 'agent') and service not in seen, '项目容器身份不符')
        seen.add(service)
        role = 'web' if service == 'webserver' else 'agent'
        name = w.WEB_NAME if role == 'web' else w.AGENT_NAME
        p.require(actual['Id'] == ident and actual['Name'] == '/' + name and
                  actual['Image'] in (state['source_' + role + '_id'], state['target_' + role + '_id']) and
                  labels.get(p.LABEL + 'project') == w.PROJECT, name + '身份不符')
        w.assert_web_runtime(layout[role], actual)
        observed.append(actual)
    for actual in observed:
        p.run(['docker', 'stop', actual['Id']], timeout=120, check=False)
    for actual in observed:
        p.require(not p.inspect(actual['Id'])['State']['Running'], '容器仍在运行')




def ensure_checker_owner(inventory):
    p.require(all(item.get('uid') == 1000 and item.get('gid') == 1000 for item in inventory.values()),
              'Checker卷存在非 agent 所有项，启动可能改变属主')


def verify_checker_unchanged(layout, state, image):
    actual = p.volume_hash(image, layout['checker_volume']['Name'])
    p.require(actual == state['checker_before'], 'Checker卷内容或属主改变，保留维护状态')


def recover_before_open(layout, work, state, knowledge, changed, stop_attempted):
    """失败时先证明无schema变化，再恢复原配置；绝不回灌业务快照。"""
    if changed:
        stop_current_pair(state)
        verify_checker_unchanged(layout, state, state['source_agent_id'])
        p.require(w.schema(p.database_snapshot(w.ROOT / 'db/tasks.db', idle=True)) == state['schema'],
                  '数据库schema变化，不能自动切回原镜像')
    record = state.get('mcp_rule', {})
    if record.get('status') == 'installed':
        outcome = m.rollback(w.ROOT / 'data', record)
        p.require(outcome.get('status') in ('removed', 'already_absent'), 'MCP规则身份变化或冲突，禁止猜测删除')
        state['mcp_rule_recovery'] = outcome
    if changed:
        w.restore_configuration(work)
        recreate_pair(layout)
    elif stop_attempted:
        resume_original(layout)
    web, agent = accept_pair(layout, state['source_web_id'], state['source_agent_id'], knowledge)
    p.require(p.current_rules() == state['rules_before'] and p.rule_version_records() == state['rule_records_before'],
              '规则变化，不能自动恢复入口')
    return web, agent




def refresh_receipt(receipt, web, agent):
    """回退失败后更新当前候选身份，使同一升级回执仍能安全重试。"""
    receipt.setdefault('identity_history', []).append({'web': receipt['new_web']['Id'],
                                                      'agent': receipt['new_agent']['Id'],
                                                      'reason': 'failed-rollback-recovered'})
    receipt['new_web'], receipt['new_agent'] = web, agent
    receipt['config_after'] = {name: p.sha256(name) for name in receipt['layout']['files']}
    update_marker(receipt['layout'], web, agent, receipt)
    p.save(Path(receipt['backup']) / 'STATE.json', receipt)
    p.save(w.ROOT / 'DUAL-PATCH.json', receipt)


def transition(layout, manifest, bundle, target_web, target_agent, target_web_id, target_agent_id,
               install=False, upgrade_receipt=None, rule=None):
    """事务在同一业务目录内更换两个镜像；失败恢复也不回灌旧数据。"""
    before = check_site(layout, manifest, rule if install else None)
    if upgrade_receipt is not None:
        p.require(w.schema(before) == upgrade_receipt['schema'], '回退事务开始前schema已变化')
    source_web_id, source_agent_id = layout['web']['Image'], layout['agent']['Image']
    locks = p.lock_all()
    work = w.BASE / 'backups' / ('dual-' + VERSION + '-' + time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8])
    maintenance = changed = stop_attempted = mcp_uncertain = False
    try:
        if work.parent.exists() or work.parent.is_symlink():
            p.real_path(work.parent)
        work.parent.mkdir(exist_ok=True, mode=0o700)
        work.mkdir(mode=0o700)
        state = {'version': VERSION, 'backup': str(work), 'bundle_sha256': bundle_sha256(bundle),
                 'manifest': manifest, 'layout': layout, 'schema': w.schema(before),
                 'source_web_id': source_web_id, 'source_agent_id': source_agent_id,
                 'target_web_id': target_web_id, 'target_agent_id': target_agent_id,
                 'operation': 'upgrade' if install else 'rollback',
                 'access_may_be_public': False, 'phase': 'created'}
        p.save(work / 'STATE.json', state)
        gate = p.Gate(layout, work)
        try:
            if install:
                ensure_target_images(manifest)
            again = discover_pair(source_web_id, source_agent_id)
            p.require(again['config_sha256'] == layout['config_sha256'] and
                      again['web']['Id'] == layout['web']['Id'] and again['agent']['Id'] == layout['agent']['Id'],
                      '加锁后容器或配置已变化')
            rules, records = p.current_rules(), p.rule_version_records()
            knowledge = p.knowledge(layout['web']['Id'])
            state.update(knowledge_before=knowledge, rules_before=rules, rule_records_before=records)
            p.save(work / 'STATE.json', state)
            w.enter_maintenance(gate)
            maintenance = True
            p.database_snapshot(w.ROOT / 'db/tasks.db', idle=True)
            state.update(phase='stopping-services', stop_attempted=True)
            p.save(work / 'STATE.json', state)
            stop_attempted = True
            stop_pair(layout)
            snapshot = p.database_snapshot(w.ROOT / 'db/tasks.db', idle=True)
            p.require(w.schema(snapshot) == state['schema'], '停机后schema变化')
            w.cold_backup(work, layout)
            checker_before = p.volume_hash(source_agent_id, layout['checker_volume']['Name'])
            ensure_checker_owner(checker_before)
            state.update(checker_before=checker_before, phase='cold-backup-complete',
                         configuration_sha256={n: p.sha256(work / 'configuration' / n) for n in p.COMPOSE_NAMES})
            p.save(work / 'STATE.json', state)
            if install:
                state['mcp_rule_intent'] = {'status':'install_started','path':'mcp/' + m.RULE_NAME,'sha256':m.RULE_SHA256}
                p.save(work / 'STATE.json', state)
                mcp_uncertain = True
                state['mcp_rule'] = m.install(w.ROOT / 'data', rule)
                state['mcp_rule_intent']['status'] = 'recorded'
                p.save(work / 'STATE.json', state)
                mcp_uncertain = False
                print('MCP规则安装结果: ' + json.dumps(state['mcp_rule'], ensure_ascii=False))
                validate_bundle(bundle, work / 'payload', verify_images=False)
                for role, entry, tag, expected in (('web',manifest['web_image'], target_web, target_web_id),
                                                    ('agent',manifest['agent_image'], target_agent, target_agent_id)):
                    load_target_image(work / 'payload' / entry['archive'], tag, expected,
                                      manifest['image_source_commit'], manifest['base_layers'][role])
            changed = True
            write_images(w.ROOT / p.COMPOSE_NAMES[0], target_web, target_agent)
            if install:
                destination = w.converter_target(create=True)
                shutil.copy2(work / 'payload' / CONVERTER, destination)
                destination.chmod(0o600)
            recreate_pair(layout)
            web, agent = accept_pair(layout, target_web_id, target_agent_id, knowledge)
            verify_checker_unchanged(layout, state, target_agent_id)
            p.require(p.database_snapshot(w.ROOT / 'db/tasks.db', idle=True) == snapshot, '补丁改变数据库')
            p.require(p.current_rules() == rules and p.rule_version_records() == records, '补丁改变共享规则或版本记录')
            state.update(phase='validated', new_web=web, new_agent=agent,
                         config_after={f: p.sha256(f) for f in layout['files']})
            update_marker(layout, web, agent, state, rolled_back=not install)
            p.save(work / 'STATE.json', state)
            p.begin_access_opening(gate, state, web['Id'], work / 'STATE.json')
            maintenance = False
            state.update(phase='complete', completed_at=datetime.datetime.now(datetime.timezone.utc).isoformat())
            p.save(work / 'STATE.json', state)
            p.save(w.ROOT / 'DUAL-PATCH.json', state)
            print('双服务补丁操作完成；备份: ' + str(work))
            return work
        except BaseException as error:
            state.update(error=str(error), phase='failed')
            p.best_effort_save(work / 'STATE.json', state)
            if state['access_may_be_public']:
                state['recovery'] = 'accepted-services-and-business-preserved'
            elif maintenance and mcp_uncertain:
                state['recovery'] = 'manual-required-rule-install-identity-unknown'
            elif maintenance:
                try:
                    web, agent = recover_before_open(layout, work, state, state.get('knowledge_before', {}), changed, stop_attempted)
                    if upgrade_receipt is not None:
                        refresh_receipt(upgrade_receipt, web, agent)
                    else:
                        update_marker(layout, web, agent, state, rolled_back=True)
                    p.begin_access_opening(gate, state, web['Id'], work / 'STATE.json')
                    state.update(phase='failed', recovery='source-services-restored-business-preserved')
                except BaseException as recovery_error:
                    state.update(recovery=('access-may-be-public-preserve-active-services' if state['access_may_be_public']
                                           else 'manual-required-maintenance-preserved'),
                                 recovery_error=str(recovery_error))
            p.best_effort_save(work / 'STATE.json', state)
            raise
    finally:
        for lock in locks:
            lock.close()


def upgrade(bundle, manifest):
    ensure_target_images(manifest)
    layout = discover_pair()
    rule = read_rule(bundle)
    return transition(layout, manifest, bundle, WEB_TAG, AGENT_TAG,
                      manifest['web_image']['id'], manifest['agent_image']['id'], install=True, rule=rule)


def rollback(backup, manifest, bundle):
    backup = p.real_path(backup)
    p.require(backup.parent == w.BASE / 'backups', '备份必须位于平台备份目录')
    p.real_path(backup / 'STATE.json', False)
    state = json.loads((backup / 'STATE.json').read_text(encoding='utf-8'))
    p.require(state.get('version') == VERSION and state.get('operation') == 'upgrade' and
              state.get('phase') in ('complete', 'failed') and state.get('new_web') and state.get('new_agent') and
              state.get('manifest') == manifest and state.get('bundle_sha256') == bundle_sha256(bundle), '补丁备份身份或阶段不符')
    layout = discover_pair(manifest['web_image']['id'], manifest['agent_image']['id'])
    p.require(layout['web']['Id'] == state['new_web']['Id'] and layout['agent']['Id'] == state['new_agent']['Id'] and
              layout['config_sha256'] == state['config_after'] and
              layout['marker'].get('dual_patch', {}).get('backup') == str(backup), '当前容器、配置与升级记录不符')
    p.require(w.schema(p.database_snapshot(w.ROOT / 'db/tasks.db', idle=True)) == state['schema'], 'schema改变，不能原位回退')
    for name, digest in state['configuration_sha256'].items():
        p.require(p.sha256(backup / 'configuration' / name) == digest, '备份配置摘要不符')
    original = state['layout']
    web_tag, agent_tag = original['web']['Config']['Image'], original['agent']['Config']['Image']
    for tag, expected in ((web_tag, SOURCE_WEB), (agent_tag, SOURCE_AGENT)):
        p.require(p.docker_json('image', 'inspect', tag)[0]['Id'] == expected, '源镜像标签漂移')
    return transition(layout, manifest, bundle, web_tag, agent_tag, SOURCE_WEB, SOURCE_AGENT,
                      install=False, upgrade_receipt=state)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--check', action='store_true')
    modes.add_argument('--rollback', action='store_true')
    parser.add_argument('--backup')
    args = parser.parse_args(argv)
    p.require(bool(args.backup) == args.rollback, '--backup必须与--rollback配套')
    bundle = globals().get('PRIVATE_BUNDLE')
    p.require(bundle is not None, '请使用固定摘要的一键升级入口')
    manifest = validate_bundle(bundle)
    w.preflight()
    p.require(source_layers() == manifest['base_layers'], '本机固定父镜像层与资源包不符')
    if args.rollback:
        return rollback(args.backup, manifest, bundle)
    if args.check:
        ensure_target_images(manifest)
        check_site(discover_pair(), manifest, read_rule(bundle))
        print('只读预检通过；没有创建目录/锁、导入镜像或停止服务')
        return
    return upgrade(bundle, manifest)


if __name__ == '__main__':
    try:
        def interrupted(signum, frame):
            raise RuntimeError('收到终止信号，进入有记录的恢复流程: ' + str(signum))
        signal.signal(signal.SIGTERM, interrupted)
        main()
    except Exception as error:
        print('双服务补丁失败: ' + str(error), file=sys.stderr)
        sys.exit(1)
