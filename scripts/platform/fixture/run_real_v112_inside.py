#!/usr/bin/env python3
"""功能：在专用嵌套 Docker 中验证真实旧双服务、平台包、规则事务和回退。
实现：构造独立三 Compose 现场，执行未经替换身份的平台入口和规则入口。
输入：/tools、/delivery、/rules-candidate、/base-rules.tar.gz 只读挂载。
输出：/evidence 阶段结果和入口日志；仅写当前一次性容器内部的 /opt/aig。
依赖：Python 标准库、Docker Compose、真实固定源镜像、已打包的候选资源。
警告：拒绝在非 dockerd PID 1 或存在 /opt/aig 的环境运行。
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import time

sys.path.insert(0, '/tools')
import dual_upgrade as d
import platform_upgrade as p
import web_ui_patch as w

BASE, ROOT, EVIDENCE = Path('/opt/aig'), Path('/opt/aig/v1.1.1'), Path('/evidence')
SOURCE_WEB = 'ai-infra-guard-webserver:v1.1.1-ui1'
SOURCE_AGENT = 'ai-infra-guard-agent:v1.1.1'
REPORT = {}


def run(args, expect=0, timeout=1800):
    result = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    output = result.stdout.decode('utf-8', 'replace')
    if result.returncode != expect:
        raise RuntimeError('入口退出码不符: ' + str(args[0]) + '\n' + output[-12000:])
    return output


def stage(name, detail=True):
    REPORT[name] = detail
    (EVIDENCE / 'report.json').write_text(json.dumps(REPORT, ensure_ascii=False, indent=2), encoding='utf-8')
    print('PASS ' + name, flush=True)


def entry(label, args, expect=0):
    result = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3600)
    output = result.stdout.decode('utf-8', 'replace')
    (EVIDENCE / (label + '.log')).write_text(output, encoding='utf-8')
    if expect == 0 and result.returncode != 0 or expect != 0 and result.returncode == 0:
        raise RuntimeError(label + ' 退出码不符: ' + str(result.returncode) + '\n' + output[-12000:])
    return output


def restore_rules():
    archive = Path('/base-rules.tar.gz')
    if p.sha256(archive) != '9a70847b5c11dc8018d57a12b5f79bf260d2d42f887fb87355c0fa65f06f0aca':
        raise ValueError('旧规则快照摘要不符')
    seen = set()
    with tarfile.open(archive, 'r:gz') as tar:
        for item in tar:
            path = PurePosixPath(item.name)
            if len(path.parts) < 2 or path.parts[0] != 'data' or path.parts[1] not in p.SCOPES:
                continue
            if path.is_absolute() or '..' in path.parts or item.name in seen or not (item.isdir() or item.isfile()):
                raise ValueError('规则归档包含不安全或重复路径')
            seen.add(item.name)
            target = BASE / 'rule-data' / Path(*path.parts[1:])
            if item.isdir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(item) as source, target.open('xb') as out:
                    shutil.copyfileobj(source, out)
    if not all(any((BASE / 'rule-data' / scope).rglob('*.yaml')) for scope in p.SCOPES):
        raise ValueError('旧规则快照不完整')


def setup():
    for name in ('data', 'db', 'uploads', 'logs'):
        (ROOT / name).mkdir(parents=True, exist_ok=True)
    run(['docker', 'create', '--name', 'aig-real-v112-extract', '--entrypoint', '/bin/sh', SOURCE_WEB])
    try:
        run(['docker', 'cp', 'aig-real-v112-extract:/app/data/.', str(ROOT / 'data')])
    finally:
        run(['docker', 'rm', '-v', 'aig-real-v112-extract'])
    restore_rules()
    (ROOT / 'uploads/history.txt').write_text('historic fixture upload')
    (ROOT / 'logs/history.log').write_text('historic fixture log')
    (ROOT / '.env').write_text('FIXTURE=1\n')
    converter = ROOT / w.TOOL_TARGET
    converter.parent.mkdir(parents=True)
    shutil.copyfile('/tools/prepare_rules_v111.py', converter)
    program = {'services': {}, 'networks': {'internal': {'name': 'aig-real-v112-fixture-net', 'driver': 'bridge'}}}
    upgrade = {'services': {'webserver': {'volumes': []}, 'agent': {'volumes': [
        {'type': 'volume', 'source': 'platform-checker', 'target': '/api-checker-data'}]}},
        'volumes': {'platform-checker': {'name': 'aig-real-v112-fixture-checker'}}}
    rules = {'services': {'webserver': {'volumes': []}}}
    for service, image in (('webserver', SOURCE_WEB), ('agent', SOURCE_AGENT)):
        item = {'image': image, 'pull_policy': 'never', 'container_name': 'ai-infra-guard-' + service + '-v111',
                'networks': {'internal': None}}
        if service == 'webserver':
            item['ports'] = ['127.0.0.1:18888:8088']
        else:
            item['environment'] = {'AIG_SERVER': 'webserver:8088'}
        program['services'][service] = item
    upgrade['services']['webserver']['volumes'] = [
        {'type': 'bind', 'source': str(ROOT / name), 'target': '/app/' + name, 'bind': {'create_host_path': False}}
        for name in ('data', 'db', 'uploads', 'logs')]
    rules['services']['webserver']['volumes'] = [
        {'type': 'bind', 'source': str(BASE / 'rule-data' / scope), 'target': '/app/data/' + scope,
         'bind': {'create_host_path': False}} for scope in p.SCOPES]
    files = [ROOT / name for name in p.COMPOSE_NAMES]
    for file, document in zip(files, (program, upgrade, rules)):
        p.save(file, document)
    run(p.compose_command(w.PROJECT, files) + ['up', '-d', '--pull', 'never'])
    for _ in range(180):
        try:
            if all(p.inspect(name)['State'].get('Health', {}).get('Status') == 'healthy' for name in (w.WEB_NAME, w.AGENT_NAME)):
                logs = run(['docker', 'logs', w.WEB_NAME])
                if 'Agent注册成功' in logs:
                    break
        except Exception:
            pass
        time.sleep(2)
    else:
        raise RuntimeError('真实旧服务未健康或没有注册 Agent')
    with sqlite3.connect(ROOT / 'db/tasks.db') as db:
        db.execute("insert into users(user_id,username,email,is_active,first_login,created_at) values('fixture-user','fixture','fixture@example.invalid',1,0,1)")
        db.execute("insert into sessions(id,username,title,task_type,content,status,created_at,updated_at,share) values('historic','fixture','history','AI-Infra-Scan','fixture','done',1,1,0)")
        db.execute("insert into models(model_id,username,model_name,token,base_url,created_at,updated_at) values('historic-model','fixture','fixture-model','fixture-secret','http://127.0.0.1:9',1,1)")
    # Checker 卷由 Agent 用户管理；使用其真实身份创建历史样例，避免造出不可升级的 root 文件。
    run(['docker', 'exec', '--user', '1000:1000', w.AGENT_NAME, 'sh', '-c', "printf 'checker-fixture' >/api-checker-data/fixture.txt"])
    marker = {'version': 'v1.1.1', 'candidate_compose': [str(x) for x in files],
              'new_web': p.inspect(w.WEB_NAME), 'new_agent': p.inspect(w.AGENT_NAME)}
    p.save(ROOT / 'PLATFORM-DEPLOYED.json', marker)
    return d.discover_pair()


def assert_history():
    with sqlite3.connect(ROOT / 'db/tasks.db') as db:
        assert db.execute("select content from sessions where id='historic'").fetchone() == ('fixture',)
        assert db.execute("select token from models where model_id='historic-model'").fetchone() == ('fixture-secret',)
    assert (ROOT / 'uploads/history.txt').read_text() == 'historic fixture upload'
    assert (ROOT / 'logs/history.log').read_text() == 'historic fixture log'


def wait_live_agent():
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            p.fetch_agent_status(w.WEB_NAME)
            return
        except Exception:
            time.sleep(2)
    raise RuntimeError('重建后的真实 Agent 未重新注册')


def require_fault_marker(output):
    if 'AIG_TEST_INJECTED_FAILURE_AFTER_SWAP' not in output:
        raise RuntimeError('未到达交换后的故障注入点，规则入口输出尾部：\n' + output[-12000:])


def collect_failure_diagnostics(base, evidence):
    """只收集隔离现场内有限的诊断文件，跳过规则和资源包目录。"""
    target = evidence / 'diagnostics'
    target.mkdir(exist_ok=True)
    remaining, count, visited = 8 * 1024 * 1024, 0, 0

    def capture(source, relative):
        nonlocal remaining, count
        if count >= 64 or remaining <= 0 or source.is_symlink() or not source.is_file():
            return
        limit = min(1024 * 1024, remaining)
        with source.open('rb') as stream:
            stream.seek(max(0, source.stat().st_size - limit))
            data = stream.read(limit)
        out = target / relative
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        remaining -= len(data)
        count += 1

    journal = base / '.rules-platform-handoff.json'
    if journal.exists():
        capture(journal, Path(journal.name))
    for work in sorted(base.glob('.aig-rule-contract.*'))[:16]:
        if work.is_symlink() or not work.is_dir():
            continue
        for directory, dirs, files in os.walk(work, followlinks=False):
            visited += 1
            if visited > 128:
                return
            directory = Path(directory)
            depth = len(directory.relative_to(work).parts)
            dirs[:] = sorted(d for d in dirs if d not in {'candidate', 'resource', 'data', 'payload', 'moved', '__pycache__'}
                             and not (directory / d).is_symlink()) if depth < 3 else []
            for name in sorted(files):
                path = directory / name
                if path.suffix in ('.log', '.json') or name == 'MAINTENANCE.txt':
                    capture(path, Path(work.name) / path.relative_to(work))


def main():
    if os.environ.get('AIG_ISOLATED_TEST_ONLY') != '1' or b'dockerd' not in Path('/proc/1/cmdline').read_bytes() or BASE.exists():
        raise RuntimeError('只允许在全新专用 dockerd 容器中运行')
    EVIDENCE.mkdir()
    for tag, expected in ((SOURCE_WEB, d.SOURCE_WEB), (SOURCE_AGENT, d.SOURCE_AGENT)):
        assert p.docker_json('image', 'inspect', tag)[0]['Id'] == expected
    layout = setup()
    before_rules = p.current_rules()
    checker = p.volume_hash(d.SOURCE_AGENT, layout['checker_volume']['Name'])
    assert_history()
    p.knowledge(w.WEB_NAME)
    wait_live_agent()
    stage('real_source_healthy_agent_registered_and_knowledge_read', {'web': d.SOURCE_WEB, 'agent': d.SOURCE_AGENT})
    if os.environ.get('AIG_BASELINE_ONLY') == '1':
        return
    platform = Path('/delivery/deploy-platform-v1.1.2.sh')
    entry('platform-check', ['bash', platform, '--check'])
    entry('platform-upgrade', ['bash', platform])
    rule = ROOT / 'data/mcp/mcp_tool_shadowing.yaml'
    assert rule.is_file() and hashlib.sha256(rule.read_bytes()).hexdigest() == hashlib.sha256(d.read_rule('/delivery/AIG-platform-v1.1.2-linux-amd64.tar.gz')).hexdigest()
    assert p.current_rules() == before_rules
    assert_history()
    assert p.volume_hash(d.SOURCE_AGENT, layout['checker_volume']['Name']) == checker
    wait_live_agent()
    assert 'mcp_tool_shadowing' in json.dumps(p.curl_json(w.WEB_NAME, '/api/v1/knowledge/mcp?page=1&size=9999'))
    marker = json.loads((ROOT / 'PLATFORM-DEPLOYED.json').read_text())
    backup = marker['dual_patch']['backup']
    stage('platform_upgrade_preserves_history_rules_checker_and_installs_mcp')
    scripts = list(Path('/rules-candidate').glob('update-rules-*.sh'))
    if len(scripts) != 1:
        raise ValueError('规则候选目录必须只含一个入口')
    script = scripts[0]
    # 故障仅注入独立测试副本；必须先完成三目录交换，才能验证真实恢复。
    test_copy = Path('/fault-injection')
    test_copy.mkdir()
    for item in Path('/rules-candidate').iterdir():
        if item.is_file():
            shutil.copyfile(item, test_copy / item.name)
    candidate = test_copy / script.name
    body = candidate.read_text(encoding='utf-8')
    needle = 'for scope in "${SCOPES[@]}"; do mv -- "$RULE_ROOT/$scope" "$BACKUP/moved/$scope"; mv -- "$WORK/candidate/data/$scope" "$RULE_ROOT/$scope"; done\n'
    if body.count(needle) != 1:
        raise RuntimeError('规则候选的故障注入点已变化，需人工复核')
    candidate.write_text(body.replace(needle, needle + "printf 'AIG_TEST_INJECTED_FAILURE_AFTER_SWAP\\n' >&2\nfalse\n"), encoding='utf-8')
    output = entry('rules-injected-failure', ['bash', candidate], expect=1)
    require_fault_marker(output)
    assert p.current_rules() == before_rules
    assert_history()
    assert p.volume_hash(d.SOURCE_AGENT, layout['checker_volume']['Name']) == checker
    wait_live_agent()
    stage('rule_failure_after_swap_recovers_rules_and_services')
    entry('rules-update', ['bash', script])
    updated_rules = p.current_rules()
    assert updated_rules != before_rules
    assert_history()
    assert p.volume_hash(d.SOURCE_AGENT, layout['checker_volume']['Name']) == checker
    entry('rules-repeat', ['bash', script])
    assert p.current_rules() == updated_rules
    wait_live_agent()
    stage('rule_update_and_repeat')
    entry('platform-rollback', ['bash', platform, '--rollback', '--backup', backup])
    assert p.current_rules() == updated_rules
    assert_history()
    assert p.volume_hash(d.SOURCE_AGENT, layout['checker_volume']['Name']) == checker
    d.discover_pair()
    wait_live_agent()
    stage('platform_rollback_after_rules_update')


if __name__ == '__main__':
    try:
        main()
    except BaseException:
        try:
            if EVIDENCE.is_dir():
                collect_failure_diagnostics(BASE, EVIDENCE)
        except Exception as error:
            print('采集失败诊断未完成: ' + str(error), file=sys.stderr, flush=True)
        raise
