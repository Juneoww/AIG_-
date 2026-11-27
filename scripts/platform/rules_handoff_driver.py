#!/usr/bin/env python3
"""功能：在规则更新维护窗口中核验 Docker 布局并交接 v1.1.2 平台回执。
实现：复用规则包布局校验；绑定维护链、双锁、完整 Compose、容器、网络及 Checker 卷。
输入：prepare/commit、规则工作目录、维护链名；输出：可恢复的受限交接事务。
依赖：Linux root、Python 3.8+、本机 Docker、iptables/ip6tables；仅供隔离联验。
注意：未完成真实生命周期及断电测试前禁止生产使用，不能移除规则脚本测试守卫。
"""
import argparse
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import tempfile

BASE = Path('/opt/aig')
ROOT = BASE / 'v1.1.1'
JOURNAL = BASE / '.rules-platform-handoff.json'
COMMAND_TIMEOUT = 30
VOLUME_TIMEOUT = 600


def require(value, message):
    if not value:
        raise ValueError(message)


def run(args, timeout=None):
    command = [str(x) for x in args]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True,
                               start_new_session=(os.name == 'posix'))
    try:
        output, _ = process.communicate(timeout=COMMAND_TIMEOUT if timeout is None else timeout)
    except subprocess.TimeoutExpired:
        # 只终止本命令新建的进程组，防止 compose 等子进程超时后遗留。
        try:
            if os.name == 'posix':
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass
        if process.stdout:
            process.stdout.close()
        raise
    if process.returncode:
        raise subprocess.CalledProcessError(process.returncode, command, output=output)
    return output


def verify_gate(chain, ports, subnets, execute=run):
    require(re.fullmatch(r'AIGR[0-9a-f]{12}', chain) is not None, '维护链名无效')
    require(ports and all(re.fullmatch(r'[0-9]{1,5}', str(p)) and 0 < int(p) < 65536 for p in ports), '端口无效')
    require(subnets and all(ipaddress.ip_network(s).version == 4 for s in subnets), '仅支持 IPv4 子网')

    def verify_prefix(binary, name, expected_rules):
        """现有维护脚本按顺序插到首位，任何更靠前的规则都可能绕过保护。"""
        lines = execute([binary, '-w', '-S', name]).splitlines()
        header = ['-P', 'INPUT'] if name == 'INPUT' else ['-N', name]
        require(lines, '维护钩子链为空: ' + name)
        first = shlex.split(lines[0])
        if name == 'INPUT':
            require(first[:2] == header and len(first) == 3 and first[2] in ('ACCEPT', 'DROP'), '维护钩子链策略无效')
        else:
            require(first == header, '维护钩子链定义无效')
        rules = []
        for line in lines[1:]:
            tokens = shlex.split(line)
            require(tokens[:2] == ['-A', name], '维护钩子链输出格式无效')
            # iptables -S 通常显式输出隐式的 -m tcp；iptables 变体也可省略。
            normalized = []
            index = 0
            while index < len(tokens):
                if tokens[index:index + 2] == ['-m', 'tcp']:
                    index += 2
                else:
                    normalized.append(tokens[index])
                    index += 1
            rules.append(normalized)
        require(rules[:len(expected_rules)] == expected_rules, '维护钩子前出现其他规则或顺序变化: ' + name)

    # maintenance.sh 对每个唯一端口依次使用 -I INPUT 1，故最终顺序反转。
    unique_ports = sorted(set(str(port) for port in ports))
    input_rules = [['-A', 'INPUT', '-p', 'tcp', '--dport', port, '-j', chain]
                   for port in reversed(unique_ports)]
    for binary in ('iptables', 'ip6tables'):
        actual = execute([binary, '-w', '-S', chain]).splitlines()
        expected = [f'-N {chain}', f'-A {chain} -i lo -j RETURN']
        if binary == 'iptables':
            expected.extend(f'-A {chain} -s {s} -j RETURN' for s in subnets)
        expected.append(f'-A {chain} -j DROP')
        require(actual == expected, '维护链规则或顺序变化')
        for port in ports:
            execute([binary, '-w', '-C', 'INPUT', '-p', 'tcp', '--dport', port, '-j', chain])
        verify_prefix(binary, 'INPUT', input_rules)
    for subnet in subnets:
        execute(['iptables', '-w', '-C', 'DOCKER-USER', '-d', subnet, '-p', 'tcp', '--dport', '8088', '-j', chain])
    docker_rules = [['-A', 'DOCKER-USER', '-d', subnet, '-p', 'tcp', '--dport', '8088', '-j', chain]
                    for subnet in reversed(subnets)]
    verify_prefix('iptables', 'DOCKER-USER', docker_rules)


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, '缺少固定的规则资源模块')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_json(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink() and path.resolve() == path, 'JSON 路径不安全')
    return json.loads(path.read_text(encoding='utf-8'))


def docker_object(kind, ident):
    result = json.loads(run(['docker', kind, 'inspect', ident]))
    require(isinstance(result, list) and len(result) == 1, 'Docker 对象不唯一')
    return result[0]


def compare_live(record):
    actual = docker_object('container', record['Id'])
    for key in ('Id', 'Name', 'Image', 'Config', 'HostConfig'):
        require(actual.get(key) == record.get(key), '容器现场与证据不一致: ' + key)
    def mounts_by_destination(value):
        require(isinstance(value, list), '容器挂载必须为列表')
        indexed = {}
        for mount in value:
            require(isinstance(mount, dict), '容器挂载必须为对象')
            destination = mount.get('Destination')
            require(isinstance(destination, str) and destination and destination not in indexed,
                    '容器挂载目标无效或重复')
            indexed[destination] = mount
        return indexed
    # Docker inspect 的挂载列表可能改变顺序；每个目标的所有字段仍须完全一致。
    require(mounts_by_destination(actual.get('Mounts')) == mounts_by_destination(record.get('Mounts')),
            '容器现场与证据不一致: Mounts')
    require(actual.get('NetworkSettings', {}).get('Networks') == record.get('NetworkSettings', {}).get('Networks'),
            '容器网络现场与证据不一致')
    require(actual.get('State', {}).get('Running') is True and
            actual.get('State', {}).get('Health', {}).get('Status') == 'healthy', '容器没有健康运行')
    image = docker_object('image', actual['Config']['Image'])
    require(image.get('Id') == actual['Image'], '镜像标签已漂移')
    return actual


def network_snapshot(web, agent):
    web_nets = web['NetworkSettings']['Networks']
    agent_nets = agent['NetworkSettings']['Networks']
    require(len(web_nets) == 1 and set(web_nets) == set(agent_nets), '网络不唯一或未共享')
    name = next(iter(web_nets))
    obj = docker_object('network', name)
    require(obj.get('Driver') == 'bridge' and not obj.get('EnableIPv6') and
            set(obj.get('Containers', {})) == {web['Id'], agent['Id']}, '项目网络包含额外容器或 IPv6')
    subnets = [str(ipaddress.ip_network(x['Subnet'])) for x in obj['IPAM']['Config']]
    del obj['Containers']
    return {'network': obj, 'subnets': subnets}


def volume_snapshot(agent):
    mounts = [x for x in agent.get('Mounts', []) if x.get('Destination') == '/api-checker-data']
    require(len(mounts) == 1 and mounts[0].get('Type') == 'volume', 'Checker 卷不唯一')
    name = mounts[0]['Name']
    obj = docker_object('volume', name)
    require(obj.get('Driver') == 'local' and not obj.get('Options'), 'Checker 卷不是本地卷')
    code = """import os,hashlib,json,signal,stat,sys
signal.signal(signal.SIGALRM, lambda *_: sys.exit('volume snapshot time budget exceeded'))
signal.alarm(%d)
s=os.lstat('/volume')
r={'.':{'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid}}
for parent,dirs,files in os.walk('/volume'):
 for n in sorted(dirs+files):
  path=os.path.join(parent,n); s=os.lstat(path); k=os.path.relpath(path,'/volume')
  if stat.S_ISLNK(s.st_mode) or not (stat.S_ISREG(s.st_mode) or stat.S_ISDIR(s.st_mode)): raise ValueError('unsafe volume item')
  v={'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid,'gid':s.st_gid}
  if stat.S_ISREG(s.st_mode):
   h=hashlib.sha256()
   with open(path,'rb') as f:
    for b in iter(lambda:f.read(4194304),b''): h.update(b)
   v['sha256']=h.hexdigest()
  r[k]=v
print(json.dumps(r,sort_keys=True))""" % (VOLUME_TIMEOUT - COMMAND_TIMEOUT)
    # 超时后只清理本次 docker run 写出的完整容器 ID，不按名称或镜像清理。
    with tempfile.TemporaryDirectory(prefix='aig-rules-handoff-') as directory:
        cidfile = Path(directory) / 'container.id'
        command = ['docker', 'run', '--rm', '--cidfile', str(cidfile), '--pull=never', '--network=none', '--user=0',
            '--entrypoint=/app/api-checker-venv/bin/python', '--mount', f'type=volume,src={name},dst=/volume,readonly',
            agent['Image'], '-c', code]
        try:
            contents = json.loads(run(command, timeout=VOLUME_TIMEOUT))
        except subprocess.TimeoutExpired:
            try:
                container_id = cidfile.read_text(encoding='ascii').strip()
                require(re.fullmatch(r'[0-9a-f]{64}', container_id) is not None, '辅助容器身份无效')
                run(['docker', 'rm', '-f', container_id])
            except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as cleanup_error:
                print('辅助容器清理未确认，请检查本次交接现场:', cleanup_error, file=sys.stderr)
            raise
    return {'volume': obj, 'contents': contents}


def compose_snapshot(work, web):
    labels = web['Config']['Labels']
    require(labels['com.docker.compose.project.working_dir'] == str(ROOT), 'Compose 工作目录不符')
    files = labels['com.docker.compose.project.config_files'].split(',')
    hashes = {}
    for name in files:
        path = Path(name)
        require(path.parent == ROOT and path.is_file() and not path.is_symlink() and path.resolve() == path,
                'Compose 文件路径不安全')
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    command = ['docker', 'compose', '--project-directory', ROOT, '-p', labels['com.docker.compose.project']]
    for name in files:
        command.extend(['-f', name])
    actual = json.loads(run(command + ['config', '--format', 'json']))
    expected = read_json(work / ('compose-before.json' if not (work / 'compose-after.json').exists() else 'compose-after.json'))
    require(actual == expected, '实际 Compose 合并配置与证据不符')
    return hashes


def context(work, phase, chain):
    work = Path(work).absolute()
    require(work.parent == BASE and work.name.startswith('.aig-rule-contract.') and work.resolve() == work,
            '规则工作目录不受信任')
    endpoint = os.environ.get('DOCKER_HOST') or run(['docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}']).strip()
    require(endpoint.startswith('unix://'), '仅允许本机 Docker')
    web = read_json(work / ('web-before.json' if phase == 'prepare' else 'web-after.json'))[0]
    agent = read_json(work / ('agent-before.json' if phase == 'prepare' else 'agent-after.json'))[0]
    web, agent = compare_live(web), compare_live(agent)
    network = network_snapshot(web, agent)
    ports = [str(x['HostPort']) for x in web['NetworkSettings']['Ports']['8088/tcp']]
    verify_gate(chain, ports, network['subnets'])
    return web, agent, compose_snapshot(work, web), network, volume_snapshot(agent)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=('prepare', 'commit'))
    parser.add_argument('--work', required=True)
    parser.add_argument('--chain', required=True)
    args = parser.parse_args()
    work = Path(args.work).absolute()
    handoff = load_module('rules_platform_handoff', work / 'resource/rules_platform_handoff.py')
    layout = load_module('layout', work / 'resource/layout.py')
    handoff._require_locks()
    web, agent, config, network, volume = context(work, args.phase, args.chain)
    if args.phase == 'prepare':
        layout.discover(work, 'update')
        marker = ROOT / 'PLATFORM-DEPLOYED.json'
        metadata = read_json(marker)
        backup = Path(metadata['dual_patch']['backup'])
        require(backup.parent == BASE / 'backups' and backup.resolve() == backup and
                metadata['dual_patch'].get('version') == 'v1.1.2' and not metadata['dual_patch'].get('rolled_back'),
                '活动升级回执不匹配')
        receipt = backup / 'STATE.json'
        state = read_json(receipt)
        require(state['manifest']['web_image']['id'] == web['Image'] and
                state['manifest']['agent_image']['id'] == agent['Image'] and
                metadata['dual_patch']['bundle_sha256'] == state['bundle_sha256'], '回执与实际镜像或包不符')
        handoff.prepare(marker, receipt, ROOT / 'DUAL-PATCH.json', JOURNAL, web, agent, config,
                        {'network': network, 'volume': volume, 'work': str(work), 'chain': args.chain})
    else:
        state = read_json(JOURNAL)
        evidence = state['evidence']
        require(evidence['work'] == str(work) and evidence['chain'] == args.chain, '交接上下文改变')
        require(network == evidence['network'] and volume == evidence['volume'], '网络或 Checker 卷发生变化')
        def verify_again():
            now_web, now_agent, now_config, now_network, now_volume = context(work, 'commit', args.chain)
            require((now_web['Id'], now_web['Image']) == (web['Id'], web['Image']) and
                    (now_agent['Id'], now_agent['Image']) == (agent['Id'], agent['Image']) and
                    now_config == config and now_network == network and now_volume == volume,
                    '交接期间现场身份或状态变化')
            layout.post(work)
            return True
        handoff.commit(JOURNAL, web, agent, config, verify_again)


if __name__ == '__main__':
    main()
