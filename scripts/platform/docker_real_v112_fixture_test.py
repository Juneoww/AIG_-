#!/usr/bin/env python3
"""功能：在无外网的独立嵌套 Docker 内运行真实 v1.1.1 双服务升级验收。
实现：校验源镜像身份，复制镜像到一次性 Docker，引导真实服务和实际升级入口。
输入：旧规则快照、最终平台包和候选规则所在目录、全新证据目录；基线模式只需快照。
输出：隔离信息、验收日志和阶段记录；结束后删除本次随机容器和临时镜像归档。
依赖：宿主 Docker、已构建的 aig-dual-harness:task-v112、足够磁盘空间。
用法：python scripts/platform/docker_real_v112_fixture_test.py --rules ARCHIVE --delivery DIR --rules-candidate DIR --evidence NEW_DIR
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import uuid

IMAGES = {
    'ai-infra-guard-webserver:v1.1.1-ui1': 'sha256:8436d1ea6585c09578dcab1bed783215894c29cfa007bea671e22987dd9272e8',
    'ai-infra-guard-agent:v1.1.1': 'sha256:4243bdc214fba86533fa2036b2de851d9697c0bcd5aeb73660341b2e25e4db4f',
}


def run(args, timeout=3600, monitor_path=None):
    with tempfile.TemporaryFile() as capture:
        proc = subprocess.Popen([str(x) for x in args], stdout=capture, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + timeout
        try:
            while proc.poll() is None:
                if time.monotonic() > deadline:
                    raise TimeoutError('命令超时')
                if os.name == 'nt' and shutil.disk_usage(os.environ.get('SystemDrive', 'C:') + '\\').free < 10 * 1024**3:
                    raise RuntimeError('系统盘可用空间低于 10 GiB，停止本次隔离测试')
                if monitor_path is not None and shutil.disk_usage(monitor_path).free < 10 * 1024**3:
                    raise RuntimeError('证据目录所在磁盘可用空间低于 10 GiB，停止本次隔离测试')
                time.sleep(2)
        except BaseException:
            proc.kill()
            proc.wait()
            raise
        capture.seek(0)
        output = capture.read().decode('utf-8', 'replace')
    if proc.returncode:
        raise RuntimeError('命令失败: ' + ' '.join(map(str, args[:5])) + '\n' + output)
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rules', required=True, help='独立 v1.1.1 规则快照')
    parser.add_argument('--delivery', help='最终平台入口及资源包所在目录')
    parser.add_argument('--rules-candidate', help='r3 规则入口及资源包所在目录')
    parser.add_argument('--baseline-only', action='store_true', help='只验证真实旧双服务基线')
    parser.add_argument('--evidence', required=True, help='必须不存在的证据目录')
    args = parser.parse_args()
    rules, evidence = Path(args.rules).resolve(), Path(args.evidence).resolve()
    delivery = Path(args.delivery).resolve() if args.delivery else None
    candidate = Path(args.rules_candidate).resolve() if args.rules_candidate else None
    if not rules.is_file() or evidence.exists() or (not args.baseline_only and
            (delivery is None or not delivery.is_dir() or candidate is None or not candidate.is_dir())):
        raise ValueError('规则归档、交付目录必须存在，证据目录不得存在')
    if not args.baseline_only and len(list(delivery.glob('deploy-platform-v1.1.2.sh'))) != 1:
        raise ValueError('交付目录缺少唯一的 deploy-platform-v1.1.2.sh')
    for tag, expected in IMAGES.items():
        actual = json.loads(run(['docker', 'image', 'inspect', tag]))[0]['Id']
        if actual != expected:
            raise ValueError('固定源镜像 ID 不符: ' + tag)
    evidence.mkdir(parents=True)
    name = 'aig-real-v112-fixture-' + uuid.uuid4().hex
    tools = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='aig-real-v112-', dir=evidence) as directory:
        archive = Path(directory) / 'images.tar'
        run(['docker', 'save', '-o', archive, *IMAGES], monitor_path=evidence)
        try:
            command = ['docker', 'run', '-d', '--privileged', '--network=none', '--name', name,
                       '--label', 'aig.fixture.owner=' + name,
                       '--mount', f'type=bind,src={tools},dst=/tools,readonly',
                       '--mount', f'type=bind,src={rules},dst=/base-rules.tar.gz,readonly',
                       '--mount', f'type=bind,src={directory},dst=/images,readonly',
                       '-e', 'AIG_ISOLATED_TEST_ONLY=1']
            if args.baseline_only:
                command += ['-e', 'AIG_BASELINE_ONLY=1']
            else:
                command += ['--mount', f'type=bind,src={delivery},dst=/delivery,readonly',
                            '--mount', f'type=bind,src={candidate},dst=/rules-candidate,readonly']
            run(command + ['aig-dual-harness:task-v112'], monitor_path=evidence)
            info = json.loads(run(['docker', 'inspect', name], monitor_path=evidence))[0]
            mounts = info['Mounts']
            if info['HostConfig']['NetworkMode'] != 'none' or any(
                    m['Destination'] == '/var/run/docker.sock' or
                    (m['Type'] == 'bind' and m['RW']) or
                    (m['Type'] != 'bind' and (m['Type'] != 'volume' or m['Destination'] != '/var/lib/docker'))
                    for m in mounts):
                raise RuntimeError('隔离条件不满足')
            (evidence / 'isolation.json').write_text(json.dumps({'name': name, 'network': 'none', 'mounts': mounts}, indent=2), encoding='utf-8')
            for _ in range(90):
                if subprocess.run(['docker', 'exec', name, 'docker', 'info'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError('隔离 Docker 引擎未就绪')
            run(['docker', 'exec', name, 'docker', 'load', '-i', '/images/images.tar'], monitor_path=evidence)
            try:
                output = run(['docker', 'exec', name, 'python3', '/tools/fixture/run_real_v112_inside.py'], timeout=7200, monitor_path=evidence)
                (evidence / 'fixture.log').write_text(output, encoding='utf-8')
                print(output)
            except Exception as error:
                (evidence / 'fixture.log').write_text(str(error), encoding='utf-8')
                raise
            finally:
                subprocess.run(['docker', 'cp', name + ':/evidence/.', str(evidence)], check=False)
        finally:
            # 只清理由本次随机标签证明归属的容器；先卸载再清理只读归档。
            owned = subprocess.run(['docker', 'inspect', '--format', '{{index .Config.Labels "aig.fixture.owner"}}', name],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if owned.returncode == 0 and owned.stdout.decode('utf-8', 'replace').strip() == name:
                subprocess.run(['docker', 'rm', '-f', '-v', name], check=False)


if __name__ == '__main__':
    main()
