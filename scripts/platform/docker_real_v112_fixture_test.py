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
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

IMAGES = {
    'ai-infra-guard-webserver:v1.1.1-ui1': 'sha256:8436d1ea6585c09578dcab1bed783215894c29cfa007bea671e22987dd9272e8',
    'ai-infra-guard-agent:v1.1.1': 'sha256:4243bdc214fba86533fa2036b2de851d9697c0bcd5aeb73660341b2e25e4db4f',
}


def _query_windows_awake_ticks():
    """返回 Windows 工作状态计数，单位为 100 纳秒。"""
    import ctypes
    value = ctypes.c_ulonglong()
    query = ctypes.WinDLL('kernel32', use_last_error=True).QueryUnbiasedInterruptTime
    query.argtypes = [ctypes.POINTER(ctypes.c_ulonglong)]
    query.restype = ctypes.c_int
    if not query(ctypes.byref(value)):
        raise OSError(ctypes.get_last_error(), 'QueryUnbiasedInterruptTime 失败')
    return value.value


def activity_time():
    """Windows 不计算睡眠或休眠时间；不可用时明确失败，不退回墙钟。"""
    if os.name != 'nt':
        return time.monotonic()
    try:
        return _query_windows_awake_ticks() / 10_000_000
    except Exception as error:
        raise RuntimeError('无法读取 Windows 活动时间') from error


# 只允许在已验证的专属隔离容器内调用现有的受限诊断采集函数。
TIMEOUT_DIAGNOSTIC_CODE = r'''import json, os, sys
from pathlib import Path
if os.environ.get('AIG_ISOLATED_TEST_ONLY') != '1' or b'dockerd' not in Path('/proc/1/cmdline').read_bytes():
    raise RuntimeError('拒绝在隔离测试容器外采集诊断')
evidence = Path('/evidence')
if evidence.is_symlink() or not evidence.is_dir():
    raise RuntimeError('隔离证据目录不存在或不安全')
report_path = evidence / 'report.json'
report, report_status = {}, 'missing'
try:
    if report_path.is_symlink():
        report_status = 'unreadable'
    elif report_path.is_file():
        report = json.loads(report_path.read_text(encoding='utf-8'))
        if not isinstance(report, dict):
            raise ValueError('报告不是对象')
        report_status = 'valid'
except (OSError, ValueError, UnicodeError):
    report, report_status = {}, 'unreadable'
stages = ['real_source_healthy_agent_registered_and_knowledge_read',
          'platform_upgrade_preserves_history_rules_checker_and_installs_mcp',
          'rule_failure_after_swap_recovers_rules_and_services',
          'rule_update_and_repeat', 'platform_rollback_after_rules_update']
remaining = [stage for stage in stages if not report.get(stage)]
(evidence / 'timeout-stage.json').write_text(json.dumps({
    'status': 'partial-live-snapshot', 'report_status': report_status,
    'completed_stages': [stage for stage in stages if report.get(stage)],
    'next_required_stage': remaining[0] if remaining else None,
}, ensure_ascii=False, indent=2), encoding='utf-8')
sys.path.insert(0, '/tools/fixture')
from run_real_v112_inside import BASE, collect_failure_diagnostics
collect_failure_diagnostics(BASE, evidence)
print('已采集超时瞬间的有限诊断；快照不代表该阶段通过')
'''


def collect_timeout_diagnostics(container_id, evidence):
    """超时后、删除容器前采集有限诊断；绝不以此认定测试成功。"""
    if re.fullmatch(r'[0-9a-f]{64}', container_id) is None:
        raise ValueError('诊断容器必须使用已验证的完整 ID')
    output = Path(evidence) / 'timeout-diagnostics.log'
    try:
        result = subprocess.run(['docker', 'exec', container_id, 'python3', '-c', TIMEOUT_DIAGNOSTIC_CODE],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45, check=False)
        message = '诊断采集退出码: ' + str(result.returncode) + '\n' + result.stdout.decode('utf-8', 'replace')[-12000:]
    except (OSError, subprocess.TimeoutExpired) as error:
        message = '诊断采集失败或超时: ' + str(error)
    output.write_text(message + '\n', encoding='utf-8')


def copy_evidence(container_id, evidence):
    """限制复制等待；失败时明确保留诊断，不能将缺失证据当作通过。"""
    try:
        if not isinstance(container_id, str) or re.fullmatch(r'[0-9a-f]{64}', container_id) is None:
            raise ValueError('证据来源必须为已验证的完整容器 ID')
        result = subprocess.run(['docker', 'cp', container_id + ':/evidence/.', str(evidence)],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=45, check=False)
        if result.returncode:
            raise RuntimeError('Docker 证据复制失败，退出码 ' + str(result.returncode))
        return True
    except (OSError, subprocess.TimeoutExpired, RuntimeError, ValueError) as error:
        (Path(evidence) / 'evidence-copy-error.log').write_text('证据复制失败或超时: ' + str(error) + '\n', encoding='utf-8')
        return False


def cleanup_owned_container(name, evidence, expected_id=None):
    """只删除经名称、任务标签和完整 ID 验证的本次容器及匿名卷。"""
    try:
        inspected = subprocess.run(['docker', 'inspect', name], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=45, check=False)
        if inspected.returncode:
            raise RuntimeError('无法检查本次隔离容器，退出码 ' + str(inspected.returncode))
        entries = json.loads(inspected.stdout.decode('utf-8', 'replace'))
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise ValueError('容器检查结果无效')
        info = entries[0]
        container_id = info.get('Id')
        if (not isinstance(container_id, str) or re.fullmatch(r'[0-9a-f]{64}', container_id) is None or
                info.get('Name') != '/' + name or info.get('Config', {}).get('Labels', {}).get('aig.fixture.owner') != name or
                (expected_id is not None and container_id != expected_id)):
            raise ValueError('本次隔离容器名称、标签或完整 ID 不匹配')
        removed = subprocess.run(['docker', 'rm', '-f', '-v', container_id], stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, timeout=45, check=False)
        if removed.returncode:
            raise RuntimeError('本次隔离容器清理失败，退出码 ' + str(removed.returncode))
        return True
    except (OSError, subprocess.TimeoutExpired, RuntimeError, ValueError, TypeError, AttributeError) as error:
        (Path(evidence) / 'cleanup-error.log').write_text('隔离容器清理失败或身份无法确认: ' + str(error) + '\n', encoding='utf-8')
        return False


class ArchiveDirectory:
    """只在确认容器卸载后删除本任务的归档目录。"""

    def __init__(self, parent):
        self.parent = Path(parent).resolve(strict=True)
        self.path = None
        self.safe_to_remove = True

    def __enter__(self):
        self.path = Path(tempfile.mkdtemp(prefix='aig-real-v112-', dir=self.parent))
        return str(self.path)

    def __exit__(self, exc_type, error, traceback):
        if not self.safe_to_remove:
            return False
        try:
            # 路径为本次 mkdtemp 生成；再次核对最终路径，不跟随链接删除。
            if self.path.is_symlink() or self.path.resolve(strict=True).parent != self.parent:
                raise RuntimeError('归档临时目录已变化，拒绝删除')
            shutil.rmtree(self.path)
        except Exception as cleanup_error:
            if error is not None:
                error.add_note('归档目录清理失败: ' + str(cleanup_error))
            else:
                raise
        return False


def run(args, timeout=3600, monitor_path=None, on_timeout=None):
    deadline = activity_time() + timeout
    with tempfile.TemporaryFile() as capture:
        proc = subprocess.Popen([str(x) for x in args], stdout=capture, stderr=subprocess.STDOUT)
        try:
            while proc.poll() is None:
                if activity_time() > deadline:
                    error = TimeoutError('命令活动时间超时')
                    if on_timeout is not None:
                        try:
                            on_timeout()
                        except Exception as diagnostic_error:
                            error.add_note('超时诊断采集失败: ' + str(diagnostic_error))
                    raise error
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
    container_id = None
    archive_directory = ArchiveDirectory(evidence)
    with archive_directory as directory:
        archive = Path(directory) / 'images.tar'
        run(['docker', 'save', '-o', archive, *IMAGES], monitor_path=evidence)
        try:
            command = ['docker', 'run', '-d', '--privileged', '--network=none', '--entrypoint', 'dockerd', '--name', name,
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
            # overlay2 只用于测试容器的匿名卷，不影响宿主 Docker 存储驱动。
            archive_directory.safe_to_remove = False
            run(command + ['aig-dual-harness:task-v112', '--host=unix:///var/run/docker.sock',
                           '--storage-driver=overlay2', '--iptables=true'], monitor_path=evidence)
            info = json.loads(run(['docker', 'inspect', name], monitor_path=evidence))[0]
            container_id = info['Id']
            if re.fullmatch(r'[0-9a-f]{64}', container_id) is None:
                raise RuntimeError('隔离容器完整 ID 无效')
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
                # 六个串行入口各有一小时上限；额外两小时留给基线与镜像处理。
                output = run(['docker', 'exec', name, 'python3', '/tools/fixture/run_real_v112_inside.py'],
                             timeout=8 * 3600, monitor_path=evidence,
                             on_timeout=lambda: collect_timeout_diagnostics(container_id, evidence))
                (evidence / 'fixture.log').write_text(output, encoding='utf-8')
                print(output)
            except Exception as error:
                (evidence / 'fixture.log').write_text(str(error), encoding='utf-8')
                raise
            finally:
                original_error = sys.exc_info()[1]
                if not copy_evidence(container_id, evidence):
                    if original_error is not None:
                        original_error.add_note('证据复制失败，详见 evidence-copy-error.log')
                    else:
                        raise RuntimeError('隔离测试证据复制失败')
        finally:
            # 先核实并清理本次容器，再释放只读归档；失败不能被报告为成功。
            original_error = sys.exc_info()[1]
            if not archive_directory.safe_to_remove and cleanup_owned_container(name, evidence, expected_id=container_id):
                archive_directory.safe_to_remove = True
            elif not archive_directory.safe_to_remove:
                message = '隔离容器清理失败；保留可能仍被挂载的归档: ' + directory
                with (evidence / 'cleanup-error.log').open('a', encoding='utf-8') as stream:
                    stream.write(message + '\n')
                if original_error is not None:
                    original_error.add_note(message)
                else:
                    raise RuntimeError(message)


if __name__ == '__main__':
    main()
