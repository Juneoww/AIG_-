#!/usr/bin/env python3
"""功能：两轮真实隔离验收通过后，从固定候选生成逐字节对应的规则入口。
实现：快照全部测试输入；先验收候选，再去除唯一隔离守卫并验收正式入口。
输入：--candidate 候选目录、--rules 旧规则包、--delivery 平台目录、--output 新目录及 --failure-evidence 新目录。
输出：验收通过后的入口、资源包和双轮证据；失败时不产生输出目录，另存限量诊断。
依赖：真实生命周期夹具及其 Docker/镜像/磁盘依赖。不可使用外部通过标记替代测试。
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPT = 'update-rules-2026.11.27-002-platform-v1.1.2.sh'
RESOURCE = 'rules-2026.11.27-002-platform-v1.1.2-intranet.tar.gz'
GUARD = (b'# \xe6\x9c\xac\xe6\x96\x87\xe4\xbb\xb6\xe4\xbb\x85\xe4\xbe\x9b\xe9\x9a\x94\xe7\xa6\xbb\xe8\xaf\x95\xe9\xaa\x8c\xef\xbc\x8c\xe4\xb8\x8d\xe8\x83\xbd\xe5\x9c\xa8\xe6\x9c\x8d\xe5\x8a\xa1\xe5\x99\xa8\xe9\x83\xa8\xe7\xbd\xb2\xe3\x80\x82\n'
         b'if [[ ${AIG_ISOLATED_TEST_ONLY:-} != 1 ]]; then\n'
         b"  printf '%s\\n' '\xe4\xbb\x85\xe4\xbe\x9b\xe9\x9a\x94\xe7\xa6\xbb\xe6\xb5\x8b\xe8\xaf\x95\xef\xbc\x8c\xe4\xb8\x8d\xe5\x8f\xaf\xe9\x83\xa8\xe7\xbd\xb2' >&2\n"
         b'  exit 98\nfi\n')
TEXT_REPLACEMENTS = tuple((old.encode('utf-8'), new.encode('utf-8')) for old, new in (
    ('# 功能：按升级契约1.0离线迁移或更新三个独立规则目录，重建Web并验收与自动回滚。',
     '# 功能：离线更新三个已解耦规则目录，重建Web并验收与自动回滚。'),
    ('# 输入：同目录配套资源包；--migrate仅首次迁移，--web-container选择多实例目标。',
     '# 输入：同目录配套资源包；--web-container选择多实例目标。'),
    ('# 用法：sudo bash update-rules-2026.11.27-002.sh [--migrate] [--web-container 容器] [--allow-official-deletions]',
     '# 用法：sudo bash update-rules-2026.11.27-002-platform-v1.1.2.sh [--web-container 容器] [--allow-official-deletions]'),
    ('# 该隔离候选只允许在已持锁、已建立维护入口后调用交接适配器。',
     '# 只允许在已持锁、已建立维护入口后调用交接适配器。'),
    ("--help|-h) printf '用法：sudo bash %s [--migrate] [--web-container 容器] [--allow-official-deletions]\\n首次迁移只保留当前规则；随后不带--migrate执行官方更新。\\n'",
     "--help|-h) printf '用法：sudo bash %s [--web-container 容器] [--allow-official-deletions]\\n仅支持已解耦的规则目录更新。\\n'"),
    ('v1.1.2隔离候选仅支持已解耦规则更新', 'v1.1.2仅支持已解耦规则更新'),
))
REQUIRED_STAGES = (
    'real_source_healthy_agent_registered_and_knowledge_read',
    'platform_upgrade_preserves_history_rules_checker_and_installs_mcp',
    'rule_failure_after_swap_recovers_rules_and_services',
    'rule_update_and_repeat',
    'platform_rollback_after_rules_update',
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def digest_file(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(chunk)
    return value.hexdigest()


def snapshot_directory(source, target):
    source = Path(source)
    if source.is_symlink() or not source.is_dir():
        raise ValueError('输入必须是普通目录')
    for path in source.rglob('*'):
        if path.is_symlink():
            raise ValueError('快照输入不能含符号链接')
    shutil.copytree(source, target, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))


def manifest(directory):
    return {str(p.relative_to(directory)).replace(os.sep, '/'): digest_file(p)
            for p in sorted(directory.rglob('*')) if p.is_file()}


def prepare_formal_fixture(tools):
    # 仅修改临时夹具快照：夹具自身仍需隔离变量，规则入口子进程不继承它。
    inside = tools / 'fixture/run_real_v112_inside.py'
    text = inside.read_text(encoding='utf-8')
    old = '    result = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3600)'
    new = ("    child_env = dict(os.environ)\n"
           "    if label.startswith('rules-'): child_env.pop('AIG_ISOLATED_TEST_ONLY', None)\n"
           "    result = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=3600, env=child_env)")
    if text.count(old) != 1:
        raise ValueError('正式验收夹具契约已变化')
    inside.write_text(text.replace(old, new), encoding='utf-8', newline='\n')


def run_fixture(tools, rules, delivery, candidate, evidence, formal):
    subprocess.run([sys.executable, str(tools / 'docker_real_v112_fixture_test.py'),
                    '--rules', str(rules), '--delivery', str(delivery),
                    '--rules-candidate', str(candidate), '--evidence', str(evidence)], check=True)


def check_report(evidence):
    report = json.loads((evidence / 'report.json').read_text(encoding='utf-8'))
    if not isinstance(report, dict) or any(not report.get(stage) for stage in REQUIRED_STAGES):
        raise ValueError('真实验收阶段缺失或失败')


@contextmanager
def preserve_failure_evidence(root, destination):
    try:
        yield
    except BaseException as error:
        if destination is not None:
            try:
                destination.mkdir()
                (destination / 'failure.txt').write_text(str(error)[-12000:], encoding='utf-8')
                for stage in ('candidate-evidence', 'formal-evidence'):
                    source = root / stage
                    if not source.is_dir() or source.is_symlink():
                        continue
                    target = destination / stage
                    target.mkdir()
                    files = sorted(p for p in source.iterdir() if p.suffix in ('.log', '.json') and p.is_file() and not p.is_symlink())
                    for item in files[:32]:
                        with item.open('rb') as stream:
                            size = item.stat().st_size
                            stream.seek(max(0, size - 1024 * 1024))
                            (target / item.name).write_bytes(stream.read(1024 * 1024))
                    diagnostics = source / 'diagnostics'
                    if diagnostics.is_dir() and not diagnostics.is_symlink():
                        remaining, count, visited = 8 * 1024 * 1024, 0, 0
                        for directory, dirs, names in os.walk(diagnostics, followlinks=False):
                            visited += 1
                            if visited > 128 or count >= 64 or remaining <= 0:
                                break
                            directory = Path(directory)
                            depth = len(directory.relative_to(diagnostics).parts)
                            dirs[:] = sorted(d for d in dirs if not (directory / d).is_symlink()) if depth < 4 else []
                            for name in sorted(names):
                                item = directory / name
                                if count >= 64 or remaining <= 0:
                                    break
                                if (item.suffix not in ('.log', '.json') and name != 'MAINTENANCE.txt') or item.is_symlink() or not item.is_file():
                                    continue
                                limit = min(1024 * 1024, remaining)
                                with item.open('rb') as stream:
                                    stream.seek(max(0, item.stat().st_size - limit))
                                    data = stream.read(limit)
                                destination_file = target / 'diagnostics' / item.relative_to(diagnostics)
                                destination_file.parent.mkdir(parents=True, exist_ok=True)
                                destination_file.write_bytes(data)
                                remaining -= len(data)
                                count += 1
            except Exception as copy_error:
                error.add_note('保留失败证据未完成: ' + str(copy_error))
        raise


def promote(candidate, rules, delivery, output, failure_evidence=None):
    candidate, rules, delivery, output = map(Path, (candidate, rules, delivery, output))
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise ValueError('输出必须是不存在的新目录')
    if rules.is_symlink() or not rules.is_file():
        raise ValueError('旧规则包必须是普通文件')
    if failure_evidence is not None:
        failure_evidence = Path(failure_evidence)
        if (failure_evidence.exists() or failure_evidence.is_symlink() or
                not failure_evidence.parent.is_dir() or failure_evidence.resolve() == output.resolve()):
            raise ValueError('失败证据必须是与输出不同、且不存在的新目录')
    with tempfile.TemporaryDirectory(prefix='.aig-promotion-', dir=output.parent) as tmp, \
            preserve_failure_evidence(Path(tmp), failure_evidence):
        root = Path(tmp)
        snapshot_directory(candidate, root / 'candidate')
        snapshot_directory(delivery, root / 'delivery')
        snapshot_directory(Path(__file__).resolve().parent, root / 'tools')
        shutil.copyfile(rules, root / 'baseline.tgz')
        candidate = root / 'candidate'
        initial = manifest(candidate)
        record = json.loads((candidate / 'TEST-ONLY-RECORD.json').read_text(encoding='utf-8'))
        script, resource = (candidate / SCRIPT).read_bytes(), (candidate / RESOURCE).read_bytes()
        if record.get('status') != 'isolated-test-only' or record.get('script_sha256') != digest(script) or record.get('resource_sha256') != digest(resource):
            raise ValueError('候选记录与实际字节不符')
        if not script.startswith(b'#!/usr/bin/env bash\n' + GUARD) or script.count(GUARD) != 1:
            raise ValueError('隔离守卫不是唯一预期前缀')
        formal = script.replace(GUARD, b'', 1)
        for old, new in TEXT_REPLACEMENTS:
            if formal.count(old) != 1:
                raise ValueError('正式入口文案契约已变化')
            formal = formal.replace(old, new, 1)
        if b'AIG_ISOLATED_TEST_ONLY' in formal:
            raise ValueError('正式入口仍包含隔离变量')
        tools, delivery, baseline = root / 'tools', root / 'delivery', root / 'baseline.tgz'
        shared = {'baseline_sha256': digest_file(baseline), 'delivery': manifest(delivery)}
        candidate_tools = manifest(tools)
        run_fixture(tools, baseline, delivery, candidate, root / 'candidate-evidence', False)
        check_report(root / 'candidate-evidence')
        if manifest(candidate) != initial or manifest(tools) != candidate_tools:
            raise ValueError('候选或夹具在验收中发生变化')
        if digest_file(baseline) != shared['baseline_sha256'] or manifest(delivery) != shared['delivery']:
            raise ValueError('验收输入在测试期间发生变化')
        release = root / 'release'
        release.mkdir()
        (release / SCRIPT).write_bytes(formal)
        (release / RESOURCE).write_bytes(resource)
        before_formal = manifest(release)
        prepare_formal_fixture(tools)
        formal_tools = manifest(tools)
        run_fixture(tools, baseline, delivery, release, root / 'formal-evidence', True)
        check_report(root / 'formal-evidence')
        if manifest(release) != before_formal or (release / SCRIPT).read_bytes() != formal or (release / RESOURCE).read_bytes() != resource:
            raise ValueError('正式入口或资源包验收期间发生变化')
        if manifest(tools) != formal_tools or digest_file(baseline) != shared['baseline_sha256'] or manifest(delivery) != shared['delivery']:
            raise ValueError('验收输入在测试期间发生变化')
        (release / 'PROMOTION-RECORD.json').write_text(json.dumps({
            'status': 'validated-isolated-lifecycle', 'candidate': initial,
            'release': before_formal, 'candidate_tools': candidate_tools, 'formal_tools': formal_tools,
            'shared_inputs': shared, 'candidate_report_sha256': digest((root / 'candidate-evidence/report.json').read_bytes()),
            'formal_report_sha256': digest((root / 'formal-evidence/report.json').read_bytes()),
            'difference': 'exact isolated-test prefix removed and explicitly mapped help/comments corrected',
        }, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        shutil.copytree(root / 'candidate-evidence', release / 'candidate-evidence')
        shutil.copytree(root / 'formal-evidence', release / 'formal-evidence')
        os.mkdir(output)
        try:
            for item in release.iterdir():
                shutil.move(str(item), output / item.name)
        except BaseException:
            shutil.rmtree(output)
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('candidate', 'rules', 'delivery', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--failure-evidence', required=True, type=Path, help='失败时保存少量日志和报告的新目录')
    args = parser.parse_args()
    promote(args.candidate, args.rules, args.delivery, args.output, failure_evidence=args.failure_evidence)


if __name__ == '__main__':
    main()
