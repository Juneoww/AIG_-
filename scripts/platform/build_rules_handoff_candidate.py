#!/usr/bin/env python3
"""功能：从固定 r3 字节生成带身份交接的隔离规则候选，保留全部测试守卫。
实现：校验来源摘要和归档成员；嵌入交接内核/适配器并用精确替换接线。
输入：--source 固定 r3 目录、--output 不存在的输出目录和本工具目录源码；
输出：带私有资源快照的隔离候选及摘要。
依赖：Python3 标准库；仅生成隔离测试品，不发布、不修改现有规则库。
"""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tarfile

SCRIPT = 'update-rules-2026.11.27-002-platform-v1.1.2.sh'
RESOURCE = 'rules-2026.11.27-002-platform-v1.1.2-intranet.tar.gz'
EXPECTED_SCRIPT = '5918ac972c9a2be77d0d306f8ac1143ad5b7dcd2a19e48b36f62b2b48c0d2862'
EXPECTED_RESOURCE = '645257e37b7b8e6e8a58969a8c7dc912f0f2e151b8a590e033c0bbec999d26be'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError('候选接线契约与固定来源不符: ' + old[:100])
    return text.replace(old, new)


def transform(text, resource_sha):
    text = once(text, "EXPECTED_SHA='" + EXPECTED_RESOURCE + "'", "EXPECTED_SHA='" + resource_sha + "'")
    text = once(text, 'for tool in docker sha256sum tar readlink flock cp mv mktemp date stat iptables ip6tables;',
                'for tool in docker sha256sum tar readlink flock cp mv mktemp date stat iptables ip6tables python3 rm timeout;')
    text = once(text, 'MUTATING=0; COMMITTED=0; ALLOW_DELETIONS=0; MIGRATION_ROOT_ADDED=0; RULE_CFG_ADDED=0',
                'MUTATING=0; COMMITTED=0; ALLOW_DELETIONS=0; MIGRATION_ROOT_ADDED=0; RULE_CFG_ADDED=0\nHANDOFF_JOURNAL="$BASE/.rules-platform-handoff.json"; HANDOFF_WRITING=0; HANDOFF_RELEASE_STARTED=0; HANDOFF_RELEASE_CONTAINED=0')
    anchor = '# 核对精确子挂载根内的真实身份权限；候选单独挂载，避免只读BASE下创建不存在的目标。'
    text = once(text, anchor, '''# BEGIN AIG VERIFIED RESOURCE SNAPSHOT
snapshot_resource() {
    python3 - "$PACKAGE" "$WORK/resource-package.tar.gz" "$EXPECTED_SHA" <<'PY_SNAPSHOT'
import hashlib, os, re, stat, sys

source, destination, expected = sys.argv[1:]
limit = 128 * 1024 * 1024
if re.fullmatch(r'[0-9a-f]{64}', expected) is None:
    raise SystemExit('资源摘要格式错误')
flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
source_fd = os.open(source, flags)
created = False
try:
    info = os.fstat(source_fd)
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError('资源包必须为大小有界的普通文件')
    destination_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    created = True
    digest, total = hashlib.sha256(), 0
    with os.fdopen(destination_fd, 'wb') as output:
        while True:
            block = os.read(source_fd, min(1024 * 1024, limit + 1 - total))
            if not block:
                break
            total += len(block)
            if total > limit:
                raise ValueError('资源包超过大小上限')
            digest.update(block)
            output.write(block)
        output.flush()
        os.fsync(output.fileno())
    if digest.hexdigest() != expected:
        raise ValueError('配套资源包 SHA256 不匹配')
except BaseException:
    if created:
        os.unlink(destination)
    raise
finally:
    os.close(source_fd)
PY_SNAPSHOT
}
# END AIG VERIFIED RESOURCE SNAPSHOT

# 该隔离候选只允许在已持锁、已建立维护入口后调用交接适配器。
handoff() {
    python3 "$WORK/resource/rules_handoff_driver.py" "$1" --work "$WORK" --chain "$GATE_CHAIN"
}

# BEGIN AIG GUARDED MAINTENANCE RELEASE
# 防护撤销可能只完成一部分；此时验证目标Web已停止，不推断维护入口仍完整。
contain_failed_release() {
    local state
    [[ -n ${WEB:-} ]] || { printf '无法确认Web身份，维护入口状态未知。\\n' >&2; return 1; }
    timeout 40s docker stop --time 30 "$WEB" >/dev/null 2>&1 || :
    state=$(timeout 15s docker inspect --format '{{.State.Running}}' "$WEB" 2>/dev/null) || state=unknown
    if [[ $state != false ]]; then
        printf '紧急：维护入口状态未知且Web未确认停止，立即人工隔离。\\n' >&2
        return 1
    fi
    HANDOFF_RELEASE_CONTAINED=1
    printf '维护入口解除未完成，Web已停止，保留现场。\\n' >&2
}

release_maintenance() {
    HANDOFF_RELEASE_STARTED=1
    if maintenance_end; then
        HANDOFF_RELEASE_STARTED=0
        return 0
    fi
    contain_failed_release || :
    return 1
}
# END AIG GUARDED MAINTENANCE RELEASE

# BEGIN AIG FIXTURE CLEANUP
# 仅确认移除本次 fixture 后清除身份；失败时必须阻止自动开放入口。
cleanup_fixture() {
    [[ -n ${FIXTURE:-} ]] || return 0
    if docker rm -f "$FIXTURE" >/dev/null 2>&1; then
        FIXTURE=''
        return 0
    fi
    printf '无法确认移除验收容器，保留维护现场：%s\\n' "$FIXTURE" >&2
    return 1
}
# END AIG FIXTURE CLEANUP

''' + anchor)
    anchor = '    trap - ERR INT TERM EXIT\n    set +e\n'
    text = once(text, anchor, anchor + '''    # 一旦尝试提交交接，即使日志已提交/清除也不能再次重建或自动开放入口。
    [[ -n ${WORK:-} ]] && rm -f -- "$WORK/resource-package.tar.gz"
    if (( HANDOFF_WRITING == 1 )); then
        if (( HANDOFF_RELEASE_STARTED == 1 && HANDOFF_RELEASE_CONTAINED == 0 )); then
            contain_failed_release || :
        fi
        printf '交接期间失败，保留当前数据和现场；请检查Web与维护入口实际状态。\\n' >&2
        exit "$status"
    fi
    # 计划开始写回执后不能再更换Web或打开入口；保留日志与维护入口人工恢复。
    if [[ -e $HANDOFF_JOURNAL || -L $HANDOFF_JOURNAL ]]; then
        phase=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["phase"])' "$HANDOFF_JOURNAL" 2>/dev/null)
        if [[ $phase != 'prepared' || $STOP_ATTEMPTED != 1 ]]; then
            printf '交接状态未知或已开始写入，保留维护入口和现场人工处理：%s\\n' "$HANDOFF_JOURNAL" >&2
            exit "$status"
        fi
    fi
''')
    text = once(text, '                business_files verify || ok=0\n',
                '                business_files verify || ok=0\n                if (( ok == 1 )) && [[ -e $HANDOFF_JOURNAL ]]; then handoff commit || ok=0; fi\n')
    text = once(text, '    [[ -z $FIXTURE ]] || docker rm -f "$FIXTURE" >/dev/null 2>&1',
                '    cleanup_fixture || ok=0')
    text = once(text, '    if [[ -n $FIXTURE ]]; then docker rm -f "$FIXTURE" >/dev/null; FIXTURE=\'\'; fi',
                '    if [[ $rollback != 1 ]]; then cleanup_fixture || return 1; fi')
    text = once(text, '            maintenance_end || ok=0\n', '            release_maintenance || ok=0\n')
    text = once(text, "            printf '已恢复原规则、原挂载及Web，并完成恢复验收。\\n' >&2",
                "            if (( ok == 1 )); then printf '已恢复原规则、原挂载及Web，并完成恢复验收。\\n' >&2; else printf '恢复验收已完成，但维护入口解除失败；请检查Web和现场。\\n' >&2; fi")
    text = once(text, 'if declare -F maintenance_end >/dev/null; then maintenance_end || ok=0; fi',
                'if declare -F maintenance_end >/dev/null; then release_maintenance || ok=0; fi')
    text = once(text, 'maintenance_end || fail "维护入口未恢复，请查看 $WORK/MAINTENANCE.txt"\nmv -- "$BACKUP/DEPLOYED.pending" "$BACKUP/DEPLOYED.txt"',
                'mv -- "$BACKUP/DEPLOYED.pending" "$BACKUP/DEPLOYED.txt"\nrelease_maintenance || fail "维护入口解除失败，请查看 $WORK/MAINTENANCE.txt"')
    text = once(text, 'ORIGINAL_CF_ARGS=("${CF_ARGS[@]}")',
                '[[ $MODE == update ]] || fail "v1.1.2隔离候选仅支持已解耦规则更新"\nORIGINAL_CF_ARGS=("${CF_ARGS[@]}")')
    text = once(text, '[[ -f $PACKAGE && ! -L $PACKAGE && $(sha256sum -- "$PACKAGE" | cut -d\' \' -f1) == "$EXPECTED_SHA" ]] || fail \'配套资源包缺失或SHA256不匹配\'',
                '[[ ! -L $PACKAGE ]] || fail \'配套资源包不能为链接\'')
    text = once(text, 'WORK=$(mktemp -d "$BASE/.aig-rule-contract.$VERSION.XXXXXX")',
                '[[ ! -e $HANDOFF_JOURNAL && ! -L $HANDOFF_JOURNAL ]] || fail "存在未完成身份交接，禁止继续"\nWORK=$(mktemp -d "$BASE/.aig-rule-contract.$VERSION.XXXXXX")')
    text = once(text, 'mkdir "$WORK/resource"\ntar --no-same-owner -xzf "$PACKAGE" -C "$WORK/resource"',
                '''snapshot_resource
mkdir "$WORK/resource" || { rm -f -- "$WORK/resource-package.tar.gz"; fail '无法创建资源目录'; }
if ! tar --no-same-owner -xzf "$WORK/resource-package.tar.gz" -C "$WORK/resource"; then
    rm -f -- "$WORK/resource-package.tar.gz"
    fail '资源包解压失败'
fi
rm -f -- "$WORK/resource-package.tar.gz"''')
    text = once(text, 'maintenance_begin\nhelper idle --database "$DB_SOURCE/tasks.db"',
                'maintenance_begin\nhandoff prepare\nhelper idle --database "$DB_SOURCE/tasks.db"')
    text = once(text, 'MERGED_SHA=$(helper aggregate --current "$RULE_ROOT")',
                'HANDOFF_WRITING=1\nhandoff commit\nMERGED_SHA=$(helper aggregate --current "$RULE_ROOT")')
    if 'AIG_ISOLATED_TEST_ONLY' not in text:
        raise ValueError('隔离守卫缺失')
    return text


def build(source, output_directory):
    source, output_directory = Path(source), Path(output_directory)
    if output_directory.exists() or output_directory.is_symlink():
        raise ValueError('输出目录已存在，拒绝覆盖')
    script, archive_data = (source / SCRIPT).read_bytes(), (source / RESOURCE).read_bytes()
    if sha(script) != EXPECTED_SCRIPT or sha(archive_data) != EXPECTED_RESOURCE:
        raise ValueError('r3 来源摘要不符')
    with tarfile.open(fileobj=io.BytesIO(archive_data), mode='r:gz') as original:
        members = original.getmembers()
        if any(not m.isfile() for m in members) or len({m.name for m in members}) != len(members):
            raise ValueError('规则资源成员不安全')
        entries = [(m, original.extractfile(m).read()) for m in members]
    names = {m.name for m, _ in entries}
    additions = ['rules_platform_handoff.py', 'rules_handoff_driver.py']
    if names.intersection(additions):
        raise ValueError('原包已有交接文件')
    tool_data = {name: (Path(__file__).parent / name).read_bytes() for name in additions}
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w:gz', format=tarfile.PAX_FORMAT) as archive:
        for member, data in entries:
            archive.addfile(member, io.BytesIO(data))
        for name in additions:
            data = tool_data[name]
            compile(data, name, 'exec')
            member = tarfile.TarInfo(name)
            member.mode, member.size, member.mtime = 0o644, len(data), 0
            archive.addfile(member, io.BytesIO(data))
    resource = output.getvalue()
    candidate = transform(script.decode('utf-8'), sha(resource)).encode('utf-8')
    output_directory.mkdir()
    (output_directory / SCRIPT).write_bytes(candidate)
    (output_directory / RESOURCE).write_bytes(resource)
    (output_directory / 'TEST-ONLY-RECORD.json').write_text(json.dumps({
        'status': 'isolated-test-only', 'source_script_sha256': sha(script),
        'source_resource_sha256': sha(archive_data), 'script_sha256': sha(candidate),
        'resource_sha256': sha(resource), 'inner_rules_sha256': sha(dict((m.name, data) for m, data in entries)['rules.tar.gz']),
        'new_tools': {name: sha(data) for name, data in tool_data.items()},
    }, indent=2, ensure_ascii=False) + '\n', encoding='utf-8')
    print('仅供隔离测试；严禁移除守卫或发布:', output_directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path, help='固定 r3 规则候选目录')
    parser.add_argument('--output', required=True, type=Path, help='不存在的新测试候选目录')
    args = parser.parse_args()
    build(args.source, args.output)


if __name__ == '__main__':
    main()
