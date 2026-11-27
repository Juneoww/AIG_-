"""测试规则候选构建器：安全快照、固定来源及隔离守卫。"""
import hashlib
import importlib.util
import io
import json
import subprocess
import tarfile
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

TOOL = Path(__file__).with_name('build_rules_handoff_candidate.py')
SPEC = importlib.util.spec_from_file_location('candidate_builder', TOOL)
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


def template():
    return '''#!/bin/bash
# AIG_ISOLATED_TEST_ONLY
EXPECTED_SHA=''' + "'" + BUILDER.EXPECTED_RESOURCE + "'" + '''
for tool in docker sha256sum tar readlink flock cp mv mktemp date stat iptables ip6tables; do :; done
MUTATING=0; COMMITTED=0; ALLOW_DELETIONS=0; MIGRATION_ROOT_ADDED=0; RULE_CFG_ADDED=0
# 核对精确子挂载根内的真实身份权限；候选单独挂载，避免只读BASE下创建不存在的目标。
accept_rules() {
    local rollback=${1:-0} source=$2 fixture_ip
    if [[ -n $FIXTURE ]]; then docker rm -f "$FIXTURE" >/dev/null; FIXTURE=''; fi
}
# END ACCEPT_RULES TEST FIXTURE
    trap - ERR INT TERM EXIT
    set +e
    [[ -z $FIXTURE ]] || docker rm -f "$FIXTURE" >/dev/null 2>&1
                business_files verify || ok=0
            maintenance_end || ok=0
            printf '已恢复原规则、原挂载及Web，并完成恢复验收。\\n' >&2
        if declare -F maintenance_end >/dev/null; then maintenance_end || ok=0; fi
ORIGINAL_CF_ARGS=("${CF_ARGS[@]}")
[[ -f $PACKAGE && ! -L $PACKAGE && $(sha256sum -- "$PACKAGE" | cut -d' ' -f1) == "$EXPECTED_SHA" ]] || fail '配套资源包缺失或SHA256不匹配'
WORK=$(mktemp -d "$BASE/.aig-rule-contract.$VERSION.XXXXXX")
mkdir "$WORK/resource"
tar --no-same-owner -xzf "$PACKAGE" -C "$WORK/resource"
maintenance_begin
helper idle --database "$DB_SOURCE/tasks.db"
STOP_ATTEMPTED=1
MERGED_SHA=$(helper aggregate --current "$RULE_ROOT")
maintenance_end || fail "维护入口未恢复，请查看 $WORK/MAINTENANCE.txt"
mv -- "$BACKUP/DEPLOYED.pending" "$BACKUP/DEPLOYED.txt"
'''


def resource(path, content):
    with tarfile.open(path, 'w:gz') as tar:
        entry = tarfile.TarInfo('sentinel')
        entry.size = len(content)
        tar.addfile(entry, io.BytesIO(content))


class CandidateTest(unittest.TestCase):
    def test_rollback_acceptance_does_not_remove_prior_fixture(self):
        transformed = BUILDER.transform(template(), 'a' * 64)
        function = 'accept_rules() {' + transformed.split('accept_rules() {', 1)[1].split('# END ACCEPT_RULES TEST FIXTURE', 1)[0]
        harness = function + '''
set -u
FIXTURE=aig-rules-check-test
docker() { return 99; }
accept_rules 1 /rules || exit 5
[[ $FIXTURE == aig-rules-check-test ]]
'''
        result = subprocess.run(['bash', '-c', harness], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_cleanup_is_exactly_once_and_failure_retains_identity(self):
        transformed = BUILDER.transform(template(), 'a' * 64)
        begin, end = '# BEGIN AIG FIXTURE CLEANUP\n', '# END AIG FIXTURE CLEANUP\n'
        self.assertIn(begin, transformed)
        functions = transformed.split(begin, 1)[1].split(end, 1)[0]
        harness = functions + '''
set -u
FIXTURE=aig-rules-check-test
LOG=$1
docker() { printf '%s\\n' "$*" >>"$LOG"; return 1; }
cleanup_fixture && exit 5
[[ $FIXTURE == aig-rules-check-test ]] || exit 6
docker() { printf '%s\\n' "$*" >>"$LOG"; return 0; }
cleanup_fixture || exit 7
[[ -z $FIXTURE ]] || exit 8
cleanup_fixture || exit 9
'''
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / 'docker.log'
            result = subprocess.run(['bash', '-c', harness, 'test', str(log)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(log.read_text().splitlines(), ['rm -f aig-rules-check-test'] * 2)

    def test_record_is_committed_before_maintenance_is_opened(self):
        result = BUILDER.transform(template(), 'a' * 64)
        self.assertLess(result.index('mv -- "$BACKUP/DEPLOYED.pending"'),
                        result.index('release_maintenance || fail'))

    def test_failed_maintenance_release_stops_and_checks_only_web(self):
        result = BUILDER.transform(template(), 'a' * 64)
        begin = '# BEGIN AIG GUARDED MAINTENANCE RELEASE\n'
        end = '# END AIG GUARDED MAINTENANCE RELEASE\n'
        self.assertIn(begin, result)
        functions = result.split(begin, 1)[1].split(end, 1)[0]
        harness = functions + '''
set -u
WEB=web-validated-id
LOG=$1
HANDOFF_RELEASE_STARTED=0
maintenance_end() { printf 'maintenance-failed\\n'; return 1; }
timeout() { shift; "$@"; }
docker() {
    printf 'docker:%s\\n' "$*" >>"$LOG"
    if [[ $1 == inspect ]]; then printf 'false\\n'; fi
}
if release_maintenance; then exit 10; fi
'''
        with tempfile.TemporaryDirectory() as temporary:
            log = Path(temporary) / 'docker.log'
            executed = subprocess.run(['bash', '-c', harness, 'test', str(log)], capture_output=True, text=True)
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertEqual(log.read_text().splitlines(), [
                'docker:stop --time 30 web-validated-id',
                'docker:inspect --format {{.State.Running}} web-validated-id'])

            log.unlink()
            uncertain = harness.replace("printf 'false\\n'", "printf 'true\\n'")
            executed = subprocess.run(['bash', '-c', uncertain, 'test', str(log)], capture_output=True, text=True)
            self.assertEqual(executed.returncode, 0, executed.stderr)
            self.assertIn('未确认停止', executed.stderr)
            self.assertNotIn('Web已停止', executed.stderr)

    def test_successful_release_does_not_stop_web(self):
        result = BUILDER.transform(template(), 'a' * 64)
        functions = result.split('# BEGIN AIG GUARDED MAINTENANCE RELEASE\n', 1)[1].split(
            '# END AIG GUARDED MAINTENANCE RELEASE\n', 1)[0]
        harness = functions + '''
set -u
WEB=web-validated-id
HANDOFF_RELEASE_STARTED=0
maintenance_end() { return 0; }
docker() { exit 10; }
release_maintenance
[[ $HANDOFF_RELEASE_STARTED == 0 ]]
'''
        executed = subprocess.run(['bash', '-c', harness], capture_output=True, text=True)
        self.assertEqual(executed.returncode, 0, executed.stderr)

    def test_wiring_is_guarded_and_transactional(self):
        result = BUILDER.transform(template(), 'a' * 64)
        self.assertIn('AIG_ISOLATED_TEST_ONLY', result)
        self.assertIn("EXPECTED_SHA='" + 'a' * 64 + "'", result)
        self.assertEqual(result.count('handoff prepare'), 1)
        self.assertEqual(result.count('handoff commit'), 2)
        self.assertLess(result.index('maintenance_begin\n'), result.index('handoff prepare'))
        self.assertLess(result.index('handoff prepare'), result.index('STOP_ATTEMPTED=1\n'))
        self.assertIn("$phase != 'prepared'", result)
        self.assertIn('rm -f -- "$WORK/resource-package.tar.gz"', result)
        self.assertIn('[[ -n ${WORK:-} ]] && rm -f -- "$WORK/resource-package.tar.gz"', result)
        self.assertNotIn('tar --no-same-owner -xzf "$PACKAGE"', result)

    def test_replacing_source_after_validation_cannot_change_extracted_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trusted, forged = root / 'resource.tgz', root / 'forged.tgz'
            resource(trusted, b'trusted')
            resource(forged, b'forged')
            digest = hashlib.sha256(trusted.read_bytes()).hexdigest()
            work = root / 'work'
            work.mkdir(mode=0o700)

            # 先证明旧做法确实会在哈希后读取替换后的归档。
            old = root / 'old'
            old.mkdir()
            original_bytes = trusted.read_bytes()
            self.assertEqual(hashlib.sha256(original_bytes).hexdigest(), digest)
            trusted.write_bytes(forged.read_bytes())
            subprocess.run(['tar', '-xzf', str(trusted), '-C', str(old)], check=True)
            self.assertEqual((old / 'sentinel').read_bytes(), b'forged')
            trusted.write_bytes(original_bytes)

            result = BUILDER.transform(template(), digest)
            begin = '# BEGIN AIG VERIFIED RESOURCE SNAPSHOT\n'
            end = '# END AIG VERIFIED RESOURCE SNAPSHOT\n'
            self.assertEqual(result.count(begin), 1, '候选缺少受验证的私有快照')
            function = result.split(begin, 1)[1].split(end, 1)[0]
            harness = function + '''
set -euo pipefail
PACKAGE=$1; WORK=$2; EXPECTED_SHA=$3
snapshot_resource
mv -- "$4" "$PACKAGE"
mkdir "$WORK/out"
tar --no-same-owner -xzf "$WORK/resource-package.tar.gz" -C "$WORK/out"
'''
            subprocess.run(['bash', '-c', harness, 'test', str(trusted), str(work), digest, str(forged)], check=True)
            self.assertEqual((work / 'out/sentinel').read_bytes(), b'trusted')
            self.assertNotEqual(hashlib.sha256(trusted.read_bytes()).hexdigest(), digest)

    def test_builder_requires_explicit_source_and_refuses_untrusted_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, output = Path(temporary) / 'source', Path(temporary) / 'output'
            source.mkdir()
            (source / BUILDER.SCRIPT).write_bytes(b'not the trusted source')
            (source / BUILDER.RESOURCE).write_bytes(b'not the trusted resource')
            with self.assertRaisesRegex(ValueError, '摘要'):
                BUILDER.build(source, output)
            self.assertFalse(output.exists())

    def test_bad_digest_and_symbolic_source_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trusted, link = root / 'resource.tgz', root / 'link.tgz'
            resource(trusted, b'trusted')
            link.symlink_to(trusted)
            result = BUILDER.transform(template(), 'a' * 64)
            function = result.split('# BEGIN AIG VERIFIED RESOURCE SNAPSHOT\n', 1)[1].split(
                '# END AIG VERIFIED RESOURCE SNAPSHOT\n', 1)[0]
            for source, digest in ((trusted, 'a' * 64), (link, hashlib.sha256(trusted.read_bytes()).hexdigest())):
                work = root / ('work-' + source.name)
                work.mkdir(mode=0o700)
                harness = function + '\nset -euo pipefail\nPACKAGE=$1; WORK=$2; EXPECTED_SHA=$3\nsnapshot_resource\n'
                result = subprocess.run(['bash', '-c', harness, 'test', str(source), str(work), digest],
                                        capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((work / 'resource-package.tar.gz').exists())

    def test_extraction_cleans_snapshot_on_success_and_failure(self):
        transformed = BUILDER.transform(template(), 'a' * 64)
        function = transformed.split('# BEGIN AIG VERIFIED RESOURCE SNAPSHOT\n', 1)[1].split('# END AIG VERIFIED RESOURCE SNAPSHOT', 1)[0]
        extraction = transformed.split('snapshot_resource\nmkdir "$WORK/resource"', 1)[1].split('maintenance_begin\n', 1)[0]
        extraction = 'snapshot_resource\nmkdir "$WORK/resource"' + extraction
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for valid in (True, False):
                package, work = root / f'package-{valid}', root / f'work-{valid}'
                work.mkdir(mode=0o700)
                if valid:
                    resource(package, b'trusted')
                else:
                    package.write_bytes(b'not a tar archive')
                digest = hashlib.sha256(package.read_bytes()).hexdigest()
                harness = function + '\nset -euo pipefail\nfail() { return 1; }\nPACKAGE=$1; WORK=$2; EXPECTED_SHA=$3\n' + extraction
                result = subprocess.run(['bash', '-c', harness, 'test', str(package), str(work), digest], capture_output=True)
                self.assertEqual(result.returncode == 0, valid, result.stderr.decode())
                self.assertFalse((work / 'resource-package.tar.gz').exists())
                if valid:
                    self.assertEqual((work / 'resource/sentinel').read_bytes(), b'trusted')

    def test_snapshot_cleaned_when_extraction_directory_cannot_be_created(self):
        transformed = BUILDER.transform(template(), 'a' * 64)
        function = transformed.split('# BEGIN AIG VERIFIED RESOURCE SNAPSHOT\n', 1)[1].split('# END AIG VERIFIED RESOURCE SNAPSHOT', 1)[0]
        extraction = transformed.split('snapshot_resource\n', 1)[1].split('maintenance_begin\n', 1)[0]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            package, work = root / 'package', root / 'work'
            work.mkdir(mode=0o700)
            (work / 'resource').mkdir()
            resource(package, b'trusted')
            digest = hashlib.sha256(package.read_bytes()).hexdigest()
            harness = function + '\nset -euo pipefail\nfail() { return 1; }\nPACKAGE=$1; WORK=$2; EXPECTED_SHA=$3\nsnapshot_resource\n' + extraction
            result = subprocess.run(['bash', '-c', harness, 'test', str(package), str(work), digest], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((work / 'resource-package.tar.gz').exists())

    def test_builder_accepts_only_pinned_source_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, output = root / 'source', root / 'output'
            source.mkdir()
            archive = source / BUILDER.RESOURCE
            with tarfile.open(archive, 'w:gz') as tar:
                item = tarfile.TarInfo('rules.tar.gz')
                item.size = 1
                tar.addfile(item, io.BytesIO(b'x'))
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            script = template().replace(BUILDER.EXPECTED_RESOURCE, digest).encode()
            (source / BUILDER.SCRIPT).write_bytes(script)
            original_read = Path.read_bytes
            reads = {}
            def changing_tools(path):
                if path.name in ('rules_platform_handoff.py', 'rules_handoff_driver.py'):
                    reads[path.name] = reads.get(path.name, 0) + 1
                    if reads[path.name] > 1:
                        return b'# changed after embedding\n'
                return original_read(path)
            with patch.object(BUILDER, 'EXPECTED_SCRIPT', hashlib.sha256(script).hexdigest()), \
                 patch.object(BUILDER, 'EXPECTED_RESOURCE', digest), \
                 patch.object(Path, 'read_bytes', changing_tools):
                BUILDER.build(source, output)
                self.assertIn('AIG_ISOLATED_TEST_ONLY', (output / BUILDER.SCRIPT).read_text())
                self.assertTrue((output / BUILDER.RESOURCE).is_file())
                record = json.loads((output / 'TEST-ONLY-RECORD.json').read_text())
                with tarfile.open(output / BUILDER.RESOURCE, 'r:gz') as tar:
                    for name, digest in record['new_tools'].items():
                        self.assertEqual(digest, hashlib.sha256(tar.extractfile(name).read()).hexdigest())
                with self.assertRaisesRegex(ValueError, '覆盖'):
                    BUILDER.build(source, output)


if __name__ == '__main__':
    unittest.main()
