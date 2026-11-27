#!/usr/bin/env python3
"""功能：在专用嵌套 Docker 引擎演练 v1.1.2 双服务升级事务。
实现：仅测试副本替换源身份，建立真实 Compose/SQLite/卷，运行真实 Bash 入口与故障注入。
输入：/tools 只读源码、专用 seed；输出：/evidence 结果；依赖：Docker/Compose、iptables、Python。
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
from unittest.mock import patch

BASE = Path('/opt/aig')
ROOT = BASE/'v1.1.1'
EVIDENCE = Path('/evidence')
FIXTURE = Path('/fixture-source')
SEED = 'aig-dual-seed:task-v112'
REPORT = {}


def command(args, timeout=600):
    result = subprocess.run([str(x) for x in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    body = result.stdout.decode('utf-8', errors='replace')
    if result.returncode:
        raise RuntimeError(' '.join(map(str,args[:6])) + '\n' + body)
    return body


def record(key, value=True):
    REPORT[key] = value
    p.save(EVIDENCE/'report.json', REPORT)
    print('PASS ' + key, flush=True)


def invoke(entry, args=(), success=True):
    result = subprocess.run(['bash', str(entry), *map(str,args)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=900)
    body = result.stdout.decode('utf-8',errors='replace')
    print(body, flush=True)
    if success != (result.returncode == 0):
        raise AssertionError('unexpected exit ' + str(result.returncode) + ': ' + body)
    return body


def main():
    global p
    EVIDENCE.mkdir()
    seed_id = json.loads(command(['docker','image','inspect',SEED]))[0]['Id']
    destination = FIXTURE/'scripts/platform'
    destination.mkdir(parents=True)
    for name in ('dual_upgrade.py','web_ui_patch.py'):
        source = (Path('/tools')/name).read_text(encoding='utf-8')
        for field in ('SOURCE_WEB', 'SOURCE_AGENT'):
            lines = [line for line in source.splitlines() if line.startswith(field + ' = ')]
            assert len(lines) == 1
            source = source.replace(lines[0], field + ' = ' + repr(seed_id))
        (destination/name).write_text(source,encoding='utf-8')
    for name in ('platform_upgrade.py','package_dual_upgrade.py','prepare_rules_v112.py','mcp_rule_install.py'):
        shutil.copy2(Path('/tools')/name,destination/name)
    (FIXTURE/'data/mcp').mkdir(parents=True)
    shutil.copy2('/fixture-rule.yaml', FIXTURE/'data/mcp/mcp_tool_shadowing.yaml')
    for name in ('LICENSE','NOTICE','OPERATIONS.md','RELEASE-NOTES.md'):
        (FIXTURE/name).write_text('Isolated fixture only. Tencent Zhuque Lab attribution preserved.\n')
    sys.path.insert(0,str(destination))
    import dual_upgrade as d
    import web_ui_patch as w
    import package_dual_upgrade as pack
    p = d.p
    source_files = ('dual_upgrade.py','package_dual_upgrade.py','web_ui_patch.py','platform_upgrade.py','mcp_rule_install.py','prepare_rules_v112.py')
    source_hashes = {name:p.sha256(Path('/tools')/name) for name in source_files}
    record('source_sha256',source_hashes)
    sys.path.insert(0,'/tools/fixture')
    import run_web_ui_inside as old
    old.w, old.p, old.SEED = w, p, SEED
    old.EVIDENCE = EVIDENCE
    layout = old.setup_site()
    assert layout['web']['Image'] == seed_id and layout['agent']['Image'] == seed_id
    command(['docker','exec',w.AGENT_NAME,'chown','-R','1000:1000','/api-checker-data'])
    (ROOT/'data/mcp/fixture.yaml').write_text('info:\n  id: fixture-rule\n')
    record('isolated_seed_source_ids_substituted_only_in_fixture', {'seed':seed_id})

    # 两个候选分别构造镜像，运行配置均继承 seed；不访问任何扫描目标。
    build = Path('/fixture-image'); build.mkdir()
    archives, identities = {}, {}
    for role, tag in (('web',d.WEB_TAG),('agent',d.AGENT_TAG)):
        (build/'Dockerfile').write_text('FROM ' + SEED + '\nLABEL fixture-role=' + role + ' org.opencontainers.image.version=v1.1.2 org.opencontainers.image.revision=' + 'a'*40 + '\n')
        command(['docker','build','--network=none','--pull=false','-t',tag,build])
        identities[role] = p.docker_json('image','inspect',tag)[0]['Id']
        archives[role] = Path('/fixture-' + role + '.tar')
        command(['docker','save','-o',archives[role],tag])
    provenance = {'source_commit':'a'*40, 'base_ids':{'web':seed_id,'agent':seed_id},
                  'target_ids':identities, 'infra_rules_absent_from_all_layers':True,
                  'archive_sha256':{role:p.sha256(path) for role,path in archives.items()}}
    provenance_path = FIXTURE/'PROVENANCE.json'
    provenance_path.write_text(json.dumps(provenance),encoding='utf-8')
    args = argparse.Namespace(provenance=provenance_path, web_image=archives['web'], agent_image=archives['agent'],
             web_id=identities['web'], agent_id=identities['agent'], source_commit='a'*40,
             image_source_commit='a'*40, output_dir=Path('/delivery'),
             operations=FIXTURE/'OPERATIONS.md', release_notes=FIXTURE/'RELEASE-NOTES.md',
             converter=destination/'prepare_rules_v112.py')
    bundle, entry = pack.build(args)
    for tag in (d.WEB_TAG,d.AGENT_TAG): command(['docker','image','rm',tag])
    manifest = d.validate_bundle(bundle)
    # 未修改的正式代码必须拒绝测试 seed 身份。
    spec = importlib.util.spec_from_file_location('production_guard', '/tools/dual_upgrade.py')
    production = importlib.util.module_from_spec(spec); spec.loader.exec_module(production)
    try:
        production.validate_bundle(bundle)
        raise AssertionError('production accepted fixture IDs')
    except ValueError as error:
        assert '源镜像' in str(error)
    record('production_ids_reject_fixture_package')

    rules, versions = p.current_rules(), p.rule_version_records()
    checker_name = layout['checker_volume']['Name']
    checker = p.volume_hash(seed_id,checker_name)
    initial_containers = command(['docker','ps','-aq'])
    initial_images = command(['docker','image','ls','-q','--no-trunc'])
    initial_site = p.inventory(BASE)
    invoke(entry,['--check'])
    assert command(['docker','ps','-aq']) == initial_containers
    assert command(['docker','image','ls','-q','--no-trunc']) == initial_images
    assert p.inventory(BASE) == initial_site
    assert not (BASE/'backups').exists() and not (BASE/'.aig-rules.lock').exists()
    record('check_is_readonly')
    command(['docker','tag',SEED,d.WEB_TAG])
    invoke(entry,['--check'],success=False)
    assert d.discover_pair()['web']['Image'] == seed_id
    command(['docker','image','rm',d.WEB_TAG])
    record('occupied_target_tag_rejected')
    original = bundle.read_bytes()
    with bundle.open('ab') as stream: stream.write(b'corrupt')
    invoke(entry,['--check'],success=False)
    bundle.write_bytes(original)
    record('corrupt_bundle_rejected')
    with sqlite3.connect(ROOT/'db/tasks.db') as db:
        db.execute("update sessions set status='doing' where id='historic'")
    invoke(entry,['--check'],success=False)
    with sqlite3.connect(ROOT/'db/tasks.db') as db:
        assert db.execute("select status from sessions where id='historic'").fetchone()[0] == 'doing'
        db.execute("update sessions set status='done' where id='historic'")
    record('busy_task_rejected')

    # stop 实际完成但响应丢失时，不得把不明状态当作已完成备份。
    original_run, failed = p.run, [False]
    def lost_stop(args, **kwargs):
        value = original_run(args, **kwargs)
        if not failed[0] and [str(x) for x in args[:2]] == ['docker','stop']:
            failed[0] = True
            raise RuntimeError('fixture-stop-response-lost')
        return value
    with patch.object(p,'run',side_effect=lost_stop):
        try: d.upgrade(bundle,manifest)
        except RuntimeError as error: assert 'fixture-stop-response-lost' in str(error)
        else: raise AssertionError('stop error not injected')
    layout=d.discover_pair()
    assert all(layout[x]['State']['Running'] for x in ('web','agent'))
    record('lost_stop_response_restores_source_pair')

    # 实际导入第一个镜像后故障，重试必须复用相同 ID，不得覆盖或删除它。
    original_run, load_lost = p.run, [False]
    def load_then_error(args, **kwargs):
        result = original_run(args, **kwargs)
        if not load_lost[0] and [str(x) for x in args[:2]] == ['docker','load']:
            load_lost[0] = True
            raise RuntimeError('fixture-image-load-response-lost')
        return result
    with patch.object(p,'run',side_effect=load_then_error):
        try: d.upgrade(bundle,manifest)
        except RuntimeError as error: assert 'fixture-image-load-response-lost' in str(error)
        else: raise AssertionError('load response failure not injected')
    d.discover_pair()
    assert d.target_image_present(d.WEB_TAG,identities['web'])
    assert not (ROOT/'data/mcp/mcp_tool_shadowing.yaml').exists()
    record('load_response_lost_preserves_exact_import_for_retry')

    second_failed = [False]
    def reject_second_load(args, **kwargs):
        if not second_failed[0] and [str(x) for x in args[:2]] == ['docker','load'] and str(args[-1]).endswith('agent.tar'):
            second_failed[0] = True
            raise RuntimeError('fixture-second-image-import-failed')
        return original_run(args, **kwargs)
    with patch.object(p,'run',side_effect=reject_second_load):
        try: d.upgrade(bundle,manifest)
        except RuntimeError as error: assert 'fixture-second-image-import-failed' in str(error)
        else: raise AssertionError('second image failure not injected')
    d.discover_pair()
    assert d.target_image_present(d.WEB_TAG,identities['web'])
    assert not d.target_image_present(d.AGENT_TAG,identities['agent'])
    record('partial_import_failure_preserves_first_image_for_retry')

    # 模拟 Compose 删除一个角色后创建失败，剩余容器仍须身份核验并自动恢复。
    original_up, missing_failed = d.recreate_pair, [False]
    def fail_after_removing_agent(value):
        original_up(value)
        if not missing_failed[0]:
            missing_failed[0] = True
            command(['docker','rm','-f',w.AGENT_NAME])
            raise RuntimeError('fixture-agent-removed-before-create-failed')
    with patch.object(d,'recreate_pair',side_effect=fail_after_removing_agent):
        try: d.upgrade(bundle,manifest)
        except RuntimeError as error: assert 'fixture-agent-removed' in str(error)
        else: raise AssertionError('missing container error not injected')
    d.discover_pair()
    assert p.volume_hash(seed_id,checker_name) == checker
    assert not (ROOT/'data/mcp/mcp_tool_shadowing.yaml').exists()
    for tag in (d.WEB_TAG,d.AGENT_TAG): command(['docker','image','rm',tag])
    record('missing_agent_after_recreate_failure_restores_pair')

    original_up, failed = d.recreate_pair, [False]
    def fail_after_candidate(value):
        original_up(value)
        if not failed[0]:
            failed[0]=True
            raise RuntimeError('fixture-after-candidate-start')
    with patch.object(d,'recreate_pair',side_effect=fail_after_candidate):
        try: d.upgrade(bundle,manifest)
        except RuntimeError as error: assert 'fixture-after-candidate-start' in str(error)
        else: raise AssertionError('candidate failure not injected')
    layout=d.discover_pair()
    assert layout['web']['Image'] == seed_id and layout['agent']['Image'] == seed_id
    assert p.current_rules() == rules and p.rule_version_records() == versions
    assert p.volume_hash(seed_id,checker_name) == checker
    assert not (ROOT/'data/mcp/mcp_tool_shadowing.yaml').exists()
    for tag in (d.WEB_TAG,d.AGENT_TAG): command(['docker','image','rm',tag])
    record('candidate_failure_restores_both_services_and_preserves_rules_checker')

    invoke(entry)
    layout=d.discover_pair(identities['web'],identities['agent'])
    receipt=Path(layout['marker']['dual_patch']['backup'])
    assert json.loads((receipt/'STATE.json').read_text())['phase'] == 'complete'
    assert p.current_rules() == rules and p.rule_version_records() == versions
    assert p.volume_hash(seed_id,checker_name) == checker
    assert (receipt/'business/db/tasks.db').exists() and (receipt/'checker/keep.txt').exists()
    assert p.sha256(ROOT/'data/mcp/mcp_tool_shadowing.yaml') == d.m.RULE_SHA256
    assert json.loads((receipt/'STATE.json').read_text())['mcp_rule']['status'] == 'installed'
    record('wrapper_upgrades_both_services_and_creates_cold_backups')
    with sqlite3.connect(ROOT/'db/tasks.db') as db:
        db.execute("insert into sessions values('after-upgrade','done','must-survive')")
    (ROOT/'uploads/new.txt').write_text('must-survive')
    invoke(entry,['--rollback','--backup',receipt])
    layout=d.discover_pair()
    with sqlite3.connect(ROOT/'db/tasks.db') as db:
        assert db.execute("select content from sessions where id='after-upgrade'").fetchone()[0] == 'must-survive'
    assert (ROOT/'uploads/new.txt').read_text() == 'must-survive'
    assert p.current_rules() == rules and p.rule_version_records() == versions
    assert p.volume_hash(seed_id,checker_name) == checker
    assert p.sha256(ROOT/'data/mcp/mcp_tool_shadowing.yaml') == d.m.RULE_SHA256
    for tag in (d.WEB_TAG,d.AGENT_TAG): command(['docker','image','rm',tag])
    record('wrapper_rollback_preserves_post_upgrade_data_and_checker')

    # 实际开放后注入写入并报错，禁止自动切回另一套镜像或快照。
    end = p.Gate.end
    def opened_then_failed(gate):
        end(gate)
        with sqlite3.connect(ROOT/'db/tasks.db') as db:
            db.execute("insert into sessions values('during-opening','done','must-survive')")
        raise RuntimeError('fixture-opening-failed-after-external-access')
    with patch.object(p.Gate, 'end', opened_then_failed):
        try: d.upgrade(bundle, manifest)
        except RuntimeError as error: assert 'fixture-opening-failed' in str(error)
        else: raise AssertionError('opening failure not injected')
    patched = d.discover_pair(identities['web'], identities['agent'])
    failed_receipt = Path(patched['marker']['dual_patch']['backup'])
    failed_state = json.loads((failed_receipt/'STATE.json').read_text())
    assert failed_state['access_may_be_public']
    assert failed_state['recovery'] == 'accepted-services-and-business-preserved'
    with sqlite3.connect(ROOT/'db/tasks.db') as db:
        assert db.execute("select content from sessions where id='during-opening'").fetchone()[0] == 'must-survive'
    invoke(entry, ['--rollback', '--backup', failed_receipt])
    d.discover_pair()
    with sqlite3.connect(ROOT/'db/tasks.db') as db:
        assert db.execute("select content from sessions where id='during-opening'").fetchone()[0] == 'must-survive'
    for tag in (d.WEB_TAG,d.AGENT_TAG): command(['docker','image','rm',tag])
    record('partial_opening_keeps_accepted_data_and_allows_safe_rollback')

    # 候选启动后模拟卷内内容被改写，应拒绝自动切回并保留维护状态与证据。
    original_up, wrote = d.recreate_pair, [False]
    def mutate_checker(value):
        original_up(value)
        if not wrote[0]:
            wrote[0] = True
            command(['docker','exec',w.AGENT_NAME,'sh','-c','echo changed >> /api-checker-data/keep.txt'])
    with patch.object(d,'recreate_pair',side_effect=mutate_checker):
        try: d.upgrade(bundle,manifest)
        except ValueError as error: assert 'Checker' in str(error)
        else: raise AssertionError('checker change not rejected')
    states=[json.loads(path.read_text()) for path in (BASE/'backups').glob('*/STATE.json')]
    assert any('Checker' in state.get('error','') and state.get('recovery') == 'manual-required-maintenance-preserved' for state in states)
    record('checker_mutation_keeps_maintenance_for_manual_recovery')
    assert {name:p.sha256(Path('/tools')/name) for name in source_files} == source_hashes, '测试期间源码发生变化'
    record('source_unchanged_during_fixture')
    print(json.dumps(REPORT,ensure_ascii=False,indent=2),flush=True)

if __name__ == '__main__': main()
