#!/usr/bin/env python3
"""功能：故障注入验证双服务补丁事务。
实现：临时目录和受控调用模拟停止、候选验收、恢复与入口开放。
输入：无；输出：unittest 结果；依赖：Python 标准库，不调用 Docker。
用法：python -m unittest discover -s scripts/platform -p test_dual_transaction.py。
"""
from contextlib import ExitStack
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
import dual_upgrade as d


class TransactionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.live = self.root / 'v1.1.1'
        self.live.mkdir()
        (self.live/'db').mkdir()
        (self.live/'db/tasks.db').write_text('业务数据')
        document = {'services': {'webserver': {'image': 'web-source'}, 'agent': {'image': 'agent-source'}}}
        for name in d.p.COMPOSE_NAMES:
            (self.live/name).write_text(json.dumps(document), encoding='utf-8')
        self.web = {'Id':'web-source-id', 'Image':d.SOURCE_WEB, 'Config':{'Image':'web-source'}}
        self.agent = {'Id':'agent-source-id', 'Image':d.SOURCE_AGENT, 'Config':{'Image':'agent-source'}}
        marker = {'new_web':self.web, 'new_agent':self.agent}
        (self.live/'PLATFORM-DEPLOYED.json').write_text(json.dumps(marker), encoding='utf-8')
        self.files = [str(self.live/name) for name in d.p.COMPOSE_NAMES]
        self.layout = {'web':self.web, 'agent':self.agent, 'marker':marker, 'files':self.files,
                       'config_sha256':{name:d.p.sha256(name) for name in self.files}, 'checker_volume':{'Name':'fixture'}}
        self.manifest = {'base_layers':{'web':[],'agent':[]}, 'image_source_commit':'c'*40, 'web_image':{'id':'web-new-id','archive':'web.tar'},
                         'agent_image':{'id':'agent-new-id','archive':'agent.tar'}}
        self.bundle = self.root/'bundle'
        self.bundle.write_text('bundle')
        self.snapshot = {'sessions':{'schema':'same'}}
        self.events = []

    def fixture(self, stack, acceptance_failure=False, opening_failure=False):
        test = self
        class Gate:
            def __init__(self, layout, work): self.work = work
            def begin(self): test.events.append('gate-closed')
            def end(self):
                state = json.loads((self.work/'STATE.json').read_text(encoding='utf-8'))
                if not state['access_may_be_public']: raise AssertionError('入口开放前必须持久化状态')
                test.events.append('gate-opened')
                if opening_failure: raise RuntimeError('opening failed')
        for obj, name, val in ((d.w,'ROOT',self.live), (d.w,'BASE',self.root),
                               (d,'check_site',lambda *a:self.snapshot), (d,'discover_pair',lambda *a:self.layout),
                               (d.p,'lock_all',lambda:[]), (d.p,'Gate',Gate),
                               (d.p,'volume_hash',lambda *a:{'.':{'uid':1000,'gid':1000}}),
                               (d.p,'current_rules',lambda:{'rule':'hash'}),
                               (d.p,'rule_version_records',lambda:{'version':'kept'}),
                               (d.p,'knowledge',lambda *a:{'knowledge':'same'}),
                               (d.p,'database_snapshot',lambda *a, **k:self.snapshot),
                               (d,'validate_image_archive',lambda *args:None),
                               (d,'ensure_target_images',lambda *args:None),
                               (d,'target_image_present',lambda *args:True),
                               (d,'read_rule',lambda *args:b'fixture'),
                               (d.m,'install',lambda *args:{'status':'conflict','conflicts':[]}),
                               (d,'stop_pair',lambda layout:self.events.append('both-stopped')),
                               (d,'stop_current_pair',lambda state:self.events.append('candidate-stopped')),
                               (d,'recreate_pair',lambda layout:self.events.append('pair-started')),
                               (d.p,'run',lambda args, **kw:self.events.append(args))):
            stack.enter_context(patch.object(obj, name, side_effect=val) if callable(val) and name not in ('Gate',) else patch.object(obj,name,val))
        stack.enter_context(patch.object(d.p,'docker_json',side_effect=[[{'Id':'web-new-id'}],[{'Id':'agent-new-id'}]]))
        def backup(work, layout):
            self.events.append('backup')
            config = work/'configuration'
            config.mkdir()
            for name in (*d.p.COMPOSE_NAMES,'PLATFORM-DEPLOYED.json'):
                shutil.copy2(self.live/name,config/name)
        stack.enter_context(patch.object(d.w,'cold_backup',side_effect=backup))
        def extract(bundle, dest, **kwargs):
            (dest/d.CONVERTER).parent.mkdir(parents=True)
            (dest/d.CONVERTER).write_text('converter')
        stack.enter_context(patch.object(d,'validate_bundle',side_effect=extract))
        target = ({'Id':'web-new','Image':'web-new-id'}, {'Id':'agent-new','Image':'agent-new-id'})
        original = ({'Id':'web-restored','Image':d.SOURCE_WEB}, {'Id':'agent-restored','Image':d.SOURCE_AGENT})
        acceptance = [RuntimeError('candidate failed'), original] if acceptance_failure else [target]
        stack.enter_context(patch.object(d,'accept_pair',side_effect=acceptance))

    def test_ambiguous_rule_install_preserves_maintenance_and_does_not_guess(self):
        with ExitStack() as stack:
            self.fixture(stack)
            stack.enter_context(patch.object(d.m,'install',side_effect=RuntimeError('rule write interrupted')))
            with self.assertRaisesRegex(RuntimeError,'rule write interrupted'):
                d.upgrade(self.bundle,self.manifest)
            state=json.loads(next((self.root/'backups').glob('*/STATE.json')).read_text(encoding='utf-8'))
            self.assertEqual(state['mcp_rule_intent']['status'],'install_started')
            self.assertEqual(state['recovery'],'manual-required-rule-install-identity-unknown')
            self.assertNotIn('pair-started',self.events)
            self.assertNotIn('gate-opened',self.events)

    def test_failed_candidate_removes_only_recorded_rule(self):
        with ExitStack() as stack:
            self.fixture(stack,acceptance_failure=True)
            record={'status':'installed','path':'mcp/mcp_tool_shadowing.yaml'}
            stack.enter_context(patch.object(d.m,'install',return_value=record))
            rollback=stack.enter_context(patch.object(d.m,'rollback',return_value={'status':'removed'}))
            with self.assertRaisesRegex(RuntimeError,'candidate failed'):
                d.upgrade(self.bundle,self.manifest)
            rollback.assert_called_once_with(self.live/'data',record)

    def test_candidate_failure_restores_both_and_keeps_business(self):
        with ExitStack() as stack:
            self.fixture(stack, acceptance_failure=True)
            with self.assertRaisesRegex(RuntimeError,'candidate failed'):
                d.upgrade(self.bundle,self.manifest)
            self.assertEqual((self.live/'db/tasks.db').read_text(), '业务数据')
            cfg=json.loads((self.live/d.p.COMPOSE_NAMES[0]).read_text())
            self.assertEqual(cfg['services']['webserver']['image'],'web-source')
            self.assertEqual(cfg['services']['agent']['image'],'agent-source')
            self.assertLess(self.events.index('both-stopped'), self.events.index('backup'))
            self.assertEqual(self.events.count('pair-started'), 2)
            state=json.loads(next((self.root/'backups').glob('*/STATE.json')).read_text(encoding='utf-8'))
            self.assertEqual(state['recovery'],'source-services-restored-business-preserved')

    def test_failed_recovery_opening_records_possible_public_access(self):
        with ExitStack() as stack:
            self.fixture(stack, acceptance_failure=True, opening_failure=True)
            with self.assertRaisesRegex(RuntimeError, 'candidate failed'):
                d.upgrade(self.bundle,self.manifest)
            state=json.loads(next((self.root/'backups').glob('*/STATE.json')).read_text(encoding='utf-8'))
            self.assertTrue(state['access_may_be_public'])
            self.assertEqual(state['recovery'],'access-may-be-public-preserve-active-services')

    def test_partial_opening_never_restores_old_services(self):
        with ExitStack() as stack:
            self.fixture(stack, opening_failure=True)
            with self.assertRaisesRegex(RuntimeError,'opening failed'):
                d.upgrade(self.bundle,self.manifest)
            cfg=json.loads((self.live/d.p.COMPOSE_NAMES[0]).read_text())
            self.assertEqual(cfg['services']['webserver']['image'],d.WEB_TAG)
            self.assertEqual(cfg['services']['agent']['image'],d.AGENT_TAG)
            self.assertEqual(self.events.count('pair-started'),1)
            state=json.loads(next((self.root/'backups').glob('*/STATE.json')).read_text(encoding='utf-8'))
            self.assertTrue(state['access_may_be_public'])
            self.assertEqual(state['recovery'],'accepted-services-and-business-preserved')

if __name__ == '__main__': unittest.main()
