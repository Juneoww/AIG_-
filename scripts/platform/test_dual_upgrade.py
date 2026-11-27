#!/usr/bin/env python3
"""功能：验证双服务补丁的配置、来源身份和停机边界。
实现：临时配置文件与受控 Docker 响应，覆盖不修改用户现场的安全检查。
输入：无；输出：unittest 结果；依赖：Python 标准库。
用法：python -m unittest discover -s scripts/platform -p test_dual_upgrade.py
"""
import importlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

try:
    dual = importlib.import_module('dual_upgrade')
except ModuleNotFoundError as exc:
    if exc.name != 'dual_upgrade':
        raise
    dual = None



def make_image(path, tag, revision, rule=False, ancestor_link=False, forged_diff=False):
    import hashlib, io, tarfile
    layer_buffer=io.BytesIO()
    with tarfile.open(fileobj=layer_buffer,mode='w') as layer:
        data=b'content'
        member=tarfile.TarInfo('app/data' if ancestor_link else ('app/data/vuln/forbidden.yaml' if rule else 'app/bin/harmless'))
        if ancestor_link:
            member.type=tarfile.SYMTYPE; member.linkname='/hidden'; layer.addfile(member)
        else:
            member.size=len(data); layer.addfile(member,io.BytesIO(data))
    layer=layer_buffer.getvalue(); layer_hash=hashlib.sha256(layer).hexdigest()
    make_image.last_layer='sha256:'+layer_hash
    config=json.dumps({'os':'linux','architecture':'amd64',
        'rootfs':{'diff_ids':['sha256:'+('f'*64 if forged_diff else layer_hash)]},
        'config':{'Labels':{'org.opencontainers.image.version':'v1.1.2',
                            'org.opencontainers.image.revision':revision}}},sort_keys=True).encode()
    config_hash=hashlib.sha256(config).hexdigest()
    manifest=[{'Config':'blobs/sha256/'+config_hash,'RepoTags':[tag],'Layers':['blobs/sha256/'+layer_hash]}]
    with tarfile.open(path,'w') as archive:
        for name, data in [('manifest.json',json.dumps(manifest).encode()),('blobs/sha256/'+config_hash,config),
                           ('blobs/sha256/'+layer_hash,layer)]:
            member=tarfile.TarInfo(name); member.size=len(data); archive.addfile(member,io.BytesIO(data))
    return 'sha256:'+config_hash


class DualUpgradeTest(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(dual, '缺少适配已安装双服务的升级模块')

    def test_target_tag_conflict_is_rejected_before_upgrade(self):
        with patch.object(dual.p, 'run', return_value='sha256:already-present\n'):
            with self.assertRaisesRegex(Exception,'标签|占用'):
                dual.target_image_present(dual.WEB_TAG,'sha256:'+'a'*64)

    def test_load_response_lost_reuses_exact_image_without_reimport(self):
        present=[]
        calls=[]
        expected='sha256:'+'a'*64
        def run(args,**kwargs):
            calls.append(args)
            if args[:3] == ['docker','image','ls']:
                return (expected+'\n') if present else ''
            if args[:2] == ['docker','load']:
                present.append(expected)
                raise RuntimeError('load response lost')
            return ''
        with patch.object(dual.p,'run',side_effect=run), \
             patch.object(dual.p,'docker_json',return_value=[{'Id':expected,'Os':'linux','Architecture':'amd64'}]), \
             patch.object(dual,'validate_image_archive'):
            with self.assertRaisesRegex(RuntimeError,'response lost'):
                dual.load_target_image(Path('fake.tar'),dual.WEB_TAG,expected,'c'*40,['sha256:'+'1'*64])
            dual.load_target_image(Path('fake.tar'),dual.WEB_TAG,expected,'c'*40,['sha256:'+'1'*64])
        self.assertEqual(sum(args[:2]==['docker','load'] for args in calls),1)

    def test_partial_two_image_import_retry_reuses_only_matching_image(self):
        ids={dual.WEB_TAG:'sha256:'+'a'*64,dual.AGENT_TAG:'sha256:'+'b'*64}
        present={}; load_counts={'web':0,'agent':0}
        def run(args,**kwargs):
            if args[:3] == ['docker','image','ls']:
                tag=next(x.split('=',1)[1] for x in args if str(x).startswith('reference='))
                return present.get(tag,'')
            if args[:2] == ['docker','load']:
                role='web' if 'web.tar' in str(args[-1]) else 'agent'
                load_counts[role]+=1
                if role == 'agent' and load_counts[role] == 1:
                    raise RuntimeError('second image import failed')
                tag=dual.WEB_TAG if role == 'web' else dual.AGENT_TAG
                present[tag]=ids[tag]
            return ''
        def inspect(*args):
            return [{'Id':present[args[-1]],'Os':'linux','Architecture':'amd64'}]
        with patch.object(dual.p,'run',side_effect=run), patch.object(dual.p,'docker_json',side_effect=inspect), \
             patch.object(dual,'validate_image_archive'):
            dual.load_target_image(Path('web.tar'),dual.WEB_TAG,ids[dual.WEB_TAG],'c'*40,[])
            with self.assertRaisesRegex(RuntimeError,'second image'):
                dual.load_target_image(Path('agent.tar'),dual.AGENT_TAG,ids[dual.AGENT_TAG],'c'*40,[])
            dual.load_target_image(Path('web.tar'),dual.WEB_TAG,ids[dual.WEB_TAG],'c'*40,[])
            dual.load_target_image(Path('agent.tar'),dual.AGENT_TAG,ids[dual.AGENT_TAG],'c'*40,[])
        self.assertEqual(load_counts,{'web':1,'agent':2})

    def test_only_known_deployed_source_images_are_accepted(self):
        self.assertEqual(dual.SOURCE_WEB, 'sha256:8436d1ea6585c09578dcab1bed783215894c29cfa007bea671e22987dd9272e8')
        self.assertEqual(dual.SOURCE_AGENT, 'sha256:4243bdc214fba86533fa2036b2de851d9697c0bcd5aeb73660341b2e25e4db4f')

    def test_compose_updates_both_images_without_losing_other_configuration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'compose.json'
            original = {'services': {'webserver': {'image': 'old-web', 'ports': ['127.0.0.1:8088:8088']},
                                     'agent': {'image': 'old-agent', 'environment': {'SITE': 'keep'}}}}
            path.write_text(json.dumps(original), encoding='utf-8')
            dual.write_images(path, 'web-new', 'agent-new')
            updated = json.loads(path.read_text(encoding='utf-8'))
            self.assertEqual(updated['services']['webserver'], {'image': 'web-new', 'ports': ['127.0.0.1:8088:8088']})
            self.assertEqual(updated['services']['agent'], {'image': 'agent-new', 'environment': {'SITE': 'keep'}})

    def test_discover_compares_expected_agent_without_mutating_shared_baseline(self):
        original = dual.w.SOURCE_AGENT
        with patch.object(dual.w, 'discover', return_value={'ok': True}) as discover:
            self.assertEqual(dual.discover_pair('web-target', 'agent-target'), {'ok': True})
            self.assertEqual(discover.call_args.args, ('web-target',))
            self.assertEqual(dual.w.SOURCE_AGENT, original)

    def test_docker_archive_rejects_additional_unrelated_tag(self):
        import io, tarfile, hashlib
        with tempfile.TemporaryDirectory() as tmp:
            archive=Path(tmp)/'image.tar'
            config=b'{}'
            digest=hashlib.sha256(config).hexdigest()
            manifest=[{'Config':'blobs/sha256/'+digest,'RepoTags':[dual.WEB_TAG,'unrelated:latest'],'Layers':[]}]
            with tarfile.open(archive,'w') as tar:
                for name, body in [('manifest.json',json.dumps(manifest).encode()),('blobs/sha256/'+digest,config)]:
                    member=tarfile.TarInfo(name); member.size=len(body); tar.addfile(member,io.BytesIO(body))
            with self.assertRaisesRegex(Exception, '标签|镜像'):
                dual.validate_image_archive(archive, dual.WEB_TAG, 'sha256:'+digest)

    def test_bundle_rejects_unknown_file_before_extraction(self):
        import tarfile
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / 'bundle.tar.gz'
            extra = Path(tmp) / 'unexpected'
            extra.write_bytes(b'bad')
            with tarfile.open(archive, 'w:gz') as tar:
                tar.add(extra, arcname='../unexpected')
            with self.assertRaisesRegex(Exception, '未知|路径'):
                dual.validate_bundle(archive)

    @unittest.skipUnless(__import__('sys').platform.startswith('linux'), '需要 Linux Bash')
    def test_wrapper_uses_private_snapshot_if_original_is_replaced_after_verification(self):
        import hashlib, subprocess, time
        package = importlib.import_module('package_dual_upgrade')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            bundle=root/package.PACKAGE
            bundle.write_bytes(b'original-verified')
            fake = b"import pathlib,time\nprint('READY',flush=True)\nwhile not pathlib.Path('GO').exists(): time.sleep(.02)\nPRIVATE_BUNDLE.seek(0)\nprint(PRIVATE_BUNDLE.read().decode(),flush=True)\n"
            entry=root/'entry.sh'
            entry.write_text(package.wrapper(hashlib.sha256(bundle.read_bytes()).hexdigest(), fake, b'', b''),encoding='utf-8')
            child=subprocess.Popen(['bash',str(entry)],cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            try:
                self.assertEqual(child.stdout.readline().strip(),'READY')
                (root/'replacement').write_bytes(b'attacker-replacement')
                (root/'replacement').replace(bundle)
                (root/'GO').touch()
                out, err=child.communicate(timeout=10)
                self.assertEqual(child.returncode,0,err)
                self.assertEqual(out.strip(),'original-verified')
            finally:
                if child.poll() is None: child.kill(); child.wait()

    def test_package_roundtrip_and_tamper_are_detected(self):
        import argparse, hashlib
        package = importlib.import_module('package_dual_upgrade')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('operations.md', 'notes.md', 'converter.py'):
                (root / name).write_bytes(name.encode())
            revision='c'*40
            web_id=make_image(root/'web.tar',dual.WEB_TAG,revision)
            agent_id=make_image(root/'agent.tar',dual.AGENT_TAG,revision)
            record={'source_commit':revision,'base_ids':{'web':dual.SOURCE_WEB,'agent':dual.SOURCE_AGENT},
                    'target_ids':{'web':web_id,'agent':agent_id},'infra_rules_absent_from_all_layers':True,
                    'archive_sha256':{role:hashlib.sha256((root/(role+'.tar')).read_bytes()).hexdigest()
                                      for role in ('web','agent')}}
            (root/'PROVENANCE.json').write_text(json.dumps(record),encoding='utf-8')
            args = argparse.Namespace(web_image=root/'web.tar', agent_image=root/'agent.tar',
                web_id=web_id, agent_id=agent_id, source_commit=revision, image_source_commit=revision,
                output_dir=root/'out', provenance=root/'PROVENANCE.json',
                operations=root/'operations.md', release_notes=root/'notes.md', converter=root/'converter.py')
            with patch.object(dual,'source_layers',return_value={'web':[make_image.last_layer],'agent':[make_image.last_layer]}):
                bundle, entry = package.build(args)
            manifest = dual.validate_bundle(bundle)
            self.assertEqual(manifest['agent_image']['id'], args.agent_id)
            self.assertIn(dual.p.sha256(bundle), entry.read_text(encoding='utf-8'))
            self.assertIn('--help', entry.read_text(encoding='utf-8'))
            with self.assertRaisesRegex(Exception, '覆盖'):
                package.build(args)
            import sys, subprocess
            if sys.platform.startswith('linux'):
                bundle.unlink()
                help_run = subprocess.run(['bash', str(entry), '--help'], capture_output=True, text=True)
                self.assertEqual(help_run.returncode, 0, help_run.stderr)
                self.assertIn('--rollback', help_run.stdout)

    def test_packager_rejects_archive_digest_not_matching_build_record(self):
        import argparse
        package = importlib.import_module('package_dual_upgrade')
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for name in ('web.tar','agent.tar','operations','notes','converter'):
                (root/name).write_bytes(b'x')
            record={'source_commit':'c'*40,'base_ids':{'web':dual.SOURCE_WEB,'agent':dual.SOURCE_AGENT},
                    'target_ids':{'web':'sha256:'+'a'*64,'agent':'sha256:'+'b'*64},
                    'infra_rules_absent_from_all_layers':True,'archive_sha256':{'web':'0'*64,'agent':'1'*64}}
            (root/'PROVENANCE.json').write_text(json.dumps(record),encoding='utf-8')
            args=argparse.Namespace(web_image=root/'web.tar',agent_image=root/'agent.tar',
                web_id=record['target_ids']['web'],agent_id=record['target_ids']['agent'],
                source_commit='c'*40,image_source_commit='c'*40,output_dir=root/'out',
                provenance=root/'PROVENANCE.json',operations=root/'operations',release_notes=root/'notes',converter=root/'converter')
            with self.assertRaisesRegex(Exception,'来源|摘要'):
                package.build(args)
            self.assertFalse((root/'out').exists())

    def test_archive_rejects_layer_bytes_not_matching_config_diffid(self):
        with tempfile.TemporaryDirectory() as tmp:
            image=Path(tmp)/'web.tar'
            image_id=make_image(image,dual.WEB_TAG,'c'*40,forged_diff=True)
            with self.assertRaisesRegex(Exception,'层|摘要'):
                dual.validate_image_archive(image,dual.WEB_TAG,image_id,'c'*40)

    def test_forged_image_with_wrong_parent_layers_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            image=Path(tmp)/'web.tar'
            image_id=make_image(image,dual.WEB_TAG,'c'*40)
            with self.assertRaisesRegex(Exception,'父层|继承'):
                dual.validate_image_archive(image,dual.WEB_TAG,image_id,'c'*40,['sha256:'+'2'*64])

    def test_image_archive_rejects_rule_in_any_layer(self):
        with tempfile.TemporaryDirectory() as tmp:
            image=Path(tmp)/'web.tar'
            image_id=make_image(image,dual.WEB_TAG,'c'*40,rule=True)
            with self.assertRaisesRegex(Exception,'规则'):
                dual.validate_image_archive(image,dual.WEB_TAG,image_id,'c'*40)

    def test_image_archive_rejects_ancestor_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            image=Path(tmp)/'web.tar'
            image_id=make_image(image,dual.WEB_TAG,'c'*40,ancestor_link=True)
            with self.assertRaisesRegex(Exception,'链接|规则'):
                dual.validate_image_archive(image,dual.WEB_TAG,image_id,'c'*40)

    def test_missing_installed_rule_converter_fails_before_any_site_change(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(dual.w, 'ROOT', Path(tmp)), \
             patch.object(dual.w, 'check_site', side_effect=AssertionError('should not reach site check')):
            with self.assertRaisesRegex(Exception, '路径|工具'):
                dual.check_site({}, {})

    def test_rule_adapter_supports_ui1_and_new_pair_not_unknown(self):
        try:
            adapter = importlib.import_module('prepare_rules_v112')
        except ModuleNotFoundError:
            self.fail('缺少新版本规则兼容转换器')
        layout = "WORKING_DIR = BASE + '/v1.1.0'\ndef accepts(tag):\n    return tag in ('v1.1.0', '1.1.0')\nMESSAGE = '契约 1.0 仅支持程序基线 v1.1.0'\n"
        namespace = {'BASE':'/opt/aig'}
        exec(adapter.adapt_layout(layout), namespace)
        self.assertTrue(namespace['accepts']('v1.1.1-ui1'))
        self.assertTrue(namespace['accepts']('v1.1.2'))
        self.assertFalse(namespace['accepts']('v1.1.0'))
        self.assertFalse(namespace['accepts']('v1.1.3'))
        self.assertEqual(namespace['WORKING_DIR'], '/opt/aig/v1.1.1')
        business = "startswith('/opt/aig/v1.1.0/')\n/api/v1/images/([0-9]+_[0-9]+_[0-9]+\\.jpg)"
        adapted = adapter.adapt_business(business)
        self.assertIn("startswith('/opt/aig/v1.1.1/')", adapted)
        self.assertIn('(?:aig-screenshot-)?', adapted)
        import re
        image_pattern = adapted.splitlines()[1]
        self.assertIsNotNone(re.fullmatch(image_pattern, '/api/v1/images/aig-screenshot-123_456_789.jpg'))
        self.assertIsNotNone(re.fullmatch(image_pattern, '/api/v1/images/123_456_789.jpg'))
        self.assertIsNone(re.fullmatch(image_pattern, '/api/v1/images/other-123_456_789.jpg'))

    def test_rule_converter_writes_prefix_pattern_into_generated_bundle(self):
        import io, tarfile, hashlib
        adapter = importlib.import_module('prepare_rules_v112')
        layout = "WORKING_DIR = BASE + '/v1.1.0'\nTAGS = ('v1.1.0', '1.1.0')\nMESSAGE = '契约 1.0 仅支持程序基线 v1.1.0'\n"
        business = "def matches(path):\n    return path.startswith('/opt/aig/v1.1.0/')\nPATTERN = r'/api/v1/images/([0-9]+_[0-9]+_[0-9]+\\.jpg)'\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            resource = root/'source.tar.gz'
            with tarfile.open(resource, 'w:gz') as archive:
                for name, content in [('layout.py',layout.encode()),('business.py',business.encode()),('rules.tar.gz',b'rules-unchanged')]:
                    member=tarfile.TarInfo(name); member.size=len(content); archive.addfile(member,io.BytesIO(content))
            digest=hashlib.sha256(resource.read_bytes()).hexdigest()
            script = root/'source.sh'
            script.write_text('PROGRAM=/opt/aig/v1.1.0\nEXPECTED_SHA=\''+digest+"'\n"+
                              'PACKAGE="$SCRIPT_DIR/$VERSION-intranet.tar.gz"\n.upgrade-v1.1.0.lock\n',encoding='utf-8')
            trusted={'rules-2026.10.10-002':(hashlib.sha256(script.read_bytes()).hexdigest(),digest)}
            with patch.object(adapter,'TRUSTED',trusted):
                adapter.prepare(script,resource,root/'out')
            output=next((root/'out').glob('*.tar.gz'))
            with tarfile.open(output,'r:gz') as archive:
                namespace={}
                exec(archive.extractfile('business.py').read(),namespace)
                self.assertEqual(archive.extractfile('rules.tar.gz').read(), b'rules-unchanged')
            import re
            self.assertIsNotNone(re.fullmatch(namespace['PATTERN'],'/api/v1/images/aig-screenshot-123_456_789.jpg'))
            self.assertIsNotNone(re.fullmatch(namespace['PATTERN'],'/api/v1/images/123_456_789.jpg'))

    def test_upgrade_rejects_rolled_back_or_mismatched_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / 'backups' / 'receipt'
            backup.mkdir(parents=True)
            (backup / 'STATE.json').write_text(json.dumps({'version': 'v1.1.1', 'phase': 'complete'}), encoding='utf-8')
            with patch.object(dual.p, 'real_path', side_effect=lambda path, *args: Path(path)), \
                 patch.object(dual.w, 'BASE', Path(tmp)):
                with self.assertRaisesRegex(Exception, '身份|阶段'):
                    dual.rollback(backup, {}, backup / 'bundle.tar.gz')

    def test_recovery_allows_absent_role_and_stops_only_verified_remaining_container(self):
        state = {'layout': {'web': {}, 'agent': {}}, 'source_web_id':'web-old', 'source_agent_id':'agent-old',
                 'target_web_id':'web-new', 'target_agent_id':'agent-new'}
        agent = {'Id':'a', 'Name':'/'+dual.w.AGENT_NAME, 'Image':'agent-new', 'State':{'Running':True},
                 'Config':{'Labels':{dual.p.LABEL+'project':dual.w.PROJECT, dual.p.LABEL+'service':'agent'}}}
        stopped = dict(agent, State={'Running':False})
        calls=[]
        def run(args,**kwargs):
            calls.append(args)
            return 'a\n' if args[:3] == ['docker','ps','-aq'] else ''
        with patch.object(dual.w,'assert_web_runtime'), patch.object(dual.p,'run',side_effect=run), \
             patch.object(dual.p,'inspect',side_effect=[agent,stopped]):
            dual.stop_current_pair(state)
        self.assertEqual(calls[-1],['docker','stop','a'])

    def test_recovery_refuses_to_stop_unrelated_replacement_container(self):
        state = {'layout': {'web': {}, 'agent': {}}, 'source_web_id':'web-old', 'source_agent_id':'agent-old',
                 'target_web_id':'web-new', 'target_agent_id':'agent-new'}
        unrelated = {'Id':'outside', 'Name':'/'+dual.w.WEB_NAME, 'Image':'unrelated', 'State':{'Running':True},
                     'Config':{'Labels':{dual.p.LABEL+'project':dual.w.PROJECT, dual.p.LABEL+'service':'webserver'}}}
        calls=[]
        def run(args,**kwargs):
            calls.append(args)
            return 'outside\n' if args[:3] == ['docker','ps','-aq'] else ''
        with patch.object(dual.p, 'inspect', return_value=unrelated), patch.object(dual.p, 'run', side_effect=run):
            with self.assertRaisesRegex(Exception, '身份'):
                dual.stop_current_pair(state)
            self.assertFalse(any(args[:2]==['docker','stop'] for args in calls))

    def test_checker_rejects_non_agent_ownership_before_restarting(self):
        with self.assertRaisesRegex(Exception,'属主|agent'):
            dual.ensure_checker_owner({'.': {'uid':0,'gid':0}})

    def test_checker_volume_content_or_ownership_changes_are_rejected(self):
        state={'checker_before':{'db.sqlite':{'sha256':'a','uid':1000,'gid':1000}}}
        layout={'checker_volume':{'Name':'fixture'}}
        with patch.object(dual.p,'volume_hash',return_value={'db.sqlite':{'sha256':'a','uid':0,'gid':1000}}):
            with self.assertRaisesRegex(Exception,'Checker'):
                dual.verify_checker_unchanged(layout,state,'image')

    def test_changed_installed_rule_blocks_automatic_recovery(self):
        record={'status':'installed','path':'mcp/mcp_tool_shadowing.yaml'}
        layout={'web':{},'agent':{}}
        state={'mcp_rule':record, 'source_web_id':'w','source_agent_id':'a'}
        installer=importlib.import_module('mcp_rule_install')
        with patch.object(installer,'rollback',return_value={'status':'conflict'}), \
             patch.object(dual,'resume_original') as resume, patch.object(dual,'accept_pair',side_effect=AssertionError('should not accept')):
            with self.assertRaisesRegex(Exception,'规则|冲突'):
                dual.recover_before_open(layout,Path('.'),state,{},False,True)
            resume.assert_not_called()

    def test_recovery_rejects_changed_schema_before_restoring_configuration(self):
        layout = {'web': {}, 'agent': {}}
        state = {'schema': {'db': 'old'}, 'source_web_id':'w', 'source_agent_id':'a', 'manifest':{}}
        with patch.object(dual, 'stop_current_pair'), patch.object(dual, 'verify_checker_unchanged'), patch.object(dual.p, 'database_snapshot', return_value={'db': {'schema': 'new'}}), \
             patch.object(dual.w, 'restore_configuration') as restore:
            with self.assertRaisesRegex(Exception, 'schema'):
                dual.recover_before_open(layout, Path('.'), state, {}, True, True)
            restore.assert_not_called()

    def test_failed_rollback_refreshes_upgrade_receipt_to_recreated_pair(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(dual.w, 'ROOT', Path(tmp)):
            root = Path(tmp)
            cfg = root / 'compose.json'
            cfg.write_text('{}', encoding='utf-8')
            backup = root / 'upgrade-backup'
            backup.mkdir()
            receipt = {'version':'v1.1.2', 'backup':str(backup), 'bundle_sha256':'digest',
                       'layout': {'marker': {'version':'v1.1.1'}, 'files':[str(cfg)]},
                       'new_web':{'Id':'old-web'}, 'new_agent':{'Id':'old-agent'}}
            dual.refresh_receipt(receipt, {'Id':'new-web'}, {'Id':'new-agent'})
            saved = json.loads((backup/'STATE.json').read_text(encoding='utf-8'))
            marker = json.loads((root/'PLATFORM-DEPLOYED.json').read_text(encoding='utf-8'))
            self.assertEqual((saved['new_web']['Id'], saved['new_agent']['Id']), ('new-web', 'new-agent'))
            self.assertEqual(marker['dual_patch']['backup'], str(backup))

    def test_marker_records_both_recreated_services(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(dual.w, 'ROOT', Path(tmp)):
            layout = {'marker': {'version': 'v1.1.1', 'preserved': True}}
            state = {'backup': '/safe/backup', 'bundle_sha256': 'digest'}
            dual.update_marker(layout, {'Id':'web-new'}, {'Id':'agent-new'}, state)
            marker = json.loads((Path(tmp) / 'PLATFORM-DEPLOYED.json').read_text(encoding='utf-8'))
            self.assertEqual((marker['new_web']['Id'], marker['new_agent']['Id']), ('web-new', 'agent-new'))
            self.assertTrue(marker['preserved'])

    def test_resume_original_checks_both_identities_before_starting(self):
        layout = {'web': {'Id': 'web-id', 'Image': 'web-image'}, 'agent': {'Id': 'agent-id', 'Image': 'agent-image'}}
        with patch.object(dual.p, 'run') as run, patch.object(dual.p, 'inspect', side_effect=[
            {'Id': 'web-id', 'Image': 'web-image', 'State': {'Running': False}},
            {'Id': 'wrong-agent', 'Image': 'agent-image', 'State': {'Running': False}},
        ]):
            with self.assertRaisesRegex(Exception, '身份'):
                dual.resume_original(layout)
            run.assert_not_called()

    def test_stop_checks_both_actual_container_states_before_backup(self):
        layout = {'web': {'Id': 'web-id'}, 'agent': {'Id': 'agent-id'}}
        with patch.object(dual.p, 'run') as run, patch.object(dual.p, 'inspect', side_effect=[
            {'Id': 'web-id', 'State': {'Running': False}},
            {'Id': 'agent-id', 'State': {'Running': True}},
        ]):
            with self.assertRaisesRegex(Exception, 'Agent'):
                dual.stop_pair(layout)
            self.assertEqual([call.args[0] for call in run.call_args_list],
                             [['docker', 'stop', 'web-id'], ['docker', 'stop', 'agent-id']])

    def test_rejects_changed_identity_when_stopping(self):
        layout = {'web': {'Id': 'web-id'}, 'agent': {'Id': 'agent-id'}}
        with patch.object(dual.p, 'run'), patch.object(dual.p, 'inspect', side_effect=[
            {'Id': 'different', 'State': {'Running': False}},
            {'Id': 'agent-id', 'State': {'Running': False}},
        ]):
            with self.assertRaisesRegex(Exception, '身份'):
                dual.stop_pair(layout)

if __name__ == '__main__':
    unittest.main()
