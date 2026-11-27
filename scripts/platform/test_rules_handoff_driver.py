"""规则/平台交接适配器必须验证维护防护并拒绝未知网络布局。"""
import copy
import importlib.util
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

PATH = Path(__file__).with_name('rules_handoff_driver.py')


class DriverTest(unittest.TestCase):
    def driver(self):
        self.assertTrue(PATH.exists(), '缺少可信 Docker/Compose 交接适配器')
        spec = importlib.util.spec_from_file_location('rules_handoff_driver', PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def live_mount_case(self, expected_mounts, actual_mounts):
        driver = self.driver()
        evidence = {'Id': 'web-id', 'Name': '/web', 'Image': 'sha256:image',
                    'Config': {'Image': 'web:tag'}, 'HostConfig': {},
                    'Mounts': expected_mounts, 'NetworkSettings': {'Networks': {}},
                    'State': {'Running': True, 'Health': {'Status': 'healthy'}}}
        actual = copy.deepcopy(evidence)
        actual['Mounts'] = actual_mounts
        driver.docker_object = lambda kind, ident: actual if kind == 'container' else {'Id': evidence['Image']}
        return driver, evidence, actual

    def test_compare_live_accepts_mount_order_only_change(self):
        # 来自隔离演练现场：同一 Web 的两个 Docker inspect 仅将 uploads 移至首位。
        paths = [('/opt/aig/v1.1.1/data', '/app/data'), ('/opt/aig/v1.1.1/db', '/app/db'),
                 ('/opt/aig/v1.1.1/logs', '/app/logs'),
                 ('/opt/aig/rule-data/fingerprints', '/app/data/fingerprints'),
                 ('/opt/aig/rule-data/vuln', '/app/data/vuln'),
                 ('/opt/aig/rule-data/vuln_en', '/app/data/vuln_en'),
                 ('/opt/aig/v1.1.1/uploads', '/app/uploads')]
        mounts = [{'Type': 'bind', 'Source': source, 'Destination': destination,
                   'Mode': '', 'RW': True, 'Propagation': 'rprivate'} for source, destination in paths]
        reordered = [copy.deepcopy(mounts[-1]), *copy.deepcopy(mounts[:-1])]
        driver, evidence, actual = self.live_mount_case(mounts, reordered)
        self.assertEqual(driver.compare_live(evidence), actual)

    def test_compare_live_rejects_malformed_and_duplicate_destinations(self):
        mount = {'Destination': '/a', 'Type': 'bind', 'Source': '/a', 'RW': True}
        invalid = [[mount, copy.deepcopy(mount)], [{'Type': 'bind'}],
                   [{'Destination': '', 'Type': 'bind'}], [{'Destination': []}],
                   [{'Destination': 1}], ['invalid'], {'Destination': '/a'}, None]
        for mounts in invalid:
            with self.subTest(mounts=mounts):
                driver, evidence, _ = self.live_mount_case(copy.deepcopy(mounts), copy.deepcopy(mounts))
                with self.assertRaises(ValueError):
                    driver.compare_live(evidence)
                for expected, actual in (([mount], mounts), (mounts, [mount])):
                    driver, evidence, _ = self.live_mount_case(copy.deepcopy(expected), copy.deepcopy(actual))
                    with self.assertRaises(ValueError):
                        driver.compare_live(evidence)

    def test_compare_live_rejects_changed_missing_or_extra_mount(self):
        mounts = [{'Destination': '/a', 'Type': 'bind', 'Source': '/a', 'RW': True},
                  {'Destination': '/b', 'Type': 'volume', 'Name': 'checker', 'RW': False}]
        changed = copy.deepcopy(mounts)
        changed[0]['RW'] = False
        changed_source = copy.deepcopy(mounts)
        changed_source[0]['Source'] = '/other'
        changed_field = copy.deepcopy(mounts)
        changed_field[0]['Propagation'] = 'shared'
        cases = [changed, changed_source, changed_field, mounts[:1], mounts + [{'Destination': '/c', 'Type': 'bind'}],
                 [mounts[0], {'Destination': '/other', 'Type': 'volume', 'Name': 'checker', 'RW': False}]]
        for actual in cases:
            with self.subTest(actual=actual):
                driver, evidence, _ = self.live_mount_case(copy.deepcopy(mounts), actual)
                with self.assertRaises(ValueError):
                    driver.compare_live(evidence)

    def test_hung_command_times_out(self):
        driver = self.driver()
        driver.COMMAND_TIMEOUT = 0.2
        with self.assertRaises(subprocess.TimeoutExpired):
            driver.run([sys.executable, '-c', 'import time; time.sleep(1)'])

    @unittest.skipUnless(os.name == 'posix', '需要 Linux 进程组')
    def test_timeout_stops_only_spawned_command_group(self):
        driver = self.driver()
        driver.COMMAND_TIMEOUT = 0.2
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        code = ('import os,subprocess,sys,time; '
                'p=subprocess.Popen([sys.executable,"-c","import time; time.sleep(60)"]); '
                f'os.write({write_fd},(str(p.pid)+"\\n").encode()); '
                'time.sleep(60)')
        popen = subprocess.Popen
        child = {}

        def start_after_ready(*args, **kwargs):
            # communicate 的计时仅在真实子进程回报其后代 PID 后开始。
            kwargs['pass_fds'] = (write_fd,)
            process = popen(*args, **kwargs)
            try:
                ready, _, _ = select.select([read_fd], [], [], 15)
                if not ready:
                    raise AssertionError('测试命令未报告子进程已启动')
                child['pid'] = int(os.read(read_fd, 64).strip())
            except BaseException:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=2)
                raise
            return process

        unrelated = popen([sys.executable, '-c', 'import time; time.sleep(60)'])
        try:
            with patch.object(driver.subprocess, 'Popen', side_effect=start_after_ready):
                with self.assertRaises(subprocess.TimeoutExpired):
                    driver.run([sys.executable, '-c', code])
            self.assertIsNone(unrelated.poll(), '不相关进程不应被终止')
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=5)
        child_pid = child['pid']
        status_file = Path('/proc') / str(child_pid) / 'stat'
        deadline = time.monotonic() + 10
        while status_file.exists() and time.monotonic() < deadline:
            try:
                if status_file.read_text().split()[2] == 'Z':
                    break
            except FileNotFoundError:
                break
            time.sleep(0.01)
        if status_file.exists():
            self.assertEqual(status_file.read_text().split()[2], 'Z')

    def test_volume_timeout_cleans_only_its_identified_helper_and_propagates(self):
        driver = self.driver()
        calls = []
        driver.docker_object = lambda kind, ident: {'Driver': 'local', 'Options': None}
        def run(args, timeout=None):
            calls.append((args, timeout))
            if args[:2] == ['docker', 'run']:
                Path(args[args.index('--cidfile') + 1]).write_text('b' * 64)
                raise subprocess.TimeoutExpired(args, timeout)
            return ''
        driver.run = run
        agent = {'Image': 'sha256:' + 'a' * 64,
                 'Mounts': [{'Destination': '/api-checker-data', 'Type': 'volume', 'Name': 'checker'}]}
        with self.assertRaises(subprocess.TimeoutExpired):
            driver.volume_snapshot(agent)
        self.assertEqual(len(calls), 2)
        command, budget = calls[0]
        self.assertGreater(budget, 0)
        self.assertEqual(calls[1][0], ['docker', 'rm', '-f', 'b' * 64])

    def test_gate_checks_both_families_host_and_docker_user(self):
        calls = []
        def run(args):
            calls.append(args)
            if '-S' in args:
                name = args[-1]
                chain = 'AIGR123456abcdef'
                if name == 'INPUT':
                    return f'-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 8088 -j {chain}'
                if name == 'DOCKER-USER':
                    return f'-N DOCKER-USER\n-A DOCKER-USER -d 172.28.0.0/16 -p tcp -m tcp --dport 8088 -j {chain}'
                lines = [f'-N {chain}', f'-A {chain} -i lo -j RETURN']
                if args[0] == 'iptables':
                    lines.append(f'-A {chain} -s 172.28.0.0/16 -j RETURN')
                return '\n'.join(lines + [f'-A {chain} -j DROP'])
            return ''
        self.driver().verify_gate('AIGR123456abcdef', ['8088'], ['172.28.0.0/16'],
                                  run)
        text = [' '.join(x) for x in calls]
        self.assertTrue(any('ip6tables' in x and 'INPUT' in x and '8088' in x for x in text))
        self.assertTrue(any('iptables' in x and 'DOCKER-USER' in x and '172.28.0.0/16' in x for x in text))

    def test_invalid_gate_or_network_is_rejected_before_commands(self):
        calls = []
        for chain, subnet in [('evil;cmd', '172.28.0.0/16'), ('AIGR123456abcdef', '::/0')]:
            with self.assertRaises(ValueError):
                self.driver().verify_gate(chain, ['8088'], [subnet], lambda args: calls.append(args))
        self.assertEqual(calls, [])

    def test_multiple_ports_and_subnets_follow_reverse_insert_order(self):
        chain = 'AIGR123456abcdef'
        ports = ['8088', '9090', '8088']
        subnets = ['172.28.0.0/16', '172.29.0.0/16']

        def execute(args):
            binary, name = args[0], args[-1]
            if '-S' not in args:
                return ''
            if name == chain:
                rules = [f'-N {chain}', f'-A {chain} -i lo -j RETURN']
                if binary == 'iptables':
                    rules.extend(f'-A {chain} -s {subnet} -j RETURN' for subnet in subnets)
                return '\n'.join(rules + [f'-A {chain} -j DROP'])
            if name == 'INPUT':
                return '\n'.join(['-P INPUT ACCEPT'] + [
                    f'-A INPUT -p tcp -m tcp --dport {port} -j {chain}' for port in ('9090', '8088')])
            if name == 'DOCKER-USER':
                return '\n'.join(['-N DOCKER-USER'] + [
                    f'-A DOCKER-USER -d {subnet} -p tcp -m tcp --dport 8088 -j {chain}'
                    for subnet in reversed(subnets)] + ['-A DOCKER-USER -j RETURN'])
            raise AssertionError(args)

        self.driver().verify_gate(chain, ports, subnets, execute)

    def test_gate_rejects_earlier_input_or_docker_user_accept(self):
        chain = 'AIGR123456abcdef'

        def run_with_bypass(bypass):
            def execute(args):
                binary, name = args[0], args[-1]
                if '-S' not in args:
                    return ''
                if name == chain:
                    rules = [f'-N {chain}', f'-A {chain} -i lo -j RETURN']
                    if binary == 'iptables':
                        rules.append(f'-A {chain} -s 172.28.0.0/16 -j RETURN')
                    return '\n'.join(rules + [f'-A {chain} -j DROP'])
                if name == 'INPUT':
                    rules = ['-P INPUT ACCEPT']
                    if bypass == binary + '/INPUT':
                        rules.append('-A INPUT -p tcp -m tcp --dport 8088 -j ACCEPT')
                    rules.append(f'-A INPUT -p tcp -m tcp --dport 8088 -j {chain}')
                    return '\n'.join(rules)
                if name == 'DOCKER-USER':
                    rules = ['-N DOCKER-USER']
                    if bypass == 'iptables/DOCKER-USER':
                        rules.append('-A DOCKER-USER -j RETURN')
                    rules.append(f'-A DOCKER-USER -d 172.28.0.0/16 -p tcp -m tcp --dport 8088 -j {chain}')
                    return '\n'.join(rules)
                raise AssertionError(args)
            return execute

        for bypass in ('iptables/INPUT', 'ip6tables/INPUT', 'iptables/DOCKER-USER'):
            with self.subTest(bypass=bypass), self.assertRaises(ValueError):
                self.driver().verify_gate(chain, ['8088'], ['172.28.0.0/16'], run_with_bypass(bypass))


if __name__ == '__main__':
    unittest.main()
