#!/usr/bin/env python3
"""功能：为规则更新后的平台身份交接保存可恢复的回执写入日志。
实现：在两把既有锁下记录三份原文；写入前固化目标字节，断点续写只接受原文或目标文。
输入：已验证的真实旧/新容器、配置摘要、平台记录及由可信调用方实现的在线布局验证回调。
输出：原子更新三个回执或保留 journal 并拒绝；不控制维护入口、不进行网络请求。
依赖：Linux Python 3.8+；不提供 CLI。必须先接入真实 Docker 布局验证和隔离联验才能用于部署。
"""
import base64
import copy
import json
import os
from pathlib import Path
import re
import stat
import uuid

_LOCK_PATHS = ((9, '/opt/aig/.aig-rules.lock'), (8, '/opt/aig/.upgrade-v1.1.0.lock'))


def _require(value, message):
    if not value:
        raise ValueError(message)


def _require_locks():
    """从 Linux fdinfo 验证继承的文件描述拥有独占 flock；不可验证时拒绝。"""
    for descriptor, filename in _LOCK_PATHS:
        path = Path(filename)
        _require(path.resolve() == path, '维护锁路径包含链接')
        info = os.lstat(path)
        held = os.fstat(descriptor)
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                 (info.st_dev, info.st_ino) == (held.st_dev, held.st_ino), '维护锁身份不符')
        # fdinfo 仅列出属于该 open file description 的 flock，读取不改变锁状态。
        # 不使用 /proc/locks：该全局列表不能区分同一文件的其他描述符。
        try:
            lines = Path('/proc/self/fdinfo', str(descriptor)).read_text().splitlines()
        except OSError as exc:
            raise ValueError('无法验证继承的维护锁') from exc
        expected_device = (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino)
        found = False
        for line in lines:
            fields = line.split()
            if len(fields) != 9 or fields[0] != 'lock:' or fields[2:5] != ['FLOCK', 'ADVISORY', 'WRITE'] or fields[7:] != ['0', 'EOF']:
                continue
            try:
                major, minor, inode = fields[6].split(':')
                found = (int(major, 16), int(minor, 16), int(inode)) == expected_device
            except ValueError:
                continue
            if found:
                break
        _require(found, '描述符没有持有独占维护锁')


def _safe_file(path):
    path = Path(path).absolute()
    _require(path.resolve() == path, '回执路径包含链接')
    info = path.lstat()
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, '回执必须为单链接普通文件')
    return path


def _fsync_dir(path):
    if os.name != 'nt':
        fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic_write(path, data, exclusive=False):
    path = Path(path)
    _require(path.parent.resolve() == path.parent, '父目录包含链接')
    temp = path.with_name('.' + path.name + '.' + uuid.uuid4().hex + '.pending')
    fd = os.open(str(temp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(temp, path, follow_symlinks=False)
            temp.unlink()
        else:
            os.replace(temp, path)
        _fsync_dir(path.parent)
    finally:
        if temp.exists():
            temp.unlink()


def _encode(document):
    return (json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')


def _encoded(data):
    return base64.b64encode(data).decode('ascii')


def _decoded(data):
    return base64.b64decode(data, validate=True)


def _identity(container):
    _require(isinstance(container, dict) and re.fullmatch('[0-9a-f]{64}', container.get('Id', '')) is not None
             and re.fullmatch('sha256:[0-9a-f]{64}', container.get('Image', '')) is not None, '容器身份无效')
    return container['Id'], container['Image']


def prepare(marker, receipt, mirror, journal, old_web, agent, config_hashes, evidence=None):
    _require_locks()
    paths = [_safe_file(x) for x in (marker, receipt, mirror)]
    journal = Path(journal).absolute()
    _require(journal.parent.resolve() == journal.parent and not journal.exists() and not journal.is_symlink(),
             '存在未完成的交接或 journal 路径不安全')
    _require(len(set(paths + [journal])) == 4, '交接文件路径重复')
    originals = [path.read_bytes() for path in paths]
    marker_doc, receipt_doc, mirror_doc = [json.loads(x) for x in originals]
    _require(receipt_doc == mirror_doc and receipt_doc.get('version') == 'v1.1.2' and
             receipt_doc.get('operation') == 'upgrade' and receipt_doc.get('phase') == 'complete', '升级回执不一致')
    _require(Path(receipt_doc.get('backup', '')).absolute() == paths[1].parent and
             marker_doc.get('dual_patch', {}).get('backup') == receipt_doc['backup'], '升级备份身份不一致')
    _require(_identity(old_web) == _identity(receipt_doc.get('new_web')) == _identity(marker_doc.get('new_web')) and
             _identity(agent) == _identity(receipt_doc.get('new_agent')) == _identity(marker_doc.get('new_agent')),
             '旧 Web 或 Agent 身份与回执不一致')
    _require(receipt_doc.get('config_after') == config_hashes, 'Compose 配置摘要与升级回执不一致')
    record = {'version': 1, 'phase': 'prepared', 'paths': [str(x) for x in paths],
              'originals': [_encoded(x) for x in originals], 'old_web': old_web,
              'agent': agent, 'config_hashes': config_hashes, 'evidence': evidence}
    _atomic_write(journal, _encode(record), exclusive=True)
    return record


def commit(journal, new_web, agent, config_hashes, verify_live, after_write=None):
    """由可信调用方在维护入口内调用；验证回调必须检查真实 Docker 和完整布局。"""
    _require_locks()
    journal = _safe_file(journal)
    record = json.loads(journal.read_bytes())
    _require(record.get('version') == 1 and record.get('phase') in ('prepared', 'planned'), '交接日志无效')
    _require(_identity(agent) == _identity(record['agent']) and
             _identity(new_web)[1] == _identity(record['old_web'])[1] and
             _identity(new_web)[0] != _identity(record['old_web'])[0] and
             config_hashes == record['config_hashes'], '新 Web、Agent 或配置身份不符')
    _require(callable(verify_live) and verify_live() is True, '真实容器及布局未通过可信验证')
    paths = [Path(x) for x in record['paths']]
    originals = [_decoded(x) for x in record['originals']]
    _require(len(paths) == len(originals) == 3 and len(set(paths)) == 3, '交接记录无效')
    if record['phase'] == 'prepared':
        _require(all(_safe_file(path).read_bytes() == data for path, data in zip(paths, originals)), '回执已被修改')
        documents = [json.loads(x) for x in originals]
        for doc in documents:
            doc['new_web'] = copy.deepcopy(new_web)
        for doc in documents[1:]:
            doc.setdefault('identity_history', []).append({'web': record['old_web']['Id'],
                'agent': agent['Id'], 'reason': 'rules-web-recreated'})
        targets = [_encode(x) for x in documents]
        record.update(phase='planned', new_web=new_web, targets=[_encoded(x) for x in targets])
        _atomic_write(journal, _encode(record))
    else:
        _require(record.get('new_web') == new_web, '恢复时新 Web 身份变化')
        targets = [_decoded(x) for x in record['targets']]
    _require(len(targets) == 3 and all(_safe_file(path).read_bytes() in (old, new)
             for path, old, new in zip(paths, originals, targets)), '回执发生非本次交接的变化')
    for index, (path, old, new) in enumerate(zip(paths, originals, targets), 1):
        current = _safe_file(path).read_bytes()
        _require(current in (old, new), '写入期间回执发生变化')
        if current != new:
            _atomic_write(path, new)
        if after_write:
            after_write(index)
    _require(all(_safe_file(path).read_bytes() == target for path, target in zip(paths, targets)), '交接写入校验失败')
    journal.unlink()
    _fsync_dir(journal.parent)
