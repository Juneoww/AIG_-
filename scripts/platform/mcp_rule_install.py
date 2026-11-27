#!/usr/bin/env python3
"""功能：安全增量安装固定的 MCP 知识规则并按安装身份有条件撤销。
实现：保守检查已有规则 ID，以同目录硬链接原子发布；记录文件和目录身份、摘要及属性。
输入：绝对路径 data 目录、固定规则字节，撤销时传入原安装记录；输出：状态字典。
依赖：Linux、Python 3.8+ 标准库；调用方必须持有维护锁、停止相关服务并禁止人工并发编辑。
"""
import hashlib
import os
from pathlib import Path
import re
import stat
import uuid

RULE_ID = 'mcp_tool_shadowing'
RULE_NAME = RULE_ID + '.yaml'
RULE_SHA256 = '0af288b1df9abc5d662181f9db984618e348a1d4a7afee77a3fe6b8005052183'
MAX_RULE_SIZE = 2 * 1024 * 1024


def _payload(data):
    if not isinstance(data, bytes) or hashlib.sha256(data).hexdigest() != RULE_SHA256:
        raise ValueError('规则内容不匹配固定来源摘要')


def _directory(data_dir):
    data = Path(data_dir)
    if not data.is_absolute() or data.resolve() != data:
        raise ValueError('data 路径必须为无链接的规范绝对路径')
    for part in [data, *data.parents]:
        if part.is_symlink():
            raise ValueError('data 路径含链接')
    target = data / 'mcp'
    info = target.lstat()
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        raise ValueError('MCP 规则目录必须是现有真实目录')
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(target, flags)
    actual = os.fstat(fd)
    if (info.st_dev, info.st_ino) != (actual.st_dev, actual.st_ino):
        os.close(fd)
        raise ValueError('MCP 规则目录身份已变化')
    return target, fd, actual


def _assert_directory(target, fd):
    current, opened = target.lstat(), os.fstat(fd)
    if not stat.S_ISDIR(current.st_mode) or (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
        raise ValueError('MCP 规则目录身份已变化')


def _parse_id(data):
    """只接受可明确判定的常见 YAML ID；复杂结构一律阻止写入。"""
    try:
        lines = data.decode('utf-8-sig').splitlines()
    except UnicodeError:
        return None
    root_keys = set()
    for line in lines:
        if not line.strip() or line.lstrip().startswith('#') or line[0].isspace():
            continue
        match = re.match(r'^([A-Za-z_][A-Za-z0-9_-]*):(?:\s|$)', line)
        if not match or match.group(1) in root_keys:
            return None
        root_keys.add(match.group(1))
    starts = [i for i, line in enumerate(lines) if re.fullmatch(r'info:\s*(?:#.*)?', line)]
    if len(starts) != 1:
        return None
    start = starts[0] + 1
    direct = []
    for line in lines[start:]:
        if line and not line[0].isspace() and not line.lstrip().startswith('#'):
            break
        if (line.startswith('  ') and len(line) > 2 and not line[2].isspace()
                and line[2] != '#' and not re.match(r'^  [A-Za-z_][A-Za-z0-9_-]*:(?:\s|$)', line)):
            return None
        if re.match(r'^\s*(?:<<\s*:|\?\s)', line):
            return None
        if re.match(r'^\s+[\'\"]?id[\'\"]?\s*:', line):
            direct.append(line)
    if len(direct) != 1:
        return None
    match = re.fullmatch(r'  id:\s*(?:"([A-Za-z0-9_.-]+)"|\'([A-Za-z0-9_.-]+)\'|([A-Za-z0-9_.-]+))\s*(?:#.*)?', direct[0])
    return next((value for value in match.groups() if value is not None), None) if match else None


def _read_file(parent_fd, name, info):
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_RULE_SIZE:
        raise ValueError('现有规则不是安全的单链接普通文件或超过大小上限: ' + name)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent_fd)
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError('检查期间规则文件身份已变化: ' + name)
        chunks, total = [], 0
        while True:
            block = os.read(fd, min(65536, MAX_RULE_SIZE + 1 - total))
            if not block:
                break
            total += len(block)
            if total > MAX_RULE_SIZE:
                raise ValueError('现有规则超过大小上限: ' + name)
            chunks.append(block)
        after = os.fstat(fd)
        if (after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
            raise ValueError('检查期间规则文件已变化: ' + name)
        return b''.join(chunks)
    finally:
        os.close(fd)


def _scan(parent_fd, prefix='', skip=None):
    conflicts = []
    for name in sorted(os.listdir(parent_fd)):
        if skip and not prefix and name in skip:
            continue
        path = prefix + name
        info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            raise ValueError('规则目录包含链接: ' + path)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
            try:
                actual = os.fstat(child)
                if (info.st_dev, info.st_ino) != (actual.st_dev, actual.st_ino):
                    raise ValueError('规则子目录身份已变化: ' + path)
                conflicts.extend(_scan(child, path + '/'))
            finally:
                os.close(child)
            continue
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('规则目录包含特殊文件: ' + path)
        if not prefix and name.casefold() == RULE_NAME.casefold():
            conflicts.append({'path': path, 'reason': 'filename_exists'})
        if name.endswith('.yaml'):
            identifier = _parse_id(_read_file(parent_fd, name, info))
            if identifier is None:
                conflicts.append({'path': path, 'reason': 'unverifiable_id'})
            elif identifier == RULE_ID:
                conflicts.append({'path': path, 'reason': 'id_exists'})
    return conflicts


def plan(data_dir, rule_bytes):
    _payload(rule_bytes)
    target, fd, _ = _directory(data_dir)
    try:
        conflicts = _scan(fd)
        _assert_directory(target, fd)
        return {'status': 'conflict' if conflicts else 'ready', 'conflicts': conflicts}
    finally:
        os.close(fd)


def _identity(info):
    return {'device': info.st_dev, 'inode': info.st_ino, 'size': info.st_size,
            'mode': stat.S_IMODE(info.st_mode), 'uid': info.st_uid, 'gid': info.st_gid,
            'mtime_ns': info.st_mtime_ns, 'ctime_ns': info.st_ctime_ns}


def install(data_dir, rule_bytes):
    _payload(rule_bytes)
    target, directory, directory_info = _directory(data_dir)
    temp_name = '.aig-mcp-' + uuid.uuid4().hex
    fd = None
    temp_created = False
    try:
        conflicts = _scan(directory)
        if conflicts:
            return {'status': 'conflict', 'conflicts': conflicts}
        fd = os.open(temp_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        temp_created = True
        view = memoryview(rule_bytes)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError('规则临时文件写入失败')
            view = view[written:]
        if os.geteuid() == 0:
            os.fchown(fd, directory_info.st_uid, directory_info.st_gid)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
        _assert_directory(target, directory)
        conflicts = _scan(directory, skip={temp_name})
        if conflicts:
            return {'status': 'conflict', 'conflicts': conflicts}
        try:
            os.link(temp_name, RULE_NAME, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        except FileExistsError:
            return {'status': 'conflict', 'conflicts': [{'path': RULE_NAME, 'reason': 'filename_exists'}]}
        published = os.stat(RULE_NAME, dir_fd=directory, follow_symlinks=False)
        temporary = os.stat(temp_name, dir_fd=directory, follow_symlinks=False)
        opened = os.fstat(fd)
        identity = (opened.st_dev, opened.st_ino)
        if (not stat.S_ISREG(published.st_mode) or
                (published.st_dev, published.st_ino) != identity or
                (temporary.st_dev, temporary.st_ino) != identity):
            raise ValueError('规则发布期间文件身份变化，保留现场人工核查')
        os.unlink(temp_name, dir_fd=directory)
        temp_created = False
        os.fsync(directory)
        info = os.fstat(fd)
        if hashlib.sha256(_read_file(directory, RULE_NAME, info)).hexdigest() != RULE_SHA256:
            raise ValueError('规则发布期间内容变化，保留现场人工核查')
        record = {'status': 'installed', 'path': 'mcp/' + RULE_NAME, 'sha256': RULE_SHA256,
                  'directory_device': directory_info.st_dev, 'directory_inode': directory_info.st_ino}
        record.update(_identity(info))
        return record
    finally:
        if temp_created:
            try:
                existing = os.stat(temp_name, dir_fd=directory, follow_symlinks=False)
                opened = os.fstat(fd)
                if (existing.st_dev, existing.st_ino) == (opened.st_dev, opened.st_ino):
                    os.unlink(temp_name, dir_fd=directory)
            except FileNotFoundError:
                pass
        if fd is not None:
            os.close(fd)
        os.close(directory)


def rollback(data_dir, record):
    if not isinstance(record, dict) or record.get('status') != 'installed' or record.get('path') != 'mcp/' + RULE_NAME or record.get('sha256') != RULE_SHA256:
        raise ValueError('安装记录无效，拒绝撤销')
    target, directory, directory_info = _directory(data_dir)
    try:
        if (directory_info.st_dev, directory_info.st_ino) != (record.get('directory_device'), record.get('directory_inode')):
            return {'status': 'conflict', 'reason': 'directory_changed'}
        try:
            info = os.stat(RULE_NAME, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return {'status': 'already_absent'}
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or _identity(info) != {key: record.get(key) for key in _identity(info)}:
            return {'status': 'conflict', 'reason': 'file_changed'}
        data = _read_file(directory, RULE_NAME, info)
        if hashlib.sha256(data).hexdigest() != RULE_SHA256:
            return {'status': 'conflict', 'reason': 'content_changed'}
        _assert_directory(target, directory)
        again = os.stat(RULE_NAME, dir_fd=directory, follow_symlinks=False)
        if _identity(again) != _identity(info):
            return {'status': 'conflict', 'reason': 'file_changed'}
        os.unlink(RULE_NAME, dir_fd=directory)
        os.fsync(directory)
        return {'status': 'removed'}
    finally:
        os.close(directory)
