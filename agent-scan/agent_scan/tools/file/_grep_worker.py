"""在独立进程中有界搜索源码；由调用方提供期限并在超时时终止进程。

输入为标准输入中的 JSON；输出为单个 JSON 结果。仅读取仓库内文件，
不使用网络或第三方依赖。由 grep 工具调用，不作为面向用户的入口。
"""

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from agent_scan.utils.file_utils import is_binary_file, read_text_with_fallback
from agent_scan.utils.path_utils import IGNORE_DIRECTORIES, is_path_within, relative_path

MAX_FILE_BYTES = 1024 * 1024
MAX_EXAMINED = 10000
MAX_OUTPUT_CHARS = 64000


def search(request):
    root, target = request["root"], request["target"]
    limit = request["limit"]
    pattern = re.compile(request["pattern"], re.IGNORECASE if request["ignore_case"] else 0)
    matches = []
    output_chars = 0
    examined = 0
    truncated = False

    def check_file(filename):
        nonlocal output_chars, truncated
        if not is_path_within(filename, root):
            return False
        actual = os.path.realpath(filename)
        try:
            if not os.path.isfile(actual) or os.path.getsize(actual) > MAX_FILE_BYTES or is_binary_file(actual):
                return False
            content, _ = read_text_with_fallback(actual)
        except OSError:
            return False
        rel = relative_path(actual, root)
        for line_number, line in enumerate(content.splitlines(), start=1):
            if pattern.search(line):
                match = f"{rel[:300]}:{line_number}: {line.rstrip()[:300]}"
                if len(matches) >= limit or output_chars + len(match) + 1 > MAX_OUTPUT_CHARS:
                    truncated = True
                    return True
                matches.append(match)
                output_chars += len(match) + 1
                if len(matches) >= limit:
                    truncated = True
                    return True
        return False

    if os.path.isfile(target):
        check_file(target)
    elif os.path.isdir(target):
        pending = [target]
        while pending and not truncated:
            current = pending.pop()
            if not is_path_within(current, root):
                continue
            try:
                with os.scandir(current) as items:
                    for item in items:
                        examined += 1
                        if examined > MAX_EXAMINED:
                            truncated = True
                            break
                        if item.is_dir(follow_symlinks=False):
                            if request["recursive"] and not item.name.startswith(".") and item.name not in IGNORE_DIRECTORIES:
                                pending.append(item.path)
                        elif check_file(item.path):
                            break
            except OSError:
                continue
    return {"success": True, "pattern": request["pattern"], "path": relative_path(target, root),
            "match_count": len(matches), "truncated": truncated, "matches": "\n".join(matches)}


if __name__ == "__main__":
    print(json.dumps(search(json.load(sys.stdin))))
