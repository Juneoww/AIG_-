# Copyright (c) 2024-2026 Tencent Zhuque Lab. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# Requirement: Any integration or derivative work must explicitly attribute
# Tencent Zhuque Lab (https://github.com/Tencent/AI-Infra-Guard) in its
# documentation or user interface, as detailed in the NOTICE file.

"""Regex text search tool constrained to the target agent repository."""

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from agent_scan.tools.file._common import parse_bool, parse_positive_int, resolve_repo_target
from agent_scan.tools.registry import register_tool
from agent_scan.utils.logging import logger
from agent_scan.utils.tool_context import ToolContext

_MAX_RESULTS = 200
_MAX_PATTERN_LENGTH = 4096
_GREP_TIMEOUT_SECONDS = 3


@register_tool
def grep(
    pattern: str,
    path: str = ".",
    recursive: bool = True,
    ignore_case: bool = False,
    max_results: int = 100,
    context: ToolContext = None,
) -> dict[str, Any]:
    """Search files in the target repository for lines matching a regex pattern."""
    if not pattern:
        return {"success": False, "message": "pattern must not be empty"}
    if len(pattern) > _MAX_PATTERN_LENGTH:
        return {"success": False, "message": "pattern exceeds maximum length"}

    parsed_limit, err = parse_positive_int(max_results, "max_results", 100)
    if err:
        return {"success": False, "message": err}
    parsed_limit = min(parsed_limit, _MAX_RESULTS)

    is_recursive = parse_bool(recursive, True)
    case_insensitive = parse_bool(ignore_case, False)

    resolved, root, err = resolve_repo_target(path, context, allow_empty_as_root=True)
    if err or not resolved or not root:
        return {"success": False, "message": err or f"Invalid path: {path}"}

    flags = re.IGNORECASE if case_insensitive else 0
    try:
        re.compile(pattern, flags)
    except re.error as exc:
        return {"success": False, "message": f"Invalid regular expression: {exc}"}

    # 正则执行可能触发灾难性回溯；子进程超时后由 subprocess.run 杀死并回收。
    request = {"root": root, "target": resolved, "pattern": pattern,
               "ignore_case": case_insensitive, "recursive": is_recursive, "limit": parsed_limit}
    worker = Path(__file__).with_name("_grep_worker.py")
    try:
        completed = subprocess.run(
            [sys.executable, str(worker)], input=json.dumps(request),
            text=True, encoding="utf-8", capture_output=True, timeout=_GREP_TIMEOUT_SECONDS,
            check=True,
        )
        result = json.loads(completed.stdout)
    except subprocess.TimeoutExpired:
        return {"success": False, "message": "Repository search timed out"}
    except (OSError, subprocess.CalledProcessError, ValueError):
        return {"success": False, "message": "Repository search failed"}
    logger.info(f"grep returned {result['match_count']} matches")
    return result
