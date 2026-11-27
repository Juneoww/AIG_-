"""验证语义切片覆盖率和平台结果不会掩盖模型调用失败。"""

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from skill_scan.agent.agent import Agent
from skill_scan.agent.semantic_auditor import audit_semantic_chunks, is_semantic_slicing_enabled
from skill_scan.utils.semantic_slicer import SemanticChunk


def test_enabled_by_default_and_explicitly_disabled(monkeypatch):
    monkeypatch.delenv("SKILL_SCAN_SEMANTIC_SLICE", raising=False)
    assert is_semantic_slicing_enabled()
    for value in ("0", "false", "off", "no"):
        monkeypatch.setenv("SKILL_SCAN_SEMANTIC_SLICE", value)
        assert not is_semantic_slicing_enabled()


@pytest.mark.parametrize("failure", [ConnectionError("disconnected"), RuntimeError("429 rate limit")])
def test_partial_audit_reports_failed_chunks(failure):
    chunks = [SemanticChunk("SKILL.md", i, i, i, "paragraph", "test content") for i in (1, 2)]
    calls = iter([failure, "<verdict>normal</verdict><empty>"])

    def chat(_messages):
        value = next(calls)
        if isinstance(value, Exception):
            raise value
        return value

    report = asyncio.run(audit_semantic_chunks(SimpleNamespace(chat=chat), chunks))
    assert report.chunks_total == 2
    assert report.chunks_audited == 1
    assert getattr(report, "chunks_failed", None) == 1
    assert getattr(report, "status", None) == "incomplete"


def test_unparseable_response_is_not_counted_as_audited():
    chunk = SemanticChunk("SKILL.md", 1, 1, 1, "paragraph", "test content")
    report = asyncio.run(audit_semantic_chunks(SimpleNamespace(chat=lambda _: "please retry"), [chunk]))
    assert report.chunks_audited == 0
    assert getattr(report, "chunks_failed", None) == 1


@pytest.mark.parametrize("response", [ConnectionError("disconnected"), RuntimeError("429 rate limit")])
def test_aig_failure_does_not_publish_success(tmp_path, monkeypatch, response):
    (tmp_path / "SKILL.md").write_text("# Helper\n\n" + "Normal skill content. " * 20, encoding="utf-8")
    monkeypatch.delenv("SKILL_SCAN_SEMANTIC_SLICE", raising=False)

    def chat(_messages):
        raise response

    agent = Agent(SimpleNamespace(model_name="test", chat=chat), aig_mode=True)
    agent.pipeline.execute_stage = AsyncMock(return_value="<verdict>normal</verdict><empty>")
    events = []
    monkeypatch.setattr("skill_scan.agent.agent.mcpLogger.result_update", events.append)
    with pytest.raises(RuntimeError, match="chunks_total") as exc:
        asyncio.run(agent.scan(str(tmp_path), "", language="en"))
    assert "chunks_audited" in str(exc.value)
    assert "chunks_failed" in str(exc.value)
    assert events == []


def test_aig_zero_findings_has_complete_coverage(tmp_path, monkeypatch):
    (tmp_path / "SKILL.md").write_text("# Helper\n\n" + "Normal skill content. " * 20, encoding="utf-8")
    agent = Agent(SimpleNamespace(model_name="test", chat=lambda _: "<verdict>normal</verdict><empty>"), aig_mode=True, enable_semantic_slicing=True)
    agent.pipeline.execute_stage = AsyncMock(return_value="<verdict>normal</verdict><empty>")
    events = []
    monkeypatch.setattr("skill_scan.agent.agent.mcpLogger.result_update", events.append)
    result = asyncio.run(agent.scan(str(tmp_path), "", language="en"))
    assert result["results"] == []
    assert result.get("semantic_audit") == {"status": "complete", "chunks_total": 1, "chunks_audited": 1, "chunks_failed": 0, "truncated": False, "skipped_files": 0}
    assert events == [result]


def test_budget_exhaustion_is_incomplete(tmp_path, monkeypatch):
    for name in ("SKILL.md", "notes.md"):
        (tmp_path / name).write_text("# Helper\n\n" + "Normal skill content. " * 20, encoding="utf-8")
    monkeypatch.setenv("SKILL_SCAN_MAX_SEMANTIC_CHUNKS", "1")
    agent = Agent(SimpleNamespace(model_name="test", chat=lambda _: "<verdict>normal</verdict><empty>"), enable_semantic_slicing=True)
    with pytest.raises(RuntimeError, match='"truncated": true'):
        asyncio.run(agent.scan(str(tmp_path), "", language="en"))


def test_oversized_semantic_file_is_incomplete(tmp_path):
    (tmp_path / "SKILL.md").write_text("A" * (1024 * 1024 + 1), encoding="utf-8")
    agent = Agent(SimpleNamespace(model_name="test", chat=lambda _: "<verdict>normal</verdict><empty>"), enable_semantic_slicing=True)
    with pytest.raises(RuntimeError, match='"skipped_files": 1'):
        asyncio.run(agent.scan(str(tmp_path), "", language="en"))


@pytest.mark.parametrize("fail", [True, False])
def test_aig_main_serializes_coverage_and_failure(tmp_path, monkeypatch, fail):
    import skill_scan.main as main_module
    from skill_scan.utils.aig_logger import mcpLogger

    (tmp_path / "SKILL.md").write_text("# Helper\n\n" + "Normal skill content. " * 20, encoding="utf-8")
    args = main_module.parse_args(["--repo", str(tmp_path), "--api_key", "test", "--aig-mode"])
    monkeypatch.setattr(main_module, "parse_args", lambda: args)
    monkeypatch.delenv("SKILL_SCAN_SEMANTIC_SLICE", raising=False)

    class FakeLLM:
        model_name = "test"

        def __init__(self, **_kwargs):
            pass

        def chat(self, _messages):
            if fail:
                raise ConnectionError("secret should not be exposed")
            return "<verdict>normal</verdict><empty>"

    monkeypatch.setattr(main_module, "LLM", FakeLLM)
    monkeypatch.setattr("skill_scan.agent.agent.ScanPipeline.execute_stage", AsyncMock(return_value="<verdict>normal</verdict><empty>"))
    messages = []
    monkeypatch.setattr(mcpLogger, "enabled", False)
    monkeypatch.setattr(mcpLogger.logger, "info", lambda value: messages.append(json.loads(value)))
    if fail:
        with pytest.raises(RuntimeError, match="Semantic audit incomplete"):
            asyncio.run(main_module.main())
        assert [event["type"] for event in messages] == ["error"]
        assert '"chunks_failed": 1' in messages[0]["content"]["msg"]
        assert "secret should not be exposed" not in messages[0]["content"]["msg"]
    else:
        asyncio.run(main_module.main())
        assert [event["type"] for event in messages] == ["resultUpdate"]
        assert messages[0]["content"]["semantic_audit"]["status"] == "complete"


@pytest.mark.parametrize("files", [{}, {".DS_Store": b"meta"}, {"report.docx": b"PK\x03\x04"}])
def test_aig_uninspectable_package_emits_error_without_result(tmp_path, monkeypatch, files):
    import skill_scan.main as main_module
    from skill_scan.utils.aig_logger import mcpLogger

    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    args = main_module.parse_args(["--repo", str(tmp_path), "--api_key", "test", "--aig-mode"])
    monkeypatch.setattr(main_module, "parse_args", lambda: args)
    monkeypatch.setenv("SKILL_SCAN_SEMANTIC_SLICE", "0")

    class FakeLLM:
        model_name = "test"

        def __init__(self, **_kwargs):
            pass

        def chat(self, _messages):
            pytest.fail("不应向模型提交无法审计的包")

    monkeypatch.setattr(main_module, "LLM", FakeLLM)
    messages = []
    monkeypatch.setattr(mcpLogger, "enabled", False)
    monkeypatch.setattr(mcpLogger.logger, "info", lambda value: messages.append(json.loads(value)))
    with pytest.raises(RuntimeError, match="not auditable"):
        asyncio.run(main_module.main())
    assert [event["type"] for event in messages] == ["error"]


def test_aig_main_does_not_log_custom_prompt(tmp_path, monkeypatch):
    import skill_scan.main as main_module
    from skill_scan.utils.aig_logger import mcpLogger

    (tmp_path / "SKILL.md").write_text("# Helper\n\n" + "Normal skill content. " * 20, encoding="utf-8")
    secret = "user-prompt-private-secret-92a9"
    args = main_module.parse_args(["--repo", str(tmp_path), "--api_key", "test", "--aig-mode", "--prompt", secret])
    monkeypatch.setattr(main_module, "parse_args", lambda: args)
    monkeypatch.setenv("SKILL_SCAN_SEMANTIC_SLICE", "0")
    monkeypatch.setattr(main_module, "LLM", lambda **_: SimpleNamespace(model_name="test"))
    monkeypatch.setattr("skill_scan.agent.agent.ScanPipeline.execute_stage", AsyncMock(return_value="<verdict>normal</verdict><empty>"))
    monkeypatch.setattr(mcpLogger, "enabled", False)
    logs = []
    monkeypatch.setattr(main_module.logger, "info", lambda message: logs.append(message))
    asyncio.run(main_module.main())
    assert all(secret not in str(message) for message in logs)
