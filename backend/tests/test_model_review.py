"""Exercise both model integrations without network access or real keys."""

import json
from unittest.mock import Mock

import pytest

from app.dashboard import create_sample_data
from app.services import false_positive_filter, llm_recommender, model_client
from app.services.agentic_core import SemioAgenticCore
from app.services.agentic_types import ActionType
from app.services.semgrep_parser import parse_semgrep_json


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    for key in ("SEMIO_MODEL", "SEMIO_CHAT_URL", "SEMIO_CHAT_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    model_client._default_client.cache_clear()
    yield
    model_client._default_client.cache_clear()


def test_default_adapter_uses_selected_model(monkeypatch):
    sdk = Mock()
    monkeypatch.setattr(model_client, "Anthropic", sdk)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-only")
    monkeypatch.setenv("SEMIO_MODEL", "selected-model")
    create = sdk.return_value.messages.create
    create.return_value.content = [Mock(type="text", text="response")]
    assert model_client.request_text("instruction", "prompt", 32) == "response"
    assert create.call_args.kwargs["model"] == "selected-model"


def test_chat_endpoint_uses_only_its_own_credentials(monkeypatch):
    post = Mock()
    post.return_value.json.return_value = {"choices": [{"message": {"content": "answer"}}]}
    monkeypatch.setattr(model_client.httpx, "post", post)
    monkeypatch.setenv("SEMIO_CHAT_URL", "https://example.test/v1/chat/completions")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "unrelated")
    assert model_client.request_text("instruction", "prompt", 32) is None
    monkeypatch.setenv("SEMIO_MODEL", "local")
    assert model_client.request_text("instruction", "prompt", 32, "personal") is None
    post.assert_not_called()
    assert model_client.request_text("instruction", "prompt", 32) == "answer"
    assert post.call_args.kwargs["headers"] == {}
    monkeypatch.setenv("SEMIO_CHAT_API_KEY", "dedicated")
    model_client.request_text("instruction", "prompt", 32)
    assert post.call_args.kwargs["headers"] == {"Authorization": "Bearer dedicated"}
    assert post.call_args.kwargs["json"]["model"] == "local"


def test_multiline_suggestion_keeps_its_own_confidence(monkeypatch):
    finding = parse_semgrep_json(create_sample_data())[0]
    finding.update(code="value = 1", metadata={"confidence": "HIGH"})
    reply = {"suggested_fix": "value = 1\nlog(value)", "confidence_score": 0.2}
    monkeypatch.setattr(llm_recommender, "request_text", Mock(return_value=json.dumps(reply)))
    fix = llm_recommender.generate_fixes([finding])[0]
    assert fix["confidence_score"] == 0.2
    assert fix["suggested_fix"] == reply["suggested_fix"]


@pytest.mark.parametrize("reply", [None, "unstructured", "[]", '{"suggested_fix":"text"}',
                                   '{"suggested_fix":"text","confidence_score":2}'])
def test_unusable_response_requires_review(monkeypatch, reply):
    monkeypatch.setattr(llm_recommender, "request_text", Mock(return_value=reply))
    finding = parse_semgrep_json(create_sample_data())[0]
    finding["code"] = "value = 1"
    decision = SemioAgenticCore()._process_single_finding(finding, 0.9, 0.8)
    assert decision.action == ActionType.MANUAL_REVIEW
    assert decision.suggested_fix is None
    assert decision.confidence == 0


def test_metadata_only_report_cannot_trigger_source_read_or_automatic_action(monkeypatch, tmp_path):
    sample = create_sample_data()
    path = tmp_path / "test_mock_example.py"
    path.write_text("example\n" * 30)
    sample["results"][1]["path"] = str(path)
    result = '{"suggested_fix":"example","confidence_score":1}'
    monkeypatch.setattr(llm_recommender, "request_text", Mock(return_value=result))
    decisions = SemioAgenticCore().process_semgrep_findings(sample)
    assert len(decisions) == 3
    for decision in decisions:
        assert not decision.original_code
        assert decision.action == ActionType.MANUAL_REVIEW
        assert decision.suggested_fix == "example"


def test_confident_true_positive_does_not_raise_false_positive_score(monkeypatch):
    mock = Mock(return_value='{"is_false_positive":false,"confidence":0.9}')
    monkeypatch.setattr(false_positive_filter, "request_text", mock)
    classifier = false_positive_filter.FalsePositiveFilter()
    score, _ = classifier._llm_based_analysis({})
    assert score == pytest.approx(0.1)
    mock.return_value = "no score"
    assert classifier._llm_based_analysis({}) == (0.0, None)


def test_suppression_audit_uses_active_threshold():
    finding = parse_semgrep_json(create_sample_data())[1]
    finding["code"] = "sample = 1"
    core = SemioAgenticCore()
    core.fp_filter.analyze_finding = Mock(return_value=(0.75, {}))
    decision = core._process_single_finding(finding, 0.9, 0.75)
    assert decision.action == ActionType.SUPPRESS
    assert core.audit_trail.audit_records[0].suppression_threshold == 0.75
    assert SemioAgenticCore().audit_trail.audit_records[0].finding_id == decision.finding_id
