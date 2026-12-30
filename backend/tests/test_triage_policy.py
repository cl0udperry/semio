"""Exercise policy as seen by API users, including overrides and audit records."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.dashboard import create_sample_data
from app.models.user import UserTier
from app.routes import agentic
from app.services import agentic_core
from app.services.agentic_types import ActionType
from app.services.semgrep_parser import parse_semgrep_json


@pytest.fixture
def review(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    core = agentic_core.SemioAgenticCore()
    monkeypatch.setattr(agentic, "agentic_core", core)
    core.fp_filter.analyze_finding = Mock(return_value=(0.02, {}))
    core.fix_validator.validate_fix = Mock(return_value=SimpleNamespace(is_valid=True))
    model = Mock(
        return_value=[
            {
                "suggested_fix": "value = 2",
                "fix_type": "line_replacement",
                "confidence_score": 0.95,
            }
        ]
    )
    monkeypatch.setattr(agentic_core, "generate_fixes", model)
    sample = create_sample_data()
    sample["results"] = sample["results"][:1]
    sample["results"][0]["check_id"] = "demo.rule"
    sample["results"][0]["extra"].update(lines="value = 1", severity="WARNING")
    return core, model, sample


@pytest.fixture
def api(review):
    app = FastAPI()
    app.include_router(agentic.router)

    def user():
        return SimpleNamespace(tier=UserTier.PRO)

    app.dependency_overrides[agentic.get_current_user] = user
    app.dependency_overrides[agentic.get_current_user_by_api_key_header] = user
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize(
    "endpoint", ["analyze", "analyze-json", "analyze-json-cli", "analyze-json-secure"]
)
def test_api_default_defers_to_rule_and_reports_effective_scores(review, api, endpoint):
    core, _, sample = review
    core.decision_engine.update_thresholds("demo.rule", {"auto_fix": 0.97})
    url = "/agentic/" + endpoint
    payload = (
        {"files": {"file": ("scan.json", json.dumps(sample), "application/json")}}
        if endpoint == "analyze"
        else {"json": sample}
    )
    result = api.post(url, **payload)
    assert result.status_code == 200, result.text
    (item,) = result.json()["decisions"]
    assert item["action"] == "suggest"
    assert item["metadata"]["thresholds"] == {
        "auto_fix": 0.97,
        "suppress": 0.8,
        "suggest": 0.6,
    }
    assert item["decision_score"] == item["confidence"] == 0.931
    assert (item["fp_likelihood"], item["fix_confidence"], item["severity"]) == (
        0.02,
        0.95,
        "WARNING",
    )

    override = api.post(url, params={"auto_fix_threshold": 0.931}, **payload)
    assert override.json()["decisions"][0]["action"] == "auto_fix"
    assert core.decision_engine.resolve_thresholds("demo.rule")["auto_fix"] == 0.97


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "1.01", "0"])
def test_invalid_query_threshold_rejected_before_analysis(review, api, value):
    core, model, sample = review
    for key in ["suppress_threshold", "auto_fix_threshold"]:
        assert (
            api.post(
                "/agentic/analyze-json", params={key: value}, json=sample
            ).status_code
            == 422
        )
    core.fp_filter.analyze_finding.assert_not_called()
    model.assert_not_called()


def test_suppression_policy_applies_to_generation_audit_and_cli(review, api):
    core, model, sample = review
    core.fp_filter.analyze_finding.return_value = (0.81, {})
    core.decision_engine.update_thresholds("demo.rule", {"suppress": 0.9})
    url = "/agentic/analyze-json-cli"
    (decision,) = api.post(url, json=sample).json()["decisions"]
    assert decision["action"] == "manual_review"
    assert decision["false_positive_analysis"]["is_likely_false_positive"] is False
    assert not core.audit_trail.audit_records
    model.assert_called_once()
    (decision,) = api.post(
        url, params={"suppress_threshold": 0.81}, json=sample
    ).json()["decisions"]
    assert decision["action"] == "suppress"
    assert decision["false_positive_analysis"]["is_likely_false_positive"] is True
    (record,) = core.audit_trail.audit_records
    assert (
        record.suppression_threshold
        == decision["metadata"]["thresholds"]["suppress"]
        == 0.81
    )
    model.assert_called_once()


@pytest.mark.parametrize(
    "result", [(0.5, {"error": "unavailable"}), (float("nan"), {}), (1.1, {})]
)
def test_bad_analysis_cannot_suppress_even_with_low_threshold(review, result):
    core, model, sample = review
    core.fp_filter.analyze_finding.return_value = result
    (decision,) = core.process_semgrep_findings(sample, suppress_threshold=0.4)
    assert decision.action == ActionType.MANUAL_REVIEW
    assert decision.confidence == 0
    assert not core.audit_trail.audit_records
    model.assert_not_called()


def test_exports_name_evidence_separately_and_escape_html(review):
    core, _, sample = review
    (finding,) = parse_semgrep_json(sample)
    finding["path"] = "<sample>.py"
    decision = core._process_single_finding(finding)
    for fmt in ["html", "markdown"]:
        report = core.export_decisions([decision], fmt)
        assert all(
            label in report
            for label in (
                "Fix confidence",
                "Decision score",
                "False-positive",
                "Severity",
            )
        )
        if fmt == "html":
            assert "&lt;sample&gt;.py" in report and "<sample>" not in report
