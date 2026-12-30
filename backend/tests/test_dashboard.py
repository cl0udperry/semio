"""Dashboard checks use synthetic findings and never send a report to a live service."""

import json
from unittest.mock import Mock

import pytest
import requests

from app import dashboard


@pytest.fixture
def post(monkeypatch):
    mock = Mock()
    monkeypatch.setattr(dashboard.requests, "post", mock)
    return mock


@pytest.fixture
def upload(tmp_path):
    path = tmp_path / "example.json"
    path.write_text(json.dumps({"results": [], "marker": "private-content"}))
    return path


def test_sample_is_offline(monkeypatch, post):
    monkeypatch.setenv("SEMIO_API_URL", "https://example.invalid")
    monkeypatch.setattr(requests, "get", lambda *a, **kw: pytest.fail("unexpected GET"))
    result = dashboard.load_sample_data()
    post.assert_not_called()
    assert "Sample preview" in result
    assert "Findings (3)" in result
    assert "ERROR 2" in result and "WARNING 1" in result
    assert "Suggested changes (0)" in result
    assert "Real Security Issue" not in result
    assert "Likely False Positive" not in result


def test_local_default_and_explicit_backend(monkeypatch, upload, post, capsys):
    monkeypatch.delenv("SEMIO_API_URL", raising=False)
    monkeypatch.setattr(requests, "get", lambda *a, **kw: pytest.fail("unexpected GET"))
    assert dashboard.get_api_url() == "http://127.0.0.1:8000"
    monkeypatch.setenv("SEMIO_API_URL", "https://example.invalid/")
    post.return_value.status_code = 200
    post.return_value.json.return_value = {"findings": [], "fixes": []}
    result = dashboard.analyze_file(str(upload))
    assert "Findings (0)" in result
    assert post.call_args.args == ("https://example.invalid/api/review-public",)
    assert post.call_args.kwargs["json"]["marker"] == "private-content"
    assert post.call_args.kwargs["headers"]["X-Semio-UI"] == "gradio-dashboard"
    assert "private-content" not in str(capsys.readouterr())


def test_model_errors_are_not_fixes(post, upload):
    post.return_value.status_code = 200
    post.return_value.json.return_value = {
        "findings": [{"severity": "ERROR", "path": "app.py", "start_line": 12}],
        "fixes": [{"fix_type": "error", "suggested_fix": "private-error", "explanation": "private-error"}],
    }
    result = dashboard.analyze_file(upload)
    assert "Suggested changes (0)" in result
    assert "unavailable" in result
    assert "private-error" not in result


def test_only_count_usable_suggestions():
    result = dashboard.format_results({
        "findings": [{"severity": "WARNING"}] * 3,
        "fixes": [
            {"fix_type": "error", "suggested_fix": "internal detail"},
            {"fix_type": "line_replacement", "suggested_fix": "  "},
            {"fix_type": "generic_fix", "suggested_fix": "example <value>"},
        ],
        "errors": [{"error": "internal detail"}],
    })
    assert "Suggested changes (1)" in result
    assert "example &lt;value&gt;" in result
    assert "internal detail" not in result


@pytest.mark.parametrize("input_text", ["not JSON", "[]", "{}", '{"results":{}}'])
def test_invalid_reports_stay_local(upload, post, input_text):
    upload.write_text(input_text)
    assert "Review unavailable" in dashboard.analyze_file(upload)
    post.assert_not_called()


def test_request_errors_do_not_echo_data(upload, post, capsys):
    post.side_effect = requests.ConnectionError("private-error")
    result = dashboard.analyze_file(upload)
    assert "Review unavailable" in result
    assert "private" not in result + str(capsys.readouterr())
    post.side_effect = None
    post.return_value.status_code = 500
    post.return_value.text = "private-error"
    result = dashboard.analyze_file(upload)
    assert "HTTP 500" in result
    assert "private" not in result + str(capsys.readouterr())
