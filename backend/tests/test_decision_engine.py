import pytest

from app.services.agentic_types import ActionType
from app.services.decision_engine import DecisionEngine


@pytest.fixture
def engine():
    return DecisionEngine()


def make_data(fp_score=0.1, fix_confidence=0.9, severity="ERROR", rule_id="some.rule"):
    return {
        "fp_score": fp_score,
        "fix_confidence": fix_confidence,
        "severity": severity,
        "rule_id": rule_id,
        "file_path": "src/app.py",
        "line_number": 42,
    }


@pytest.mark.parametrize("severity", ["ERROR", "WARNING", "INFO", "UNKNOWN"])
def test_severity_changes_neither_evidence_nor_action(engine, severity):
    action, score, reason = engine.make_decision(make_data(0.02, 0.95, severity))
    assert score == 0.931
    assert action == ActionType.AUTO_FIX
    assert "0.931" in reason


@pytest.mark.parametrize(
    "fp,fix,expected_score,expected_action",
    [
        (0, 1, 1.0, ActionType.AUTO_FIX),
        (0, 0.9, 0.9, ActionType.AUTO_FIX),
        (0, 0.899, 0.899, ActionType.SUGGEST),
        (0.1, 0.8, 0.72, ActionType.SUGGEST),
        (0.2, 0.75, 0.6, ActionType.SUGGEST),
        (0, 0.599, 0.599, ActionType.MANUAL_REVIEW),
        (0.5, 0.3, 0.15, ActionType.MANUAL_REVIEW),
        (0, 0, 0.0, ActionType.MANUAL_REVIEW),
        (0.799, 0.9, 0.1809, ActionType.MANUAL_REVIEW),
        (0.8, 0, 0.0, ActionType.SUPPRESS),
        (0.9, 0.9, 0.09, ActionType.SUPPRESS),
    ],
)
def test_default_policy(engine, fp, fix, expected_score, expected_action):
    action, score, reason = engine.make_decision(make_data(fp, fix))
    assert action == expected_action
    assert score == pytest.approx(expected_score)
    assert isinstance(score, float)
    assert reason


@pytest.mark.parametrize(
    "rule,fix,expected",
    [
        ("python.lang.correctness.useless-comparison", 0.81, ActionType.AUTO_FIX),
        ("python.lang.security.audit.weak-crypto", 0.89, ActionType.SUGGEST),
        ("python.lang.security.audit.insecure-deserialization", 0.94, ActionType.SUGGEST),
    ],
)
def test_builtin_rule_thresholds_do_not_expand_suppression(engine, rule, fix, expected):
    assert engine.make_decision(make_data(0, fix, rule_id=rule))[0] == expected
    data = make_data(0.79, 0, rule_id=rule)
    assert engine.make_decision(data)[0] == ActionType.MANUAL_REVIEW


def test_rule_governs_actual_action_and_explicit_override_is_temporary(engine):
    data = make_data(0.02, 0.95)
    engine.update_thresholds("some.rule", {"auto_fix": 0.97})
    assert engine.make_decision(data)[0] == ActionType.SUGGEST
    assert engine.make_decision(data, auto_fix_threshold=0.931)[0] == ActionType.AUTO_FIX
    assert engine.make_decision(data, auto_fix_threshold=None)[0] == ActionType.SUGGEST
    assert engine.make_decision({**data, "rule_id": "other.rule"})[0] == ActionType.AUTO_FIX


def test_suppression_and_suggestion_settings_are_merged_per_key(engine):
    engine.update_thresholds("some.rule", {"suppress": 0.95})
    engine.update_thresholds("some.rule", {"suggest": 0.7})
    data = make_data(0.85, 0.0)
    assert engine.make_decision(data)[0] == ActionType.MANUAL_REVIEW
    assert engine.make_decision(data, suppress_threshold=0.85)[0] == ActionType.SUPPRESS
    assert engine.make_decision(data, auto_fix_threshold=0.9)[0] == ActionType.MANUAL_REVIEW
    assert engine.make_decision(make_data(0.95, 0.0))[0] == ActionType.SUPPRESS
    assert engine.make_decision(make_data(0.0, 0.699))[0] == ActionType.MANUAL_REVIEW
    assert engine.make_decision(make_data(0.0, 0.7))[0] == ActionType.SUGGEST
    assert engine.make_decision(make_data(0.0, 0.9))[0] == ActionType.AUTO_FIX


@pytest.mark.parametrize("fp,fix", [(0.3, 1.0), (0.0, 0.799)])
def test_lower_threshold_does_not_bypass_evidence_checks(engine, fp, fix):
    action, _, _ = engine.make_decision(make_data(fp, fix), auto_fix_threshold=0.65)
    assert action == ActionType.SUGGEST


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"fp_score": 0.0, "fix_confidence": 1.0},
        {"rule_id": "x", "fix_confidence": 1.0},
        {"rule_id": "x", "fp_score": 1.0},
        make_data(rule_id=" "),
        make_data(fp_score=-0.1, fix_confidence=1.0),
        make_data(fp_score=1.1),
        make_data(fp_score=float("inf")),
        make_data(fp_score=True),
        make_data(fp_score="0.8"),
        make_data(fix_confidence=None),
        make_data(fix_confidence=float("nan")),
        make_data(fix_confidence=2.0),
    ],
)
def test_incomplete_or_invalid_evidence_fails_closed(engine, data):
    action, score, _ = engine.make_decision(data)
    assert (action, score) == (ActionType.MANUAL_REVIEW, 0.0)


@pytest.mark.parametrize("value", [0, -0.1, 1.01, float("nan"), float("inf"), True, "0.5"])
def test_invalid_overrides_fail_closed(engine, value):
    data = make_data(0.0, 1.0)
    for key in ("auto_fix_threshold", "suppress_threshold"):
        action, score, _ = engine.make_decision(data, **{key: value})
        assert (action, score) == (ActionType.MANUAL_REVIEW, 0.0)


@pytest.mark.parametrize("bad_setting", [{"suppress": 0}, {"suggest": 2}, {"typo": 0.5}])
def test_invalid_update_does_not_partially_change_policy(engine, bad_setting):
    with pytest.raises(ValueError):
        engine.update_thresholds("some.rule", {"auto_fix": 0.99, **bad_setting})
    assert engine.make_decision(make_data(0.0, 0.95))[0] == ActionType.AUTO_FIX
