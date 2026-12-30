"""Apply review policy to the evidence for a finding and a proposed change."""

import logging
from dataclasses import dataclass
from decimal import Decimal

from .agentic_types import ActionType

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DecisionFactors:
    fp_score: float
    fix_confidence: float
    severity: str
    rule_id: str
    file_path: str
    line_number: int


def _score(value: object) -> float:
    # Reject booleans, NaN and out-of-range inputs instead of turning them
    # into apparently certain evidence by clipping to 0 or 1.
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1:
        raise ValueError("Expected a numeric score between 0 and 1")
    return float(value)


class DecisionEngine:
    def __init__(self):
        self.default_thresholds = {"auto_fix": 0.9, "suppress": 0.8, "suggest": 0.6}
        # Retain the effective 0.8 suppression threshold for all built-in rules.
        self.rule_thresholds = {
            "python.lang.correctness.useless-comparison": {"auto_fix": 0.8},
            "python.lang.security.audit.weak-crypto": {"auto_fix": 0.9},
            "python.lang.security.audit.insecure-deserialization": {"auto_fix": 0.95},
        }

    def resolve_thresholds(
        self,
        rule_id: str,
        auto_fix_threshold: float | None = None,
        suppress_threshold: float | None = None,
    ) -> dict[str, float]:
        """Merge defaults, per-rule settings and explicit per-call overrides."""
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("A rule ID is required")
        thresholds = {**self.default_thresholds, **self.rule_thresholds.get(rule_id, {})}
        if auto_fix_threshold is not None:
            thresholds["auto_fix"] = auto_fix_threshold
        if suppress_threshold is not None:
            thresholds["suppress"] = suppress_threshold
        self._validate_thresholds(thresholds)
        return thresholds

    def _validate_thresholds(self, thresholds: dict[str, float]) -> None:
        for name, value in thresholds.items():
            if name not in self.default_thresholds or _score(value) == 0:
                raise ValueError("Expected a known threshold greater than 0 and at most 1")

    def update_thresholds(self, rule_id: str, new_thresholds: dict[str, float]) -> None:
        """Validate the entire update before changing any decisions for this rule."""
        if not isinstance(rule_id, str) or not rule_id.strip():
            raise ValueError("A rule ID is required")
        self._validate_thresholds(new_thresholds)
        self.rule_thresholds.setdefault(rule_id, {}).update(new_thresholds)

    @staticmethod
    def _calculate_confidence(factors: DecisionFactors) -> float:
        """Joint review heuristic. Severity is priority metadata only."""
        # Preserve decimal cutoffs, e.g. (1 - 0.02) * 0.95 meets 0.931 exactly.
        fp = Decimal(str(_score(factors.fp_score)))
        fix = Decimal(str(_score(factors.fix_confidence)))
        return float((1 - fp) * fix)

    def make_decision(
        self,
        decision_data: dict,
        auto_fix_threshold: float | None = None,
        suppress_threshold: float | None = None,
    ) -> tuple[ActionType, float, str]:
        """Return the recommendation, joint score and reason for one finding."""
        try:
            factors = DecisionFactors(
                fp_score=decision_data["fp_score"],
                fix_confidence=decision_data["fix_confidence"],
                severity=decision_data.get("severity", "UNKNOWN"),
                rule_id=decision_data["rule_id"],
                file_path=decision_data.get("file_path", ""),
                line_number=decision_data.get("line_number", 0),
            )
            thresholds = self.resolve_thresholds(
                factors.rule_id, auto_fix_threshold, suppress_threshold
            )
            confidence = self._calculate_confidence(factors)
            action, explanation = self._determine_action(factors, confidence, thresholds)
            return action, confidence, explanation
        except (KeyError, ValueError, TypeError, ArithmeticError):
            logger.warning("Invalid decision inputs. Routing to manual review.")
            return ActionType.MANUAL_REVIEW, 0.0, "Invalid decision inputs. Review manually."

    @staticmethod
    def _determine_action(
        factors: DecisionFactors, confidence: float, thresholds: dict[str, float]
    ) -> tuple[ActionType, str]:
        if factors.fp_score >= thresholds["suppress"]:
            return ActionType.SUPPRESS, (
                f"False-positive score {factors.fp_score:g} meets the suppression "
                f"threshold of {thresholds['suppress']:g}."
            )
        if (
            confidence >= thresholds["auto_fix"]
            and factors.fp_score < 0.3
            and factors.fix_confidence >= 0.8
        ):
            return ActionType.AUTO_FIX, (
                f"Joint score {confidence:g} meets the auto-fix threshold of "
                f"{thresholds['auto_fix']:g} and both evidence checks passed."
            )
        if confidence >= thresholds["suggest"]:
            return ActionType.SUGGEST, (
                f"Joint score {confidence:g} meets the suggestion threshold of "
                f"{thresholds['suggest']:g}. Review the proposed fix."
            )
        return ActionType.MANUAL_REVIEW, (
            f"Joint score {confidence:g} is below the suggestion threshold of "
            f"{thresholds['suggest']:g}. Review manually."
        )
