"""
Semio Agentic AI Core - Orchestrates intelligent vulnerability analysis and decision-making
"""

import json
import logging
from html import escape
from typing import Dict, List

from .scanner_parsers import detect_and_parse, detect_scanner
from .llm_recommender import generate_fixes
from .false_positive_filter import FalsePositiveFilter
from .fix_validator import FixValidator
from .decision_engine import DecisionEngine
from .memory_store import MemoryStore
from .agentic_types import ActionType, AgentDecision
from .suppression_audit import SuppressionAuditTrail, ValidationMethod
from ..models.user import UserTier

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class SemioAgenticCore:
    """
    Core agentic AI system that orchestrates intelligent vulnerability analysis
    """
    
    def __init__(self):
        self.fp_filter = FalsePositiveFilter()
        self.fix_validator = FixValidator()
        self.decision_engine = DecisionEngine()
        self.memory_store = MemoryStore()
        self.audit_trail = SuppressionAuditTrail()
        
    def process_semgrep_findings(self, semgrep_json: Dict, 
                                auto_fix_threshold: float | None = None,
                                suppress_threshold: float | None = None) -> List[AgentDecision]:
        """
        Main entry point for processing Semgrep findings through the agentic pipeline
        
        Args:
            semgrep_json: Raw Semgrep JSON output
            auto_fix_threshold: Confidence threshold for automatic fixes
            suppress_threshold: Confidence threshold for suppression
            
        Returns:
            List of agent decisions with recommended actions
        """
        scanner = detect_scanner(semgrep_json)
        logger.info(f"Starting agentic processing ({scanner} format)")

        # Step 1: Parse and extract context
        findings = detect_and_parse(semgrep_json)
        logger.info(f"Parsed {len(findings)} findings from {scanner} output")
        
        decisions = []
        
        for finding in findings:
            try:
                decision = self._process_single_finding(
                    finding, auto_fix_threshold, suppress_threshold
                )
                self.memory_store.store_decision(decision)
                
            except Exception as e:
                logger.error(f"Error processing finding {finding.get('rule_id', 'unknown')}: {e}")
                # Create a fallback decision
                decision = self._create_fallback_decision(finding, str(e))
            decisions.append(decision)

        logger.info(f"Completed agentic processing. Generated {len(decisions)} decisions")
        return decisions
    
    def _process_single_finding(self, finding: Dict, 
                               auto_fix_threshold: float | None = None,
                               suppress_threshold: float | None = None) -> AgentDecision:
        """
        Process a single finding through the complete agentic pipeline
        """
        finding_id = f"{finding['rule_id']}:{finding['path']}:{finding['start_line']}"
        
        # Use the same policy for model calls, the audit record and the final action.
        try:
            thresholds = self.decision_engine.resolve_thresholds(
                finding["rule_id"], auto_fix_threshold, suppress_threshold
            )
        except ValueError:
            return self._create_fallback_decision(finding, "Invalid decision threshold")
        suppress_threshold = thresholds["suppress"]

        # Step 2: False Positive Analysis with Audit Trail
        fp_score, validation_details = self.fp_filter.analyze_finding(finding)
        if ("error" in validation_details or type(fp_score) not in (float, int)
                or not 0 <= fp_score <= 1):
            return self._create_fallback_decision(finding, "Finding analysis failed")
        logger.debug(f"False positive score for {finding_id}: {fp_score}")
        
        # Create audit record if suppression is likely
        has_source = bool((finding.get("code") or "").strip())
        if has_source and fp_score >= suppress_threshold:
            validation_details["suppression_threshold"] = suppress_threshold
            validation_details["confidence_score"] = fp_score
            validation_methods = []
            if validation_details.get('rule_based_analysis', {}).get('passed'):
                validation_methods.append(ValidationMethod.RULE_BASED)
            if validation_details.get('llm_analysis', {}).get('used'):
                validation_methods.append(ValidationMethod.LLM_ANALYSIS)
            if validation_details.get('test_file_detected'):
                validation_methods.append(ValidationMethod.PATTERN_MATCHING)
            if validation_details.get('context_analysis'):
                validation_methods.append(ValidationMethod.CONTEXT_ANALYSIS)
            
            audit_record = self.audit_trail.create_suppression_record(
                finding=finding,
                fp_score=fp_score,
                suppression_threshold=suppress_threshold,
                validation_methods=validation_methods,
                validation_details=validation_details,
                decision_made_by="system"
            )
            logger.info(f"Created suppression audit record: {audit_record.audit_id}")
        
        # Step 3: Generate Fix (if not likely false positive)
        fix_confidence = 0.0
        suggested_fix = None
        
        if not has_source or fp_score < suppress_threshold:
            # Generate fix using existing LLM recommender (same as old endpoints)
            try:
                fixes = generate_fixes([finding], tier=UserTier.FREE)  # Use FREE tier for demo
                if fixes and fixes[0].get("fix_type") != "error":
                    fix_data = fixes[0]
                    suggested_fix = fix_data.get('suggested_fix')
                    fix_confidence = fix_data.get('confidence_score', 0.0)
                    if not has_source or not suggested_fix or fix_data.get("fix_type") == "generic_fix":
                        # Examples without source context always need a reviewer.
                        fix_confidence = 0.0
                    
                    # Step 4: Validate the fix
                    if has_source and suggested_fix:
                        validation_result = self.fix_validator.validate_fix(
                            finding, suggested_fix
                        )
                        # Adjust confidence based on validation
                        if not validation_result.is_valid:
                            fix_confidence = 0.0
                            suggested_fix = None
                            logger.warning(f"Fix validation failed for {finding_id}: {validation_result.errors}")
            except Exception as e:
                logger.error(f"Error generating fix for {finding_id}: {e}")
                suggested_fix = None
                fix_confidence = 0.0
        
        # Step 5: Risk-aware decision making
        decision_data = {
            'fp_score': fp_score,
            'fix_confidence': fix_confidence,
            'severity': finding.get('severity', 'UNKNOWN'),
            'rule_id': finding['rule_id'],
            'file_path': finding['path'],
            'line_number': finding['start_line']
        }
        
        action, confidence, explanation = self.decision_engine.make_decision(
            decision_data, thresholds["auto_fix"], suppress_threshold
        )
        
        if not has_source:
            action, confidence = ActionType.MANUAL_REVIEW, 0.0
            explanation = "No source snippet. Review the finding in context."

        # Step 6: Create structured decision
        decision = AgentDecision(
            finding_id=finding_id,
            file_path=finding['path'],
            line_number=finding['start_line'],
            rule_id=finding['rule_id'],
            action=action,
            confidence=confidence,
            fp_likelihood=fp_score,
            fix_confidence=fix_confidence,
            original_code=finding.get('code', ''),
            suggested_fix=suggested_fix,
            explanation=explanation,
            metadata={
                'severity': finding.get('severity', 'UNKNOWN'),
                'thresholds': thresholds,
                'description': finding.get('description', ''),
                'cwe': finding.get('cwe', []),
                'owasp': finding.get('owasp', [])
            }
        )
        
        return decision
    
    def _create_fallback_decision(self, finding: Dict, error: str) -> AgentDecision:
        """Create a fallback decision when processing fails"""
        finding_id = f"{finding['rule_id']}:{finding['path']}:{finding['start_line']}"
        
        return AgentDecision(
            finding_id=finding_id,
            file_path=finding['path'],
            line_number=finding['start_line'],
            rule_id=finding['rule_id'],
            action=ActionType.MANUAL_REVIEW,
            confidence=0.0,
            fp_likelihood=0.5,  # Neutral
            fix_confidence=0.0,
            original_code=finding.get('code', ''),
            suggested_fix=None,
            explanation=f"Processing error: {error}. Manual review required.",
            metadata={'error': error, 'severity': finding.get('severity', 'UNKNOWN')}
        )
    
    def get_agent_stats(self) -> Dict:
        """Get statistics about agent performance and decisions"""
        return self.memory_store.get_statistics()
    
    def export_decisions(self, decisions: List[AgentDecision], format: str = 'json') -> str:
        """
        Export agent decisions in various formats
        
        Args:
            decisions: List of agent decisions
            format: Output format ('json', 'markdown', 'html')
            
        Returns:
            Formatted string representation
        """
        if format == 'json':
            return json.dumps([d.to_dict() for d in decisions], indent=2)
        elif format == 'markdown':
            return self._export_markdown(decisions)
        elif format == 'html':
            return self._export_html(decisions)
        else:
            raise ValueError(f"Unsupported format: {format}")
    
    def _export_markdown(self, decisions: List[AgentDecision]) -> str:
        """Export decisions as markdown report"""
        lines = ["# Semio Agentic Analysis Report\n"]
        
        # Summary
        action_counts = {}
        for d in decisions:
            action_counts[d.action.value] = action_counts.get(d.action.value, 0) + 1
        
        lines.append("## Summary\n")
        for action, count in action_counts.items():
            lines.append(f"- **{action.title()}**: {count} findings\n")
        
        # Detailed findings
        lines.append("\n## Detailed Findings\n")
        for decision in decisions:
            lines.append(f"### {decision.rule_id}\n")
            lines.append(f"- **File**: {decision.file_path}:{decision.line_number}\n")
            lines.append(f"- **Action**: {decision.action.value.title()}\n")
            lines.append(f"- **Severity**: {decision.metadata.get('severity', 'UNKNOWN')}\n")
            lines.append(f"- **Fix confidence**: {decision.fix_confidence:.2f}\n")
            lines.append(f"- **Decision score**: {decision.confidence:.2f}\n")
            lines.append(f"- **False-positive score**: {decision.fp_likelihood:.2f}\n")
            if decision.suggested_fix:
                lines.append(f"- **Suggested Fix**:\n```\n{decision.suggested_fix}\n```\n")
            lines.append(f"- **Explanation**: {decision.explanation}\n\n")
        
        return "\n".join(lines)
    
    def _export_html(self, decisions: List[AgentDecision]) -> str:
        """Export decisions as HTML report"""
        # This would generate a more sophisticated HTML report
        # For now, return a simple HTML structure
        html = """
        <html>
        <head>
            <title>Semio Agentic Analysis Report</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 20px; }
                .finding { border: 1px solid #ddd; margin: 10px 0; padding: 15px; }
                .action-suppress { background-color: #fff3cd; }
                .action-suggest { background-color: #d1ecf1; }
                .action-auto_fix { background-color: #d4edda; }
            </style>
        </head>
        <body>
            <h1>Semio Agentic Analysis Report</h1>
        """
        
        for decision in decisions:
            action_class = f"action-{decision.action.value}"
            html += f"""
            <div class="finding {action_class}">
                <h3>{escape(str(decision.rule_id))}</h3>
                <p><strong>File:</strong> {escape(str(decision.file_path))}:{escape(str(decision.line_number))}</p>
                <p><strong>Action:</strong> {decision.action.value.title()}</p>
                <p><strong>Severity:</strong> {escape(str(decision.metadata.get('severity', 'UNKNOWN')))}</p>
                <p><strong>False-positive score:</strong> {float(decision.fp_likelihood):.2f}</p>
                <p><strong>Fix confidence:</strong> {float(decision.fix_confidence):.2f}</p>
                <p><strong>Decision score:</strong> {float(decision.confidence):.2f}</p>
                <p><strong>Explanation:</strong> {escape(str(decision.explanation))}</p>
            </div>
            """
        
        html += "</body></html>"
        return html
