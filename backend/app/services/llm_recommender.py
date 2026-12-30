import os
import json
import re
from .model_client import request_text
from .semgrep_parser import extract_context_for_fix
from ..models.user import UserTier
from .tier_service import TierService

SYSTEM_PROMPT = os.getenv(
    "SECURE_REVIEW_SYSTEM_PROMPT",
    "You are a security code expert specializing in automated vulnerability remediation. "
    "Your role is to: 1) Analyze: Identify the specific security vulnerability in the provided code "
    "2) Fix: Provide minimal code changes for review that address only the flagged issue "
    "3) Maintain: Preserve the original functionality and code structure "
    "4) Validate: Ensure fixes use real, secure libraries and follow best practices. "
    "IMPORTANT: Return ONLY valid JSON in the exact format specified. "
    "Do not include explanations outside the JSON structure. "
    "Keep fixes minimal and focused on the specific line that needs to be changed."
)


def _parse_json_response(raw: str) -> dict | None:
    """Strip markdown fences and parse JSON. Returns None on failure."""
    cleaned = raw.strip()
    cleaned = re.sub(r'^```json\s*', '', cleaned)
    cleaned = re.sub(r'\s*```$', '', cleaned)
    try:
        data = json.loads(cleaned)
        return data if isinstance(data, dict) else None
    except json.JSONDecodeError:
        return None


def _build_prompt(context: dict, has_code: bool, custom_prompt: str | None, tier: UserTier) -> str:
    if custom_prompt and TierService.can_use_custom_prompts(tier):
        return custom_prompt

    file_ext = context['file_path'].split('.')[-1] if '.' in context['file_path'] else 'text'

    if has_code:
        return f"""Vulnerability Analysis Request:

**Vulnerability Type:** {context['vulnerability_type']}
**File:** {context['file_path']}
**Line:** {context['line_number']}
**Severity:** {context['severity']}
**Vulnerable Code:**
```{file_ext}
{context['vulnerable_code']}
```
**Description:** {context['description']}

Requirements:
- Provide a minimal, line-by-line fix
- Use only real, secure libraries
- Maintain original functionality
- Focus only on the flagged vulnerability

Rate your confidence in this suggestion from 0 to 1. Return JSON only:
{{
    "suggested_fix": "exact line replacement code",
    "confidence_score": 0.0,
    "fix_type": "line_replacement",
    "explanation": "brief security explanation",
    "required_imports": ["import statement if needed"],
    "impact": "low|medium|high"
}}

Return ONLY the JSON object, no additional text."""
    else:
        return f"""Generic Security Fix Request:

**Vulnerability Type:** {context['vulnerability_type']}
**File:** {context['file_path']}
**Line:** {context['line_number']}
**Severity:** {context['severity']}
**Description:** {context['description']}

No code snippet is available. Provide a generic secure implementation pattern.

Rate your confidence in this suggestion from 0 to 1. Return JSON only:
{{
    "suggested_fix": "minimal secure code example",
    "confidence_score": 0.0,
    "fix_type": "generic_fix",
    "explanation": "brief security explanation",
    "required_imports": ["import statement if needed"],
    "impact": "low|medium|high"
}}

Return ONLY the JSON object, no additional text."""


def generate_fixes(findings, tier: UserTier = UserTier.FREE, user_api_key: str = None, custom_prompt: str = None):
    """Generate structured security fixes with confidence scores."""
    key = user_api_key if tier == UserTier.ENTERPRISE else None
    suggestions = []
    for finding in findings:
        context = extract_context_for_fix(finding)
        has_code = bool((finding.get("code") or "").strip())
        result = {
            "rule_id": finding["rule_id"],
            "file_path": finding["path"],
            "line_number": finding["start_line"],
            "original_code": finding.get("code"),
            "suggested_fix": "",
            "confidence_score": 0.0,
            "fix_type": "error",
            "explanation": "No usable suggestion. Review this finding manually.",
            "required_imports": [],
            "impact": "unknown",
        }
        try:
            prompt = _build_prompt(context, has_code, custom_prompt, tier)
            raw = request_text(SYSTEM_PROMPT, prompt, 1024, key)
            parsed = _parse_json_response(raw) if raw else None
            if parsed:
                fix = parsed.get("suggested_fix")
                confidence = parsed.get("confidence_score")
                if (isinstance(fix, str) and fix.strip()
                        and type(confidence) in (int, float) and 0 <= confidence <= 1):
                    # Scanner confidence describes the finding, not the proposed fix.
                    result.update(
                        suggested_fix=fix,
                        confidence_score=confidence,
                        fix_type="line_replacement" if has_code else "generic_fix",
                        explanation=parsed.get("explanation", ""),
                        required_imports=parsed.get("required_imports", []),
                        impact=parsed.get("impact", "unknown"),
                    )
        except Exception:
            # Provider exceptions may contain report content or credentials.
            result["explanation"] = "Model request failed. Review this finding manually."
        suggestions.append(result)
    return suggestions
