"""Semio's Semgrep review dashboard and local sample preview."""

import json
import os
from collections import Counter
from html import escape
from pathlib import Path
from typing import Any, Dict

import requests

DEFAULT_API_URL = "http://127.0.0.1:8000"
PREVIEW_LIMIT = 5


def get_api_url() -> str:
    """Use an explicitly configured backend or the local API."""
    return (os.getenv("SEMIO_API_URL", "").strip() or DEFAULT_API_URL).rstrip("/")


def analyze_semgrep_file(file) -> Dict[str, Any]:
    """Send a selected Semgrep report to the configured Semio backend."""
    if isinstance(file, list):
        file = file[0] if file else None
    if not file:
        return {"error": "Choose a Semgrep JSON file first."}

    if not isinstance(file, (str, os.PathLike)):
        file = getattr(getattr(file, "file", file), "name", None)
        if not file:
            return {"error": "Choose a Semgrep JSON file first."}
    try:
        with Path(file).open(encoding="utf-8") as report:
            payload = json.load(report)
    except (OSError, ValueError):
        return {"error": "Could not read the report. Choose a UTF-8 JSON file."}
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        return {"error": "Expected a Semgrep JSON report with a results array."}

    try:
        response = requests.post(
            f"{get_api_url()}/api/review-public",
            json=payload,
            headers={"X-Semio-UI": "gradio-dashboard", "User-Agent": "Semio-Gradio-Dashboard/1.0"},
            timeout=300,
        )
        if response.status_code == 429:
            return {"error": "Rate limit reached. Try again later."}
        if response.status_code != 200:
            return {"error": f"Semio could not process the report (HTTP {response.status_code})."}
        result = response.json()
    except ValueError:
        return {"error": "The Semio API returned an invalid response."}
    except requests.RequestException:
        return {"error": "Could not reach the Semio API. Check the backend and SEMIO_API_URL."}

    if not isinstance(result, dict) or "error" in result or not isinstance(result.get("findings"), list):
        return {"error": "The Semio API did not return a review."}
    if not isinstance(result.get("fixes", []), list):
        return {"error": "The Semio API returned an invalid response."}
    return result


def generate_report(data: Dict[str, Any], format_type: str) -> str:
    """Generate a report without logging report contents or backend errors."""
    from app.services.report_generator import ReportGenerator

    if "error" in data:
        return "No review available for this report."
    return ReportGenerator().generate_report(data, format_type)


def create_sample_data() -> Dict[str, Any]:
    """Three synthetic findings for trying the parser offline."""
    return {
        "results": [
            {
                "check_id": "demo.command-review",
                "path": "demo_code/user_controller.py",
                "start": {"line": 15},
                "extra": {"severity": "ERROR", "message": "Review the arguments passed to the shell."},
            },
            {
                "check_id": "demo.query-review",
                "path": "demo_code/test_mock_database.py",
                "start": {"line": 23},
                "extra": {"severity": "WARNING", "message": "Check whether this test query uses real data."},
            },
            {
                "check_id": "demo.query-review",
                "path": "demo_code/user_repository.py",
                "start": {"line": 37},
                "extra": {"severity": "ERROR", "message": "Check that the database query uses parameters."},
            },
        ]
    }


def _text(value) -> str:
    """Display scanner and model text literally inside the results panel."""
    return "<pre>" + escape(str(value)) + "</pre>"


def format_results(data: Dict[str, Any]) -> str:
    """Summarise the returned findings and separate suggestions from failures."""
    if "error" in data:
        return f"**Review unavailable** · {data['error']}"

    findings = data.get("findings", [])
    fixes = data.get("fixes", [])
    suggestions = [
        fix for fix in fixes
        if fix.get("fix_type") != "error"
        and isinstance(fix.get("suggested_fix"), str)
        and fix["suggested_fix"].strip()
    ]
    severity = Counter(finding.get("severity", "UNKNOWN") for finding in findings)
    lines = [
        f"### Findings ({len(findings)})",
        " · ".join(f"{escape(str(level))} {count}" for level, count in severity.items()),
    ]
    if not findings:
        lines.append("The report contains no findings.")
    for finding in findings[:PREVIEW_LIMIT]:
        lines.append(_text(
            f"{finding.get('severity', 'UNKNOWN')}  {finding.get('rule_id', '')}\n"
            f"{finding.get('path', '')}:{finding.get('start_line', '')}\n"
            f"{finding.get('message', '')}"
        ))
    if len(findings) > PREVIEW_LIMIT:
        lines.append(f"Showing the first {PREVIEW_LIMIT} findings.")

    lines.append(f"### Suggested changes ({len(suggestions)})")
    failed = len(fixes) - len(suggestions)
    if failed:
        lines.append(f"Suggestions unavailable ({failed}). Check the backend model configuration.")
    if data.get("errors"):
        lines.append(f"Review errors reported by the backend: {len(data['errors'])}.")
    if suggestions:
        lines.append("Review and test each suggestion before applying it. The dashboard does not edit files.")
    for fix in suggestions[:PREVIEW_LIMIT]:
        lines.append(_text(
            f"{fix.get('file_path', '')}:{fix.get('line_number', '')}  {fix.get('rule_id', '')}\n"
            f"{fix['suggested_fix']}"
        ))
        if fix.get("explanation"):
            lines.append(_text(fix["explanation"]))
    if len(suggestions) > PREVIEW_LIMIT:
        lines.append(f"Showing the first {PREVIEW_LIMIT} suggestions.")

    return "\n\n".join(lines)


def load_sample_data() -> str:
    """Parse the built-in example without calling a backend or model."""
    if __package__:
        from .services.semgrep_parser import parse_semgrep_json
    else:  # Standalone launch via python app/dashboard.py.
        from services.semgrep_parser import parse_semgrep_json

    findings = parse_semgrep_json(create_sample_data(), include_code_context=False)
    return (
        "### Sample preview\n\n"
        "These synthetic findings were parsed on the dashboard host. No report was sent to the API or model provider.\n\n"
        + format_results({"findings": findings})
    )


def analyze_file(file) -> str:
    return format_results(analyze_semgrep_file(file))


def create_dashboard():
    """Create the Gradio dashboard interface."""

    import gradio as gr

    with gr.Blocks(
        title="Semio | Semgrep review",
        analytics_enabled=False,
        theme=gr.themes.Soft(),
        css="""
        .gradio-container {
            max-width: 1400px !important;
            background: #f8fafc;
            padding: 2rem;
        }
        .hero-section {
            background: linear-gradient(135deg, #1a202c 0%, #2d3748 100%);
            color: white;
            padding: 3rem 2rem;
            border-radius: 16px;
            margin-bottom: 2rem;
            text-align: center;
            box-shadow: 0 15px 40px rgba(0,0,0,0.2);
            border: 1px solid #4a5568;
        }
        .hero-title {
            font-size: 3rem;
            font-weight: 900;
            margin-bottom: 1.5rem;
            color: #ffffff;
            text-shadow: 0 2px 4px rgba(0,0,0,0.3);
            letter-spacing: -0.02em;
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
        }
        .hero-subtitle {
            font-size: 1.4rem;
            margin-bottom: 0;
            color: #e2e8f0;
            line-height: 1.7;
            font-weight: 500;
            text-shadow: 0 1px 2px rgba(0,0,0,0.2);
        }
        .upload-container {
            background: #f8fafc !important;
            padding: 2.5rem !important;
            border-radius: 16px !important;
            border: 3px dashed #cbd5e0 !important;
            transition: all 0.3s ease !important;
            margin: 1rem 0 !important;
            box-shadow: 0 4px 15px rgba(0,0,0,0.08) !important;
            display: block !important;
            width: 100% !important;
        }
        .upload-container:hover {
            border-color: #667eea !important;
            background: #f1f5f9 !important;
            box-shadow: 0 8px 25px rgba(0,0,0,0.12) !important;
        }
        .upload-container > * {
            margin-bottom: 1rem !important;
        }
        .upload-container > *:last-child {
            margin-bottom: 0 !important;
        }
        .action-button {
            background: linear-gradient(135deg, #1a202c 0%, #2d3748 100%);
            border: none;
            color: white;
            font-weight: 800;
            padding: 1rem 2rem;
            border-radius: 12px;
            transition: all 0.3s ease;
            font-size: 1.1rem;
            letter-spacing: 0.01em;
            text-transform: uppercase;
            box-shadow: 0 4px 15px rgba(26, 32, 44, 0.3);
        }
        .action-button:hover {
            transform: translateY(-3px);
            box-shadow: 0 12px 30px rgba(26, 32, 44,0.4);
            background: linear-gradient(135deg, #2d3748 0%, #4a5568 100%);
        }
        .secondary-button {
            background: #4a5568;
            border: none;
            color: white;
            font-weight: 700;
            padding: 0.75rem 1.5rem;
            border-radius: 10px;
            transition: all 0.3s ease;
            font-size: 1rem;
            letter-spacing: 0.01em;
        }
        .secondary-button:hover {
            background: #2d3748;
            transform: translateY(-2px);
            box-shadow: 0 8px 20px rgba(74, 85, 104, 0.3);
        }
        .gradio-row {
            background: white;
            padding: 2rem;
            border-radius: 16px;
            box-shadow: 0 4px 20px rgba(0,0,0,0.08);
            margin: 1rem 0;
            border: 1px solid #e2e8f0;
        }
        """
    ) as dashboard:

        gr.HTML("""
        <div class="hero-section">
            <div class="hero-title">Semio</div>
            <div class="hero-subtitle">
                Preview a sample report or review Semgrep findings with the Semio API.
            </div>
        </div>
        """)

        with gr.Row():
            with gr.Column(scale=1):
                sample_btn = gr.Button("Load Sample Data", elem_classes=["secondary-button"])
                gr.Markdown("Try the sample without sending a report or using an API key.")

                with gr.Group(elem_classes=["upload-container"]):
                    gr.Markdown(
                        "**Before uploading** — Use a report you have permission to share. "
                        "Analyzing it sends the full report to the configured Semio API. "
                        "Even when self-hosted, the backend can send file paths, finding details "
                        "and source snippets to the configured model provider for suggestions."
                    )
                    file_input = gr.File(
                        label="Upload Semgrep JSON File",
                        file_types=[".json"],
                        file_count="single",
                    )
                    analyze_btn = gr.Button("Analyze Vulnerabilities", elem_classes=["action-button"], size="lg")
            with gr.Column(scale=2):
                results_output = gr.Markdown(
                    value="Select **Load Sample Data** to preview an example or upload a Semgrep JSON report."
                )

        sample_btn.click(load_sample_data, outputs=results_output)
        analyze_btn.click(analyze_file, inputs=file_input, outputs=results_output)

    return dashboard


if __name__ == "__main__":
    create_dashboard().launch(
        server_name=os.getenv("SEMIO_DASHBOARD_HOST", "127.0.0.1"),
        server_port=int(os.getenv("SEMIO_DASHBOARD_PORT", "7860")),
        share=False,
        show_error=False,
    )
