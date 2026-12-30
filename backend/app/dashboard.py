"""Semio's Semgrep review dashboard and local sample preview."""

import json
import os
from collections import Counter
from pathlib import Path
from typing import Any, Dict

import requests
from fastapi import FastAPI, UploadFile
from fastapi.responses import HTMLResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

templates = Environment(
    loader=FileSystemLoader(Path(__file__).parent / "templates"),
    autoescape=select_autoescape(("html", "html.j2")),
)

DEFAULT_API_URL = "http://127.0.0.1:8000"
PREVIEW_LIMIT = 5


def get_api_url() -> str:
    """Use an explicitly configured backend or the local API."""
    return (os.getenv("SEMIO_API_URL", "").strip() or DEFAULT_API_URL).rstrip("/")


def analyze_semgrep_file(file) -> Dict[str, Any]:
    """Send a selected Semgrep report to the configured Semio backend."""
    if not file:
        return {"error": "Choose a Semgrep JSON file first."}
    try:
        if isinstance(file, (str, os.PathLike)):
            with Path(file).open(encoding="utf-8") as report:
                payload = json.load(report)
        else:
            payload = json.load(file)
    except (OSError, TypeError, ValueError, RecursionError):
        return {"error": "Could not read the report. Choose a UTF-8 JSON file."}
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        return {"error": "Expected a Semgrep JSON report with a results array."}

    try:
        response = requests.post(
            f"{get_api_url()}/api/review-public",
            json=payload,
            headers={"X-Semio-UI": "semio-dashboard", "User-Agent": "Semio-Dashboard/1.0"},
            timeout=300,
            allow_redirects=False,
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


def format_results(data: Dict[str, Any], *, sample: bool = False) -> str:
    """Render findings and successful suggestions as escaped text."""
    findings = data.get("findings", [])
    fixes = data.get("fixes", [])
    suggestions = [
        fix for fix in fixes
        if fix.get("fix_type") != "error"
        and isinstance(fix.get("suggested_fix"), str)
        and fix["suggested_fix"].strip()
    ]
    return templates.get_template("dashboard.html.j2").render(
        reviewed=True, sample=sample, error=data.get("error"),
        findings=findings, severity=Counter(str(f.get("severity", "UNKNOWN")) for f in findings),
        suggestions=suggestions, unavailable=len(fixes) - len(suggestions),
        errors=len(data.get("errors") or []), limit=PREVIEW_LIMIT,
    )


def load_sample_data() -> str:
    """Parse the built-in example without calling a backend or model."""
    if __package__:
        from .services.semgrep_parser import parse_semgrep_json
    else:
        from services.semgrep_parser import parse_semgrep_json

    findings = parse_semgrep_json(create_sample_data(), include_code_context=False)
    return format_results({"findings": findings}, sample=True)


def analyze_file(file) -> str:
    return format_results(analyze_semgrep_file(file))


def create_dashboard() -> FastAPI:
    """The same interface runs standalone or mounted under /dashboard/."""
    ui = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @ui.middleware("http")
    async def private_results(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'"
        )
        return response

    @ui.get("/", response_class=HTMLResponse)
    def home():
        return templates.get_template("dashboard.html.j2").render(reviewed=False)

    @ui.post("/sample", response_class=HTMLResponse)
    def sample():
        return load_sample_data()

    @ui.post("/review", response_class=HTMLResponse)
    def review(report: UploadFile):
        return analyze_file(report.file)

    return ui


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        create_dashboard(),
        host=os.getenv("SEMIO_DASHBOARD_HOST", "127.0.0.1"),
        port=int(os.getenv("SEMIO_DASHBOARD_PORT", "7860")),
    )
