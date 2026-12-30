---
title: Semio - Unified Security Findings Layer
emoji: 🔒
colorFrom: blue
colorTo: purple
sdk: gradio
sdk_version: 4.7.1
app_file: app.py
pinned: false
license: mit
short_description: Unified security findings layer for CI/CD pipelines
---

# Semio — Unified Security Findings Layer

Semio brings findings from Semgrep, Bandit, Trivy and OWASP Dependency-Check into one format. Teams can review suggested fixes, see which findings need a closer look and track changes in severity across scans.

## How it works

1. **Import findings.** The [scan API](backend/app/routes/scan.py) detects the scanner from its JSON output and converts each finding to a common format.
2. **Suggest fixes.** When a finding includes source code, Semio asks Claude for a targeted change. With metadata alone, it asks for a safe implementation example.
3. **Triage findings.** The [decision engine](backend/app/services/decision_engine.py) weighs severity, the likelihood of a false positive and confidence in the suggested fix. It assigns `AUTO_FIX`, `SUGGEST`, `MANUAL_REVIEW` or `SUPPRESS`.
4. **Track changes.** Compare finding counts and severity across scans of the same project.

## Self-hosting and data sharing

You can host the dashboard and backend on your own infrastructure. **Even when self-hosted, Semio sends data to the Anthropic API when it calls Claude.**

- The dashboard sends the uploaded scan report to the configured Semio API.
- For [fix suggestions](backend/app/services/llm_recommender.py) or [false-positive analysis](backend/app/services/false_positive_filter.py), Semio can include file paths, line numbers, rule IDs, severity, descriptions and source code snippets in the prompt.
- The [Semgrep parser](backend/app/services/semgrep_parser.py) can also read code from a local source file when it is available to the backend.

Before using private code, check that your organisation permits sharing these details with Anthropic. Use the sample data to try the dashboard without uploading a private scan.

## Usage

- **Dashboard** — Click **Load Sample Data** or upload a Semgrep JSON report, then click **Analyze Vulnerabilities** to review the results.
- **API** — Submit a JSON report from any of the four scanners to the authenticated `POST /api/scan` endpoint.

## 🔧 CLI Integration

To analyse a Semgrep report in a CI/CD pipeline, run the following commands.

```bash
# Install sem.io CLI
pip install semio-cli

# Run analysis in your pipeline
semio analyze --input semgrep-results.json --output analysis-report.json
```

## 🔗 Links

- **LinkedIn**: [Connect for a demo](https://www.linkedin.com/in/jordan-leong-69b57495/)
- **GitHub**: [Source Code](https://github.com/cl0udperry/semio)
- **GitLab**: [CI/CD Integration](https://gitlab.com/cl0udperrycicd/semio-demo-gitlab)

## 📄 License

MIT License - see LICENSE file for details.