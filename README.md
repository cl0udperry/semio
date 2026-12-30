---
title: Semio
emoji: 🔒
colorFrom: blue
colorTo: purple
sdk: docker
app_port: 7860
pinned: false
license: mit
short_description: Review findings from four security scanners
---

# Semio

Semio is a Python prototype for reviewing findings from Semgrep, Bandit, Trivy and OWASP Dependency-Check. It reads their JSON reports, puts each finding into a common format and can ask a language model for a suggested fix.

I wanted to keep two questions separate. How likely is the scanner to be right? And how much evidence do we have for the proposed change? A scanner can be very confident about an issue while providing too little code to write a useful patch.

## Try the sample

Use Python 3.11 or 3.12. In Bash on macOS or Linux, run these commands.

```bash
git clone https://github.com/cl0udperry/semio.git
cd semio/backend
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open [the dashboard](http://127.0.0.1:8000/dashboard/) and select **Load Sample Data**. You should see two errors and one warning. The sample parses three synthetic findings locally and makes no model calls. It works without a scanner account or API key.

The dashboard uses FastAPI and Jinja. It accepts Semgrep JSON. The [API](http://127.0.0.1:8000/docs) accepts all four formats. Keep the demo on localhost and use sample data. The dashboard has a public review endpoint.

## How review works

- [Scanner parsers](backend/app/services/scanner_parsers.py) map each report to common fields such as rule, file, line, severity and source snippet. Semio treats the path as a label. It never opens a server file to fill in missing code.
- [Suggestions](backend/app/services/llm_recommender.py) use the snippet when one is available. A finding with only metadata gets an example for a reviewer to adapt.
- [Triage](backend/app/services/agentic_core.py) combines false-positive checks with [decision rules](backend/app/services/decision_engine.py). Missing source goes to manual review. If a model request fails, the error cannot become a fix. The sample includes two similar findings with no source. Both go to a reviewer, even though one filename looks like test code.

## Reading a decision

Consider a finding with a false-positive score of 0.02 and a suggested fix with confidence 0.95. The decision score is `(1 - 0.02) × 0.95 = 0.931`. Severity helps a reviewer prioritise the finding. It does not change this calculation.

| Evidence | Policy | Recommendation |
| --- | --- | --- |
| Source available, suggestion passes static checks | Default auto-fix threshold of 0.90 | `auto_fix` (simulated) |
| Same finding and suggestion | Rule requires 0.97 | `suggest` for review |
| No source snippet | Any threshold | `manual_review` |

The API reports `severity`, `fp_likelihood`, `fix_confidence` and `decision_score` separately. The older `confidence` field has the same value as `decision_score`. These are heuristics. A score of 0.931 does **not** establish a 93.1% patch success rate.

Explicit query parameters (`auto_fix_threshold`, `suppress_threshold`) override the corresponding rule settings for one request. Otherwise the rule overrides the defaults. The response echoes the requested overrides, with `null` for omitted values. Each scored finding includes its effective settings in `metadata.thresholds`.

By default, a false-positive score of at least 0.80 recommends suppression and skips fix generation. Auto-fix also requires a false-positive score below 0.30 and fix confidence of at least 0.80. A decision score of at least 0.60 can qualify for a suggestion. Unusable inputs and missing source go to a reviewer.

## API paths

Register and sign in through the local API for the authenticated routes. Each step below is a separate request.

| Route | Purpose |
| --- | --- |
| `POST /api/scan` | Parse a report and return suggestion results. |
| `POST /api/agentic/analyze-json` | Return a proposed action and explanation for each finding. |
| `POST /api/projects/{project_id}/scans` | Record a scan with normalised findings and a list of decisions in matching order. Pass an empty list if there are no decisions. |
| `GET /api/projects/{project_id}/trends` | Compare severity and action counts across saved scans. |

The actions are recommendations. `/api/apply-fixes` simulates the approval flow. It does not change files, run a project's tests or open pull requests.

## Account and CLI keys

Registration returns a new Semio API key once. Save it in your secret manager. The backend stores its digest. Use your login token for the authenticated routes above and an account key in the `Authorization: Bearer` header for the CLI routes. The CLI reads `SEMIO_API_KEY` from the environment.

If you previously used a plaintext account key, sign in and use `POST /auth/regenerate-api-key` to issue a replacement. The old query parameter is no longer accepted. Separately managed keys in the `api_keys` table have their own expiry and revocation settings. Account key rotation does not revoke those keys or change historical database copies.

## Optional model configuration

Both review steps use the same [model client](backend/app/services/model_client.py). Configure one of the following before starting the server.

- Set `ANTHROPIC_API_KEY` for the original integration. Set `SEMIO_MODEL` to override its default model.
- For a Chat Completions-compatible service, set `SEMIO_CHAT_URL` to its full endpoint and `SEMIO_MODEL` to a model it serves. Use `SEMIO_CHAT_API_KEY` if it needs a bearer token. This path uses its own credentials and takes precedence over the original integration.

The endpoint must support the request and response format described in [configuration](backend/ENVIRONMENT_VARIABLES.md). Model quality and compatibility vary.

**Data handling.** Uploaded reports go to the Semio backend. When a model is configured, finding details, paths, messages and source snippets may be sent to that provider, even if Semio runs locally. The backend can retain findings, decisions and audit records on disk. Only use reports you have permission to share and store.

## Tests

From the activated environment in `backend/`, run the following.

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

The tests use sample reports and simulated model responses. They check the review logic without measuring a live model's accuracy.


The suggestion validator checks Python syntax with the standard library and JavaScript and TypeScript syntax with Tree-sitter. It does not execute generated code or run the target project's type checker or tests.
