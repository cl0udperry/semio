# Local configuration

Start with the [sample walkthrough](../README.md#try-the-sample). Export variables in your shell or use an untracked `backend/.env` file. Restart the server after changes.

| Setting | Use |
| --- | --- |
| `SECRET_KEY` | Signing secret for local sessions. Generate a fresh value using the README command and keep it private. |
| `USE_SQLITE` | Defaults to true and creates `semio.db` in the working directory. |
| `DATABASE_URL` | SQLAlchemy PostgreSQL URL when `USE_SQLITE=False`. This changes the main application database only. |
| `SEMIO_API_URL` | Base URL for the dashboard to reach Semio. Defaults to `http://127.0.0.1:8000`. |
| `DEBUG` | Leave false. Debug mode writes uploaded reports to the local data directory. |

The triage service also writes `semio_memory.db` and can create `suppression_audit.json` on the backend host. Treat these files as sensitive. Use a disposable directory for experiments.

## Dashboard and CLI

The integrated dashboard runs at `/dashboard/`. To serve just the interface on port 7860, run `python app.py` from the repository root. The standalone interface can preview the sample without the API. Set `SEMIO_API_URL` to your trusted backend for uploads.

The CLI uses `SEMIO_API_KEY` for authentication. Use a secret manager and HTTPS for any remote API. Keep Semio account keys separate from model provider keys.

## Model settings

Leave all model credentials and endpoints unset to use the local sample. The original integration uses `ANTHROPIC_API_KEY` and an optional `SEMIO_MODEL` override.

To use a Chat Completions-compatible endpoint, set both variables below. Replace the example values with your own.

```sh
export SEMIO_CHAT_URL="http://127.0.0.1:8080/v1/chat/completions"
export SEMIO_MODEL="your-model-id"
```

For an authenticated service, supply its token as `SEMIO_CHAT_API_KEY`. Use HTTPS for remote services. This adapter sends system and user messages, a model ID and `max_tokens`. It expects non-streaming text in `choices[0].message.content`. The model must follow a JSON prompt. Setting a chat URL disables fallback to the original provider, including for failed calls.

Only point Semio at services authorised to receive report contents. The browser sends uploaded JSON to the backend. The model request may include source snippets and scanner metadata.
