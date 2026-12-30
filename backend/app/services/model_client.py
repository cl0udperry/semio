"""One text request shared by fix suggestions and false-positive review."""

import os
from functools import lru_cache

import httpx
from anthropic import Anthropic
from dotenv import load_dotenv

load_dotenv()


@lru_cache(maxsize=1)
def _default_client():
    return Anthropic()


def request_text(system: str, prompt: str, max_tokens: int, user_api_key: str | None = None) -> str | None:
    """Use the configured endpoint only. Never send a provider's key to another service."""
    endpoint = os.getenv("SEMIO_CHAT_URL", "").strip()
    model = os.getenv("SEMIO_MODEL", "").strip()
    user_message = {"role": "user", "content": prompt}
    if endpoint:
        if not model or user_api_key:
            return None
        key = os.getenv("SEMIO_CHAT_API_KEY")
        response = httpx.post(
            endpoint,
            headers={"Authorization": f"Bearer {key}"} if key else {},
            json={
                "model": model,
                "messages": [{"role": "system", "content": system}, user_message],
                "max_tokens": max_tokens,
            },
            timeout=60,
        )
        response.raise_for_status()
        return response.json()["choices"][0]["message"]["content"]

    if not (user_api_key or os.getenv("ANTHROPIC_API_KEY")):
        return None
    client = Anthropic(api_key=user_api_key) if user_api_key else _default_client()
    result = client.messages.create(
        model=model or "claude-haiku-4-5-20251001",
        max_tokens=max_tokens,
        system=system,
        messages=[user_message],
    )
    return next((part.text for part in result.content if part.type == "text"), None)
