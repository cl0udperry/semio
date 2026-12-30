"""Standalone dashboard. Set SEMIO_API_URL to use a separate Semio backend."""

import os

import uvicorn

from backend.app.dashboard import create_dashboard


if __name__ == "__main__":
    host = "0.0.0.0" if os.getenv("SPACE_ID") else "127.0.0.1"
    uvicorn.run(create_dashboard(), host=host, port=7860)
