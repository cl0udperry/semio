"""Standalone dashboard for the local demo or Hugging Face Spaces."""

import os

from backend.app.dashboard import create_dashboard


if __name__ == "__main__":
    host = "0.0.0.0" if os.getenv("SPACE_ID") else "127.0.0.1"
    create_dashboard().launch(server_name=host, server_port=7860, share=False, show_error=False)
