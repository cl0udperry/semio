# Hugging Face Spaces serves the standalone dashboard on port 7860.
FROM python:3.12-slim
WORKDIR /app
COPY backend/requirements.txt ./backend/
RUN python -m pip install --no-cache-dir -r backend/requirements.txt
COPY backend/app/ ./backend/app/
COPY app.py .
USER 1000
EXPOSE 7860
CMD ["python", "-m", "uvicorn", "app:create_dashboard", "--factory", "--host", "0.0.0.0", "--port", "7860"]
