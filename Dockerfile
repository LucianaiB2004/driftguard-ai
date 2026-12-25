FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=7860

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY driftguard ./driftguard
COPY data ./data
COPY artifacts ./artifacts
COPY README.md LICENSE pyproject.toml ./

# Non-root execution for hardened hosting (compatible with HF Spaces UID 1000, Render, Railway, Fly.io)
RUN useradd -m -u 1000 appuser && chown -R appuser:appuser /app
USER appuser

EXPOSE 7860
CMD ["sh", "-c", "uvicorn driftguard.api:app --host 0.0.0.0 --port ${PORT:-7860}"]
