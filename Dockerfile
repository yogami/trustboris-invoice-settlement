FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TRUSTBORIS_DB_PATH=/tmp/veracity_ledger.db

WORKDIR /app

RUN pip install --no-cache-dir uv

COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project

COPY src ./src
COPY specs ./specs

EXPOSE 8000

CMD ["sh", "-c", "uv run --no-dev uvicorn src.api.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
