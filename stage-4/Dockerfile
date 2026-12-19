# Build stage
FROM python:3.11-slim AS builder

WORKDIR /app

COPY pyproject.toml ./
COPY README.md ./
COPY src/ ./src/

RUN pip install --no-cache-dir .

# Test stage, separate from the runtime image.
FROM builder AS test
COPY tests/ ./tests/
RUN pip install --no-cache-dir pytest==8.3.3 pytest-asyncio==0.23.7 httpx==0.27.2
RUN set -eu; \
    python -m exposure.main & server_pid=$!; \
    trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true' EXIT; \
    healthy=0; \
    for attempt in $(seq 1 30); do \
        if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=1)" >/dev/null 2>&1; then healthy=1; break; fi; \
        sleep 1; \
    done; \
    test "$healthy" -eq 1; \
    python -m pytest -q tests

# Runtime stage
FROM python:3.11-slim AS runtime

WORKDIR /app

# Create non-root user and persistent data directory
RUN useradd --create-home --shell /bin/bash appuser && \
    mkdir -p /app/data && \
    chown -R appuser:appuser /app

# Copy installed packages and source from builder
COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin
COPY pyproject.toml ./
COPY src/ ./src/

RUN chown -R appuser:appuser /app

ENV PYTHONPATH=/app/src \
    EXPOSURE_DATA_DIR=/app/data \
    PYTHONUNBUFFERED=1

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=5s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://localhost:{os.environ.get(\"PORT\", \"8080\")}/health')" || exit 1

CMD ["python", "-m", "exposure.main"]
