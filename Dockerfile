FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATABASE_PATH=/data/jit-access.db \
    POLICY_FILE=/app/policy.toml

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY jit_access ./jit_access
RUN pip install --no-cache-dir .

# Run as a non-root user; the SQLite database lives on the /data volume
RUN useradd --create-home --uid 10001 app && mkdir /data && chown app /data
USER 10001
VOLUME ["/data"]

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health')"
CMD ["jit-access", "serve", "--host", "0.0.0.0", "--port", "8000"]
