FROM python:3.11-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

# System dependencies for python-magic, libpq, yara, build tools
RUN sed -i 's|http://|https://|g' /etc/apt/sources.list.d/*.sources 2>/dev/null || true \
    && apt-get update \
    && apt-get install -y --no-install-recommends libmagic1 gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user and prepare upload isolation directory
RUN useradd -u 1000 -m -s /bin/bash appuser \
    && mkdir -p /tmp/hind_uploads \
    && chown -R appuser:appuser /tmp/hind_uploads /app

COPY pyproject.toml .

RUN pip install --no-cache-dir -e ".[dev,analysis]"

COPY . .

RUN chown -R appuser:appuser /app

USER appuser

EXPOSE 8000
