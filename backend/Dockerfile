FROM python:3.11-slim

WORKDIR /app

# System deps for python-magic, pefile, yara
RUN sed -i 's|http://|https://|g' /etc/apt/sources.list.d/*.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends libmagic1 gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml .

RUN pip install --no-cache-dir -e ".[dev]"

COPY . .

EXPOSE 8000
