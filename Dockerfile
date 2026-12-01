FROM python:3.11-slim

WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DIOSINT_DATA_DIR=/app/data \
    DIOSINT_REPORTS_DIR=/app/reports \
    DIOSINT_LOGS_DIR=/app/logs

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libxml2 \
    libxslt1.1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN pip install --no-cache-dir --no-deps -e . && mkdir -p /app/data /app/reports /app/logs

EXPOSE 8080
VOLUME ["/app/data", "/app/reports", "/app/logs"]

CMD ["diosint-console"]
