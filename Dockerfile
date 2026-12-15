FROM python:3.15-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system --gid 10001 spm \
 && useradd --system --uid 10001 --gid spm --home-dir /home/spm --create-home --shell /usr/sbin/nologin spm \
 && mkdir -p /data/demo \
 && chown -R spm:spm /data \
 && chmod 700 /data /data/demo

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . && rm -rf /app/build

ENV HOME=/home/spm \
    SPM_VAULT=/data/vault.json \
    SPM_DEMO_DIR=/data/demo \
    SPM_HOST=0.0.0.0 \
    SPM_PORT=8000 \
    SPM_CLIENT_IP_HEADER=CF-Connecting-IP


FROM base AS test
RUN pip install "pytest>=8.0" "httpx>=0.27"
COPY tests ./tests
RUN chown -R spm:spm /app
USER spm
CMD ["python", "-m", "pytest", "-p", "no:cacheprovider", "tests"]


FROM base AS runtime
USER spm
VOLUME ["/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=4).status == 200 else 1)"]
CMD ["uvicorn", "spm.web:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
