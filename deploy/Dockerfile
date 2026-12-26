FROM node:24-bookworm-slim AS node-runtime

FROM python:3.12-slim

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    AIOPS_REPOSITORY_ROOT=/app

WORKDIR /app

RUN groupadd --system aiops \
    && useradd --system --gid aiops --home-dir /app --shell /usr/sbin/nologin aiops

COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir '.[triage]'
# Keep a copy-based venv outside commonly bind-mounted host roots (/usr/local,
# /opt, /srv, /home): host script mounts may shadow those image paths.
RUN python -m venv --copies --system-site-packages /app/.venv
ENV PATH="/app/.venv/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin"

COPY migrations ./migrations
COPY dashboard ./dashboard
COPY deploy/entrypoint.sh /app/deploy/entrypoint.sh
COPY deploy/agent/entrypoint.sh /app/deploy/agent/entrypoint.sh
RUN chmod +x /app/deploy/entrypoint.sh /app/deploy/agent/entrypoint.sh \
    && mkdir -p /app/data \
    && chown -R aiops:aiops /app

USER aiops
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port=os.environ.get('PORT','8080'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=2)"

ENTRYPOINT ["/app/deploy/entrypoint.sh"]
CMD ["/app/deploy/entrypoint.sh"]
