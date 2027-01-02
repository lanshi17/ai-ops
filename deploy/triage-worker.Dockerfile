# Host-side auto-triage worker image.
# Bundles Node (needed by the dsh-pi SDK runtime) with the Python worker.
FROM node:24-bookworm-slim AS node-runtime

FROM python:3.12-slim

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/var/lib/aiops

WORKDIR /app

RUN groupadd --gid 1000 aiops \
    && useradd --uid 1000 --gid 1000 --home-dir /var/lib/aiops --shell /usr/sbin/nologin aiops \
    && mkdir -p /var/lib/aiops \
    && chown -R aiops:aiops /var/lib/aiops

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir '.[triage]'

RUN chown -R aiops:aiops /app

USER aiops
CMD ["python", "-m", "aiops.workers.triage_worker"]
