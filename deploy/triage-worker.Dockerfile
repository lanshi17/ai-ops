# Host-side auto-triage worker image.
# Bundles Node (needed by the dsh-pi SDK runtime) with the Python worker.
FROM node:24-bookworm-slim AS node-runtime

FROM python:3.12-slim

COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node

WORKDIR /app

COPY pyproject.toml README.md ./
COPY src ./src

RUN pip install --no-cache-dir '.[triage]'

ENV PYTHONUNBUFFERED=1

CMD ["python", "-m", "aiops.workers.triage_worker"]
