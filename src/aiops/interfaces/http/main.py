"""ASGI entry point for uvicorn: ``aiops.interfaces.http.main:app``."""

from __future__ import annotations

from aiops.interfaces.http.api import create_app
from aiops.infrastructure.config import resolve_bind_host, resolve_bind_port

app = create_app()


def run() -> None:
    import uvicorn

    uvicorn.run(
        "aiops.interfaces.http.main:app",
        host=resolve_bind_host(),
        port=resolve_bind_port(),
        reload=False,
    )


if __name__ == "__main__":
    run()
