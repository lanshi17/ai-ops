"""ASGI entry point for uvicorn: ``aiops.main:app``."""

from __future__ import annotations

from .api import create_app

app = create_app()


def run() -> None:
    import uvicorn

    uvicorn.run("aiops.main:app", host="127.0.0.1", port=8080, reload=False)


if __name__ == "__main__":
    run()

