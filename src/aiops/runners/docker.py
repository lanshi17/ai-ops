"""Compatibility shim for ``aiops.runners.docker`` -> ``aiops.infrastructure.execution.runners.docker``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.execution.runners.docker", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.execution.runners.docker")
