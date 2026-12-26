"""Compatibility shim for ``aiops.secret_scan`` -> ``aiops.infrastructure.secret_scan``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.secret_scan", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.secret_scan")
