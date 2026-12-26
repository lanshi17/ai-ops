"""Compatibility shim for ``aiops.host_catalog`` -> ``aiops.infrastructure.host_catalog``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.host_catalog", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.host_catalog")
