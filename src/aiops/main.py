"""Compatibility shim for ``aiops.main`` -> ``aiops.interfaces.http.main``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.interfaces.http.main", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.interfaces.http.main")
