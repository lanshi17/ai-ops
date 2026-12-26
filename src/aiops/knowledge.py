"""Compatibility shim for ``aiops.knowledge`` -> ``aiops.application.knowledge``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.application.knowledge", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.application.knowledge")
