"""Compatibility shim for ``aiops.script_paths`` -> ``aiops.infrastructure.script_paths``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.script_paths", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.script_paths")
