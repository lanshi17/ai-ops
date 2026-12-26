"""Compatibility shim for ``aiops.validation_samples`` -> ``aiops.interfaces.http.validation_samples``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.interfaces.http.validation_samples", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.interfaces.http.validation_samples")
