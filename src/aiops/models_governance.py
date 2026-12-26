"""Compatibility shim for ``aiops.models_governance`` -> ``aiops.infrastructure.persistence.models_governance``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.persistence.models_governance", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.persistence.models_governance")
