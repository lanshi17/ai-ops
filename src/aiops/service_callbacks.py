"""Compatibility shim for ``aiops.service_callbacks`` -> ``aiops.application.services.callbacks``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.application.services.callbacks", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.application.services.callbacks")
