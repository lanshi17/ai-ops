"""Compatibility shim for ``aiops.action_wrapper.registry`` -> ``aiops.infrastructure.execution.action_wrapper.registry``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.execution.action_wrapper.registry", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.execution.action_wrapper.registry")
