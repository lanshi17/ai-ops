"""Compatibility shim for ``aiops.action_wrapper.script_manifest`` -> ``aiops.infrastructure.execution.action_wrapper.script_manifest``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.execution.action_wrapper.script_manifest", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.execution.action_wrapper.script_manifest")
