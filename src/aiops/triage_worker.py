"""Compatibility shim for ``aiops.triage_worker`` -> ``aiops.workers.triage_worker``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.workers.triage_worker", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.workers.triage_worker")
