"""Compatibility shim for ``aiops.state_machine`` -> ``aiops.domain.state_machine``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.domain.state_machine", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.domain.state_machine")
