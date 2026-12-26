"""Compatibility shim for ``aiops.ai.adapter`` -> ``aiops.infrastructure.integrations.ai.adapter``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.integrations.ai.adapter", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.integrations.ai.adapter")
