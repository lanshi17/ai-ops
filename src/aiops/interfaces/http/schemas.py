"""Compatibility shim for ``aiops.interfaces.http.schemas`` -> ``aiops.contracts.schemas``."""

import importlib as _importlib
import sys as _sys

_sys.modules[__name__] = _importlib.import_module("aiops.contracts.schemas")
