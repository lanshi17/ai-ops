"""Compatibility shim for ``aiops.approvals.feishu_client`` -> ``aiops.infrastructure.integrations.approvals.feishu_client``."""

import importlib as _importlib
import sys as _sys

if __name__ == "__main__":
    import runpy as _runpy

    _runpy.run_module("aiops.infrastructure.integrations.approvals.feishu_client", run_name="__main__")
else:
    _sys.modules[__name__] = _importlib.import_module("aiops.infrastructure.integrations.approvals.feishu_client")
