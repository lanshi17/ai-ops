"""Shared StackStorm python-script action parameter loader."""

from __future__ import annotations

import json
import os
import sys
from typing import Any


def load_params() -> dict[str, Any]:
    raw = os.environ.get("ST2_ACTION_PARAMETERS")
    if raw:
        value = json.loads(raw)
        return value if isinstance(value, dict) else {"payload": value}
    if not sys.stdin.isatty():
        text = sys.stdin.read()
        if text.strip():
            value = json.loads(text)
            return value if isinstance(value, dict) else {"payload": value}
    for argument in reversed(sys.argv[1:]):
        if argument.strip().startswith("{"):
            value = json.loads(argument)
            return value if isinstance(value, dict) else {"payload": value}
    return {}

