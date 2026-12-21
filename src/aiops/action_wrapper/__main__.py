"""CLI entry point for ``python -m aiops.action_wrapper``."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from ..config import Settings
from .registry import build_default_registry
from .wrapper import ActionWrapper, format_single_json


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Unified AIOps Action Wrapper")
    parser.add_argument("--input", help="JSON input file (default: stdin)")
    parser.add_argument("--list-actions", action="store_true", help="Print registry metadata")
    args = parser.parse_args(argv)
    settings = Settings.from_env()
    if args.list_actions:
        registry = build_default_registry(settings)
        sys.stdout.write(format_single_json({"actions": registry.describe()}) + "\n")
        return 0
    wrapper = ActionWrapper(settings=settings)
    if args.input:
        try:
            with open(args.input, "r", encoding="utf-8") as handle:
                raw = handle.read()
        except OSError:
            failure_output = {
                "success": False,
                "incident_id": "",
                "action": "",
                "target": "",
                "result": {},
                "error": {"code": "VALIDATION_ERROR", "message": "Unable to read input file"},
                "duration_ms": 0,
            }
            sys.stdout.write(format_single_json(failure_output) + "\n")
            return 2
    else:
        raw = sys.stdin.read()
    output, exit_code = wrapper.execute_stdin(raw)
    sys.stdout.write(format_single_json(output) + "\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

