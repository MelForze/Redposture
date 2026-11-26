"""Policy helpers for the elastic audit module."""

from __future__ import annotations

from typing import Any

from ...discovery_options import validate_discovery_budget
from ...stage_runtime import validate_basic_module_args


def validate_args(args: Any, console: Any) -> int | None:
    endpoint = getattr(args, "endpoint", None)
    if endpoint is not None:
        from .endpoint import validate_endpoint_path

        try:
            validate_endpoint_path(endpoint)
        except ValueError as exc:
            console.error(str(exc))
            return 2
        if not (getattr(args, "dump", False) or getattr(args, "discover", False)):
            console.error("--endpoint requires --dump or --discover")
            return 2
    elif getattr(args, "dump", False):
        console.error("--dump requires --endpoint")
        return 2
    return validate_basic_module_args(args, console, module="elastic", pure_http=False) or validate_discovery_budget(
        args, console
    )


__all__ = ["validate_args"]
