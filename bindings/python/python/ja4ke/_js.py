"""``run_js``: QuickJS for scripts that only compute something."""

from __future__ import annotations

import json
from typing import Any, Optional

from ._ja4ke import run_js_json


def run_js(
    script: str,
    expression: Optional[str] = None,
    *,
    timeout: float = 5.0,
    memory_limit: int = 64 * 1024 * 1024,
) -> Any:
    """Runs ``script`` in QuickJS, then ``expression`` if given, and returns the
    last value converted from JSON (``None`` for undefined). A returned promise
    is awaited.

    The JavaScript language only: no ``document``, ``window``, network or
    timers, so it suits pages whose script computes a token or holds data. A
    page that inspects the browser needs ``Session.browse``. Raises
    ``ja4ke.JSError`` when the script throws, runs past ``timeout`` seconds or
    uses more than ``memory_limit`` bytes.
    """
    out = run_js_json(script, expression, float(timeout), int(memory_limit))
    return None if out is None else json.loads(out)
