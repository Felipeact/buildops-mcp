"""Structured (JSON lines) audit log of every tool call. Never writes to stdout
(stdout carries the MCP protocol on stdio transport)."""
from __future__ import annotations

import json
import logging
import re
import sys
import time
from typing import Any

_SENSITIVE = re.compile(r"(secret|token|password|authorization|api[_-]?key|ssn|bank|routing|account_?number)", re.I)
_MAX_STR = 500


def redact(obj: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "<truncated>"
    if isinstance(obj, dict):
        return {k: ("<redacted>" if _SENSITIVE.search(str(k)) else redact(v, depth + 1)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v, depth + 1) for v in obj[:50]]
    if isinstance(obj, str) and len(obj) > _MAX_STR:
        return obj[:_MAX_STR] + "…"
    return obj


class AuditLogger:
    def __init__(self, path: str | None = None) -> None:
        self._log = logging.getLogger("buildops_mcp.audit")
        self._log.setLevel(logging.INFO)
        self._log.propagate = False
        if not self._log.handlers:
            h: logging.Handler = logging.FileHandler(path) if path else logging.StreamHandler(sys.stderr)
            h.setFormatter(logging.Formatter("%(message)s"))
            self._log.addHandler(h)

    def event(self, kind: str, **fields: Any) -> None:
        rec = {"ts": time.time(), "event": kind, **redact(fields)}
        self._log.info(json.dumps(rec, default=str, separators=(",", ":")))
