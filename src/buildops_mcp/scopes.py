"""Least-privilege scope model. Scopes are checked before tools/list (visibility) and
again before every tool execution."""
from __future__ import annotations

from enum import Enum

SCOPE_READ = "buildops:read"
SCOPE_WRITE = "buildops:write"
SCOPE_DELETE = "buildops:delete"
ALL_SCOPES = [SCOPE_READ, SCOPE_WRITE, SCOPE_DELETE]


class Risk(str, Enum):
    READ = "read"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


REQUIRED_SCOPE = {Risk.READ: SCOPE_READ, Risk.WRITE: SCOPE_WRITE, Risk.DESTRUCTIVE: SCOPE_DELETE}
