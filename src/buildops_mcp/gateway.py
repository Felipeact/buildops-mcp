"""Authorization + validation + audit pipeline for every tool call (transport-independent)."""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from .audit import AuditLogger
from .client import BuildOpsClient, build_path
from .config import Settings
from .errors import ForbiddenError, SecurityViolation
from .ratelimit import PerUserLimiter
from .scopes import ALL_SCOPES, REQUIRED_SCOPE, Risk
from .specs import EndpointSpec


@dataclass
class Principal:
    sub: str
    client_id: str
    scopes: frozenset[str]
    session_id: str | None = None
    transport: str = "http"
    request_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])


def local_principal(s: Settings) -> Principal:
    """stdio: the OS user who launched the process is the principal; capabilities come from config."""
    scopes = {ALL_SCOPES[0]}
    if s.enable_writes:
        scopes.add(ALL_SCOPES[1])
    if s.enable_destructive:
        scopes.add(ALL_SCOPES[2])
    return Principal("local", "stdio", frozenset(scopes), transport="stdio")


class Gateway:
    def __init__(self, s: Settings, client: BuildOpsClient, specs: list[EndpointSpec],
                 audit: AuditLogger) -> None:
        self.s, self.client, self.audit = s, client, audit
        self.specs = {sp.name: sp for sp in specs}
        self.models = {sp.name: sp.input_model() for sp in specs}
        self.limiter = PerUserLimiter(s.rate_limit_per_minute, s.rate_limit_burst)

    def _enabled(self, sp: EndpointSpec) -> bool:
        r = sp.effective_risk
        if self.s.enabled_modules and sp.module not in self.s.enabled_modules:
            return False
        return r is Risk.READ or (r is Risk.WRITE and self.s.enable_writes) or \
            (r is Risk.DESTRUCTIVE and self.s.enable_destructive)

    def visible_specs(self, p: Principal) -> list[EndpointSpec]:
        """tools/list: only what this caller may actually run."""
        return [sp for sp in self.specs.values()
                if self._enabled(sp) and REQUIRED_SCOPE[sp.effective_risk] in p.scopes]

    async def call(self, name: str, args: dict[str, Any], p: Principal) -> dict[str, Any]:
        t0 = time.monotonic()
        outcome = "ok"
        try:
            self.limiter.check(p.sub)
            sp = self.specs.get(name)
            if sp is None or not self._enabled(sp):
                raise ForbiddenError(f"tool {name!r} is not available")
            risk = sp.effective_risk
            if REQUIRED_SCOPE[risk] not in p.scopes:
                raise ForbiddenError(f"missing scope {REQUIRED_SCOPE[risk]}")
            try:
                parsed = self.models[name].model_validate(args)
            except ValidationError as e:
                raise SecurityViolation("invalid arguments: " + "; ".join(
                    f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors()[:5])) from None
            data = parsed.model_dump(exclude_none=True)
            if risk is Risk.DESTRUCTIVE and data.get("confirm") is not True:
                raise ForbiddenError("destructive action requires confirm=true; ask the user first")
            return await self._execute(sp, data)
        except Exception as e:
            outcome = type(e).__name__
            raise
        finally:
            self.audit.event("tool.call", tool=name, args=args, user=p.sub, client_id=p.client_id,
                             session=p.session_id, request_id=p.request_id, outcome=outcome,
                             ms=round((time.monotonic() - t0) * 1000))

    async def _execute(self, sp: EndpointSpec, data: dict[str, Any]) -> dict[str, Any]:
        path_p, query, body = sp.split_args(data)
        path = build_path(sp.path, path_p)
        if sp.pagination.style != "none":
            pg = sp.pagination
            items, truncated = await self.client.paginate(
                path, params=query, style=pg.style, page_size=pg.page_size, items_key=pg.items_key,
                cursor_key=pg.cursor_key, cursor_param=pg.cursor_param, page_param=pg.page_param,
                size_param=pg.size_param, offset_param=pg.offset_param, max_items=data.get("max_items"))
            return {"data": items, "count": len(items), "truncated": truncated}
        payload = ({sp.body_wrapper: body} if sp.body_wrapper else body) if body else None
        result = await self.client.request(sp.method, path, params=query, json=payload)
        return {"data": result}
