"""Declarative endpoint specs -> validated tools.

Tools are data, not code: each EndpointSpec in ``endpoints/*.json`` becomes one MCP tool with a
strict Pydantic input model (unknown fields rejected). Path params are substituted only as single
safe path segments, so model-supplied arguments can never alter the target host or path shape."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, create_model

from .client import PaginationStyle
from .scopes import Risk

_TYPES: dict[str, Any] = {"string": str, "integer": int, "number": float, "boolean": bool,
                          "array": list[Any], "object": dict[str, Any], "any": Any}


class ParamSpec(BaseModel):
    name: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    where: Literal["path", "query", "body", "body_root"]
    type: Literal["string", "integer", "number", "boolean", "array", "object", "any"] = "string"
    required: bool = False
    description: str = ""
    enum: list[str] | None = None
    api_name: str | None = None  # name on the wire if different from `name`
    max_length: int | None = 500
    minimum: float | None = None
    maximum: float | None = None


class PaginationSpec(BaseModel):
    style: PaginationStyle = "none"
    items_key: str | None = None
    cursor_key: str = "nextToken"
    cursor_param: str = "nextToken"
    page_param: str = "page"
    size_param: str = "limit"
    offset_param: str = "offset"
    page_size: int = 100


class EndpointSpec(BaseModel):
    name: str = Field(pattern=r"^buildops_[a-z0-9_]+$")
    description: str
    module: str = "general"
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: str
    risk: Risk | None = None  # derived from method if omitted (GET=read, DELETE=destructive)
    params: list[ParamSpec] = []
    pagination: PaginationSpec = PaginationSpec()
    body_wrapper: str | None = None  # e.g. send body fields under this key

    @property
    def effective_risk(self) -> Risk:
        if self.risk:
            return self.risk
        return {"GET": Risk.READ, "DELETE": Risk.DESTRUCTIVE}.get(self.method, Risk.WRITE)

    def input_model(self) -> type[BaseModel]:
        fields: dict[str, Any] = {}
        for p in self.params:
            t: Any = Literal[tuple(p.enum)] if p.enum else _TYPES[p.type]  # type: ignore[valid-type]
            kw: dict[str, Any] = {"description": p.description}
            if p.type == "string" and not p.enum and p.max_length:
                kw["max_length"] = p.max_length
            if p.type == "array":
                kw["max_length"] = 1000  # bound bulk payload size
            if p.minimum is not None:
                kw["ge"] = p.minimum
            if p.maximum is not None:
                kw["le"] = p.maximum
            fields[p.name] = (t, Field(..., **kw)) if p.required else (t | None, Field(None, **kw))
        if self.effective_risk is Risk.DESTRUCTIVE:
            fields["confirm"] = (bool, Field(False, description="Must be true to execute this destructive action."))
        if self.pagination.style != "none":
            fields["max_items"] = (int | None, Field(None, ge=1, le=5000, description="Cap on returned records."))
        return create_model(self.name + "_input", __config__=ConfigDict(extra="forbid"), **fields)

    def split_args(self, args: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], Any]:
        path, query, body = {}, {}, {}
        for p in self.params:
            v = args.get(p.name)
            if v is None:
                continue
            if p.where == "body_root":
                return path, query, v  # whole body is the array/value itself
            wire = p.api_name or p.name
            {"path": path, "query": query, "body": body}[p.where][wire] = v
        return path, query, body


def load_specs(directory: Path | None = None) -> list[EndpointSpec]:
    d = directory or Path(__file__).parent / "endpoints"
    specs: list[EndpointSpec] = []
    for f in sorted(d.glob("*.json")):
        for raw in json.loads(f.read_text(encoding="utf-8")):
            specs.append(EndpointSpec.model_validate(raw))
    names = [s.name for s in specs]
    dup = {n for n in names if names.count(n) > 1}
    if dup:
        raise ValueError(f"duplicate tool names: {sorted(dup)}")
    return specs
