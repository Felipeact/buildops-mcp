#!/usr/bin/env python3
"""Generate src/buildops_mcp/endpoints/<module>.json tool specs from the BuildOps API map
(endpoints.json produced from the official per-module OpenAPI specs).

usage: generate_endpoints.py /path/to/endpoints.json [out_dir]
Re-run after new module specs (Accounting, Assets, Inventory) are added to the map."""
from __future__ import annotations

import json
import re
import sys
import zlib
from collections import Counter, defaultdict
from pathlib import Path

# POST operations that only look things up -> treat as read tools.
READ_POSTS = ("/v1/price-books/search", "/v2/employee/get-sso-status",
              "/v1/timesheet-notes/by-time-entry-ids", "/v2/employee/list-by-ids")
# Never expose: sets credentials / needs multipart upload.
SKIP = ("/v2/employee/update-passwords", "/v1/imports")
SKIP_EXACT = {("POST", "/v1/imports")}
HEADER_SKIP = {"Authorization", "tenantId"}
RESERVED = {"confirm", "max_items"}
VERBS = {"GET": "get", "POST": "create", "PUT": "update", "PATCH": "update", "DELETE": "delete"}


def snake(s: str) -> str:
    s = re.sub(r"\[(\w+)\]", r"_\1", s)
    s = re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", s)
    return re.sub(r"[^a-zA-Z0-9]+", "_", s).strip("_").lower()


def conv_type(t) -> tuple[str, list[str] | None]:
    if isinstance(t, list):
        return "array", None
    if isinstance(t, dict):
        return "object", None
    m = re.fullmatch(r"string\(([^)]*)\)", str(t))
    if m:
        return "string", m.group(1).split("|")
    return {"string": "string", "integer": "integer", "number": "number", "boolean": "boolean",
            "object": "object", "array": "array"}.get(str(t), "any"), None


def tool_name(ep: dict) -> str:
    segs = [s for s in ep["path"].strip("/").split("/") if not re.fullmatch(r"v\d+", s)]
    static = [snake(s) for s in segs if not s.startswith("{")]
    ends_param = segs[-1].startswith("{")
    m, acc = ep["method"], ep["access"]
    if m == "GET":
        verb = "get" if ends_param else "list"
    elif acc == "read":
        verb = "search"
    else:
        verb = VERBS[m]
    parent = "_".join(static)
    return f"buildops_{verb}_{parent}"[:64]


def build(ep: dict) -> dict | None:
    if "password" in ep["path"].lower() or ep["deprecated"] or (ep["method"], ep["path"]) in SKIP_EXACT or ep["path"] in SKIP:
        return None
    if ep["path"] in READ_POSTS:
        ep = {**ep, "access": "read"}
    params, used = [], set()

    def add(name, where, typ, required, desc="", enum=None, api_name=None):
        pn = snake(name)
        if pn in RESERVED or pn in used or not re.fullmatch(r"[a-z_]\w*", pn):
            pn = f"{where}_{pn}"
        used.add(pn)
        p = {"name": pn, "where": where, "type": typ, "required": required, "description": desc}
        if enum:
            p["enum"] = enum
        if api_name or pn != name:
            p["api_name"] = api_name or name
        params.append(p)

    qnames = {p["name"] for p in ep["params"] if p["in"] == "query"}
    pagination = {"style": "none"}
    if ep["method"] == "GET":
        if "pagination[offset]" in qnames or "pagination" in qnames:
            pagination = {"style": "offset", "offset_param": "pagination[offset]",
                          "size_param": "pagination[limit]", "page_size": 50, "items_key": "data"}
        elif "page" in qnames and ({"page_size", "limit"} & qnames):
            size = "page_size" if "page_size" in qnames else "limit"
            pagination = {"style": "page", "page_param": "page", "size_param": size, "page_size": 50}
        if pagination["style"] != "none":
            for k, v in (ep["responses"].get("200") or {}).items() if isinstance(ep["responses"].get("200"), dict) else []:
                if isinstance(v, list):
                    pagination["items_key"] = k.rstrip("*")
                    break
    paging = {"page", "page_size", "limit", "pagination", "pagination[offset]", "pagination[limit]"} if pagination["style"] != "none" else set()
    for p in ep["params"]:
        if p["in"] == "header" and p["name"] in HEADER_SKIP:
            continue
        if p["in"] == "header" or p["name"] in paging:
            continue  # other headers (e.g. Idempotency-Key) not exposed
        t, enum = conv_type(p.get("type"))
        add(p["name"], p["in"], t, p["required"] or p["in"] == "path", enum=enum)

    rb = ep["requestBody"]
    if rb and rb.get("contentType") == "application/json":
        sch = rb.get("schema")
        if isinstance(sch, dict):
            for k, v in sch.items():
                req = k.endswith("*")
                t, enum = conv_type(v)
                add(k.rstrip("*"), "body", t, req and rb.get("required", False), enum=enum)
        else:  # top-level array body
            add("items", "body_root", "array", True, "JSON array sent as the request body. Item shape: " +
                json.dumps(sch[0] if sch else "string")[:300])
    desc = f"{ep['summary']}. ({ep['method']} {ep['path']}; {ep['module']})"
    out = {"name": tool_name(ep), "module": ep["module"], "description": desc, "method": ep["method"], "path": ep["path"],
           "params": params, "pagination": pagination}
    risk = {"read": "read", "write": "write", "destructive": "destructive"}[ep["access"]]
    out["risk"] = risk
    return out


def main() -> None:
    src = Path(sys.argv[1])
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path(__file__).parent.parent / "src/buildops_mcp/endpoints"
    eps = json.loads(src.read_text())["endpoints"]
    tools = [t for t in (build(e) for e in eps) if t]
    # disambiguate name collisions using the path's parameters / module
    names = Counter(t["name"] for t in tools)
    for t in tools:
        if names[t["name"]] > 1:
            pk = "_".join(snake(m) for m in re.findall(r"\{(\w+)\}", t["path"]))
            t["name"] = (t["name"] + "_" + t["method"].lower() + ("_by_" + pk if pk else ""))[:64]
    names = Counter(t["name"] for t in tools)
    for t in tools:
        if names[t["name"]] > 1:
            t["name"] = (t["name"][:50] + "_" + format(zlib.crc32((t["method"] + t["path"]).encode()) % 100000, "05d"))[:64]
    by_module: dict[str, list] = defaultdict(list)
    mod_of = {(e["method"], e["path"]): e["module"] for e in eps}
    for t in tools:
        by_module[mod_of[(t["method"], t["path"])]].append(t)
    for old in out_dir.glob("*.json"):
        old.unlink()
    for mod, ts in by_module.items():
        (out_dir / f"{mod.replace('-', '_')}.json").write_text(json.dumps(ts, indent=1) + "\n")
    print(f"{len(tools)} tools in {len(by_module)} modules; skipped {len(eps) - len(tools)}")


if __name__ == "__main__":
    main()
