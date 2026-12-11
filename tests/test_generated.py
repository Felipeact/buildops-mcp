import re

import httpx
import respx

from buildops_mcp.audit import AuditLogger
from buildops_mcp.client import BuildOpsClient
from buildops_mcp.config import Settings
from buildops_mcp.gateway import Gateway, Principal
from buildops_mcp.scopes import Risk
from buildops_mcp.specs import load_specs
from conftest import FakeSecrets

BASE = "https://public-api.live.buildops.com"


def test_generated_specs_are_consistent():
    specs = load_specs()
    assert len(specs) > 200
    for sp in specs:
        sp.input_model().model_json_schema()  # builds + serialises
        tmpl = set(re.findall(r"\{(\w+)\}", sp.path))
        wire = {(p.api_name or p.name) for p in sp.params if p.where == "path"}
        assert tmpl == wire, sp.name
        assert len({p.name for p in sp.params}) == len(sp.params), sp.name
        assert len(sp.name) <= 64
    assert {sp.name for sp in specs if sp.effective_risk is Risk.DESTRUCTIVE} == \
        {sp.name for sp in specs if sp.method == "DELETE"}
    assert sum(sp.method == "DELETE" for sp in specs) == 19
    assert all(sp.effective_risk is Risk.READ for sp in specs if sp.method == "GET")


def test_nothing_sensitive_exposed():
    names = {sp.name for sp in load_specs()}
    assert not any("password" in n for n in names)
    assert not any(sp.path == "/v1/imports" for sp in load_specs())  # multipart upload
    assert not any("password" in sp.path.lower() for sp in load_specs())


@respx.mock
async def test_account_management_offset_pagination_and_bool_scopes():
    s = Settings(_env_file=None, upstream_rps=1000, rate_limit_burst=1000)
    respx.post(BASE + "/v1/auth/token").respond(json={"access_token": "T", "expires_in": 3600})
    route = respx.get(BASE + "/v1/contacts").mock(side_effect=[
        httpx.Response(200, json={"data": [{"id": "a"}, {"id": "b"}]}),
        httpx.Response(200, json={"data": []}),
    ])
    c = BuildOpsClient(s, FakeSecrets())
    gw = Gateway(s, c, load_specs(), AuditLogger())
    name = next(sp.name for sp in gw.specs.values() if sp.path == "/v1/contacts" and sp.method == "GET")
    p = Principal("u", "c", frozenset({"buildops:read"}))
    out = await gw.call(name, {"max_items": 100}, p)
    assert [x["id"] for x in out["data"]] == ["a", "b"]
    assert "pagination[offset]" in route.calls[0].request.url.params.keys() or \
        "pagination%5Boffset%5D" in str(route.calls[0].request.url)


@respx.mock
async def test_array_body_tool():
    s = Settings(_env_file=None, enable_writes=True, upstream_rps=1000, rate_limit_burst=1000)
    respx.post(BASE + "/v1/auth/token").respond(json={"access_token": "T", "expires_in": 3600})
    r = respx.post(BASE + "/v2/employee/list-by-ids").respond(json=[{"id": "e1"}])
    c = BuildOpsClient(s, FakeSecrets())
    gw = Gateway(s, c, load_specs(), AuditLogger())
    name = next(sp.name for sp in gw.specs.values() if sp.path == "/v2/employee/list-by-ids")
    # lookup-by-POST is classified as a READ tool: callable with read scope only
    out = await gw.call(name, {"items": ["e1"]}, Principal("u", "c", frozenset({"buildops:read"})))
    assert out["data"] == [{"id": "e1"}]
    assert r.calls[0].request.content == b'["e1"]'


def test_enabled_modules_filter():
    s = Settings(_env_file=None, enabled_modules=["general"])
    gw = Gateway(s, BuildOpsClient(s, FakeSecrets()), load_specs(), AuditLogger())
    vis = gw.visible_specs(Principal("u", "c", frozenset({"buildops:read"})))
    assert {v.module for v in vis} == {"general"}
