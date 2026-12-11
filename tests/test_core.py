import httpx
import pytest
import respx

from buildops_mcp.client import BuildOpsClient, build_path, validate_base_url
from buildops_mcp.errors import ForbiddenError, RateLimitedError, SecurityViolation, UpstreamError
from buildops_mcp.gateway import Gateway, Principal
from buildops_mcp.audit import redact
from buildops_mcp.ratelimit import PerUserLimiter
from buildops_mcp.secrets import FileSecretProvider
from buildops_mcp.errors import ConfigError
from buildops_mcp.config import Settings
from conftest import FakeSecrets, SPECS

BASE = "https://public-api.live.buildops.com"
TOKEN = BASE + "/v1/auth/token"


def mk(settings, audit):
    c = BuildOpsClient(settings, FakeSecrets())
    return c, Gateway(settings, c, SPECS, audit)


def P(*scopes, sub="u1"):
    return Principal(sub, "c1", frozenset(scopes))


@respx.mock
async def test_pagination_and_auth_header(settings, audit):
    respx.post(TOKEN).respond(json={"access_token": "T", "expires_in": 3600})
    route = respx.get(f"{BASE}/customers").mock(side_effect=[
        httpx.Response(200, json={"items": [1, 2]}),
        httpx.Response(200, json={"items": [3]}),
    ])
    c, gw = mk(settings, audit)
    out = await gw.call("buildops_list_customers", {}, P("buildops:read"))
    assert out == {"data": [1, 2, 3], "count": 3, "truncated": False}
    assert route.calls[0].request.headers["authorization"] == "Bearer T"
    assert route.calls[0].request.headers["tenantid"] == "t1"
    assert route.calls[1].request.url.params["page"] == "2"
    assert route.calls[0].request.url.params["limit"] == "2"


@respx.mock
async def test_retry_on_429_then_success(settings, audit, monkeypatch):
    async def nosleep(*a, **k): pass
    monkeypatch.setattr("asyncio.sleep", nosleep)
    respx.post(TOKEN).respond(json={"access_token": "T", "expires_in": 3600})
    respx.get(f"{BASE}/jobs/J1").mock(side_effect=[httpx.Response(429, headers={"Retry-After": "1"}),
                                                   httpx.Response(200, json={"id": "J1"})])
    c, gw = mk(settings, audit)
    assert (await gw.call("buildops_get_job", {"job_id": "J1"}, P("buildops:read")))["data"] == {"id": "J1"}


@respx.mock
async def test_post_not_retried_on_503(settings, audit):
    respx.post(TOKEN).respond(json={"access_token": "T", "expires_in": 3600})
    r = respx.post(f"{BASE}/jobs").respond(503, json={"message": "down"})
    c, gw = mk(settings, audit)
    with pytest.raises(UpstreamError):
        await gw.call("buildops_create_job", {"title": "x"}, P("buildops:read", "buildops:write"))
    assert r.call_count == 1


async def test_scope_enforcement_and_listing(settings, audit):
    c, gw = mk(settings, audit)
    assert {s.name for s in gw.visible_specs(P("buildops:read"))} == {"buildops_list_customers", "buildops_get_job"}
    assert len(gw.visible_specs(P("buildops:read", "buildops:write", "buildops:delete"))) == 4
    with pytest.raises(ForbiddenError):
        await gw.call("buildops_create_job", {"title": "x"}, P("buildops:read"))


@respx.mock
async def test_destructive_requires_confirm(settings, audit):
    respx.post(TOKEN).respond(json={"access_token": "T", "expires_in": 3600})
    d = respx.delete(f"{BASE}/jobs/J1").respond(204)
    c, gw = mk(settings, audit)
    p = P("buildops:read", "buildops:delete")
    with pytest.raises(ForbiddenError):
        await gw.call("buildops_delete_job", {"job_id": "J1"}, p)
    assert d.call_count == 0
    assert (await gw.call("buildops_delete_job", {"job_id": "J1", "confirm": True}, p))["data"] is None


async def test_gates_disabled_by_config(audit):
    s = Settings(_env_file=None)  # writes/destructive off by default
    c = BuildOpsClient(s, FakeSecrets())
    gw = Gateway(s, c, SPECS, audit)
    full = P("buildops:read", "buildops:write", "buildops:delete")
    assert [x.name for x in gw.visible_specs(full)] == ["buildops_list_customers", "buildops_get_job"]
    with pytest.raises(ForbiddenError):
        await gw.call("buildops_create_job", {"title": "x"}, full)


async def test_input_validation_rejects_unknown_and_traversal(settings, audit):
    c, gw = mk(settings, audit)
    p = P("buildops:read")
    with pytest.raises(SecurityViolation):
        await gw.call("buildops_get_job", {"job_id": "x", "evil": 1}, p)
    with pytest.raises(SecurityViolation):
        await gw.call("buildops_get_job", {"job_id": "../../admin"}, p)
    with pytest.raises(SecurityViolation):
        await gw.call("buildops_list_customers", {"status": "bogus"}, p)


def test_build_path_guards():
    assert build_path("/jobs/{id}", {"id": "abc-1"}) == "/jobs/abc-1"
    for bad in ["a/b", "..", "a?x=1", "http://evil", "a b", "%2e%2e"]:
        with pytest.raises(SecurityViolation):
            build_path("/jobs/{id}", {"id": bad})


def test_ssrf_base_url_validation():
    ok = ["buildops.com"]
    validate_base_url("https://public-api.live.buildops.com", ok)
    for bad in ["http://public-api.buildops.com", "https://169.254.169.254", "https://evil.com",
                "https://buildops.com.evil.com", "https://127.0.0.1"]:
        with pytest.raises(SecurityViolation):
            validate_base_url(bad, ok)


def test_settings_enforce_tls_and_auth():
    with pytest.raises(ValueError):
        Settings(_env_file=None, buildops_base_url="http://x.buildops.com")
    with pytest.raises(ValueError):  # remote http without https public url
        Settings(_env_file=None, transport="http", public_url="http://mcp.example.com",
                 auth_issuer="https://i/", auth_jwks_url="https://i/j")
    with pytest.raises(ValueError):  # no auth config
        Settings(_env_file=None, transport="http")
    Settings(_env_file=None, transport="http", public_url="https://mcp.example.com",
             auth_issuer="https://i/", auth_jwks_url="https://i/j", host="0.0.0.0")


async def test_inbound_rate_limit():
    l = PerUserLimiter(60, 2)
    l.check("a"); l.check("a")
    with pytest.raises(RateLimitedError):
        l.check("a")
    l.check("b")


def test_audit_redaction():
    r = redact({"client_secret": "x", "ok": 1, "n": {"Authorization": "Bearer z", "k": "v"}})
    assert r["client_secret"] == "<redacted>" and r["n"]["Authorization"] == "<redacted>" and r["ok"] == 1


def test_file_secret_traversal(tmp_path):
    (tmp_path / "ok").write_text("v\n")
    p = FileSecretProvider(str(tmp_path))
    assert p.get("ok") == "v"
    with pytest.raises(ConfigError):
        p.get("../etc/passwd")
