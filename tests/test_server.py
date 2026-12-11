from starlette.testclient import TestClient

from buildops_mcp.config import Settings
from buildops_mcp.server import build_server
from conftest import FakeSecrets


def test_http_app_requires_auth_and_serves_prm(tmp_path):
    s = Settings(_env_file=None, transport="http", public_url="https://mcp.example.com",
                 auth_issuer="https://idp.example.com/", auth_jwks_url="https://idp.example.com/jwks",
                 state_db=str(tmp_path / "s.db"))
    app = build_server(s, secrets=FakeSecrets()).streamable_http_app()
    with TestClient(app, base_url="https://mcp.example.com") as c:
        r = c.post("/mcp", json={})
        assert r.status_code == 401
        assert "resource_metadata" in r.headers["www-authenticate"]
        prm = c.get("/.well-known/oauth-protected-resource/mcp").json()
        assert prm["resource"] == "https://mcp.example.com/mcp"
        assert "https://idp.example.com/" in [x for x in prm["authorization_servers"]] or prm["authorization_servers"]
        assert c.post("/mcp", json={}, headers={"Authorization": "Bearer garbage"}).status_code == 401
