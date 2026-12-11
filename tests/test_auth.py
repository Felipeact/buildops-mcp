import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from buildops_mcp.auth import JWKSTokenVerifier
from buildops_mcp.config import Settings
from buildops_mcp.consent import ConsentRegistry
from buildops_mcp.sessions import SessionBinder
from buildops_mcp.errors import ForbiddenError

ISS, AUD = "https://idp.example.com/", "https://mcp.example.com"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeJWK:
    def __init__(self, key): self.key = key
class FakeClient:
    def get_signing_key_from_jwt(self, t): return FakeJWK(KEY.public_key())


def tok(**over):
    now = int(time.time())
    c = {"iss": ISS, "aud": AUD, "sub": "u1", "azp": "app1", "iat": now, "exp": now + 600,
         "scope": "buildops:read buildops:write"}
    c.update(over)
    return jwt.encode({k: v for k, v in c.items() if v is not None}, KEY, algorithm="RS256")


@pytest.fixture
def verifier(tmp_path, audit):
    s = Settings(_env_file=None, transport="http", public_url=AUD, auth_issuer=ISS,
                 auth_jwks_url=ISS + "jwks", state_db=str(tmp_path / "s.db"))
    reg = ConsentRegistry(s.state_db)
    reg.approve("u1", "app1")
    return JWKSTokenVerifier(s, reg, audit, jwk_client=FakeClient()), reg


async def test_valid_token(verifier):
    v, _ = verifier
    a = await v.verify_token(tok())
    assert a and a.subject == "u1" and set(a.scopes) == {"buildops:read", "buildops:write"}


@pytest.mark.parametrize("over", [
    {"aud": "https://other-api"},            # token passthrough / wrong audience
    {"iss": "https://evil/"},
    {"exp": int(time.time()) - 600, "iat": int(time.time()) - 900},
    {"exp": int(time.time()) + 86400},       # long lived
    {"azp": "unapproved-client"},            # confused deputy
    {"sub": None},
])
async def test_rejected(verifier, over):
    v, _ = verifier
    assert await v.verify_token(tok(**over)) is None


async def test_alg_none_and_hs256_rejected(verifier):
    v, _ = verifier
    forged = jwt.encode({"iss": ISS, "aud": AUD, "sub": "u1", "azp": "app1",
                         "iat": int(time.time()), "exp": int(time.time()) + 60}, "k" * 40, algorithm="HS256")
    assert await v.verify_token(forged) is None


async def test_revoked_client(verifier):
    v, reg = verifier
    reg.revoke("u1", "app1")
    assert await v.verify_token(tok()) is None


def test_session_binding():
    b = SessionBinder()
    b.check("s1", "alice"); b.check("s1", "alice")
    with pytest.raises(ForbiddenError):
        b.check("s1", "mallory")
