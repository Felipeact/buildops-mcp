"""OAuth 2.1 resource-server token verification: short-lived JWT bearer tokens validated via
JWKS, strict issuer + audience (RFC 8707 resource indicator). No token passthrough: tokens are
only accepted if issued for THIS server's audience, and are never forwarded to BuildOps."""
from __future__ import annotations

import logging
import time

import jwt
from jwt import PyJWKClient
from mcp.server.auth.provider import AccessToken

from .audit import AuditLogger
from .config import Settings
from .consent import ConsentRegistry

log = logging.getLogger(__name__)


class UserAccessToken(AccessToken):
    subject: str = ""


class JWKSTokenVerifier:
    def __init__(self, s: Settings, consent: ConsentRegistry | None, audit: AuditLogger,
                 jwk_client: PyJWKClient | None = None) -> None:
        self.s, self.consent, self.audit = s, consent, audit
        self._jwks = jwk_client or PyJWKClient(s.auth_jwks_url, cache_keys=True, lifespan=600)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            key = self._jwks.get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token, key,
                algorithms=self.s.auth_algorithms,  # never "none"/HS*: pinned asymmetric algs
                audience=self.s.audience,            # RFC 8707: must be issued for this server
                issuer=self.s.auth_issuer,
                leeway=self.s.auth_clock_skew_s,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except Exception as e:
            self.audit.event("auth.rejected", reason=type(e).__name__)
            return None

        if claims["exp"] - claims["iat"] > self.s.auth_max_token_lifetime_s:
            self.audit.event("auth.rejected", reason="token_lifetime_too_long", sub=claims["sub"])
            return None

        client_id = str(claims.get(self.s.auth_client_claim) or claims.get("client_id") or "")
        if self.s.require_client_approval:
            if not client_id or self.consent is None or not self.consent.is_approved(claims["sub"], client_id):
                self.audit.event("auth.rejected", reason="client_not_approved",
                                 sub=claims["sub"], client_id=client_id)
                return None

        raw = claims.get(self.s.auth_scope_claim, "")
        scopes = raw.split() if isinstance(raw, str) else list(raw)
        return UserAccessToken(token=token, client_id=client_id or "unknown", scopes=scopes,
                               expires_at=int(claims["exp"]), resource=self.s.audience,
                               subject=str(claims["sub"]))
