from __future__ import annotations

from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def _is_loopback(url: str) -> bool:
    return (urlparse(url).hostname or "") in LOOPBACK


class Settings(BaseSettings):
    """Non-secret configuration only. Secrets are fetched via SecretProvider."""

    model_config = SettingsConfigDict(env_prefix="BUILDOPS_MCP_", env_file=".env", extra="ignore")

    transport: Literal["stdio", "http"] = "stdio"
    # Local HTTP binds to loopback only; remote HTTP must sit behind TLS (see public_url).
    host: str = "127.0.0.1"
    port: int = 8000
    tls_certfile: str | None = None
    tls_keyfile: str | None = None

    # --- BuildOps upstream ---
    buildops_base_url: str = "https://public-api.live.buildops.com"  # dev: https://public-api.dev.buildops.com
    buildops_token_url: str = "https://public-api.live.buildops.com/v1/auth/token"
    buildops_allowed_hosts: list[str] = Field(default_factory=lambda: ["buildops.com"])
    # Secret *names* (looked up in the secrets manager):
    secret_client_id: str = "buildops_client_id"
    secret_client_secret: str = "buildops_client_secret"
    secret_tenant_id: str = "buildops_tenant_id"
    upstream_timeout_s: float = 30.0
    upstream_max_retries: int = 4
    upstream_rps: float = 5.0  # outbound requests/second to BuildOps (client-side limit)

    # Expose only these API modules (empty = all). Keeps the tool list small for the model, e.g.
    # BUILDOPS_MCP_ENABLED_MODULES='["general","service","master-data"]'
    enabled_modules: list[str] = Field(default_factory=list)

    # --- Safety gates ---
    enable_writes: bool = False
    enable_destructive: bool = False
    max_items_per_call: int = 500
    max_pages_per_call: int = 20

    # --- Secrets backend ---
    secrets_backend: Literal["env", "file", "aws", "vault"] = "env"
    secrets_dir: str = "/run/secrets"
    aws_prefix: str = "buildops-mcp/"
    vault_addr: str = ""
    vault_mount: str = "secret"
    vault_token_file: str = "/run/secrets/vault_token"

    # --- Remote HTTP auth (OAuth 2.1 resource server) ---
    public_url: str = "http://127.0.0.1:8000"  # canonical URL of this MCP server (RFC 8707 resource)
    auth_issuer: str = ""
    auth_jwks_url: str = ""
    auth_audience: str = ""  # defaults to public_url
    auth_algorithms: list[str] = Field(default_factory=lambda: ["RS256", "ES256"])
    auth_clock_skew_s: int = 30
    auth_max_token_lifetime_s: int = 3600  # reject long-lived tokens
    auth_scope_claim: str = "scope"
    auth_client_claim: str = "azp"
    require_client_approval: bool = True
    state_db: str = "buildops_mcp_state.sqlite3"

    # --- Per-user inbound rate limit ---
    rate_limit_per_minute: int = 120
    rate_limit_burst: int = 30

    audit_log_path: str | None = None  # None => stderr (stdout is reserved for stdio protocol)

    @field_validator("buildops_base_url", "buildops_token_url")
    @classmethod
    def _https(cls, v: str) -> str:
        if urlparse(v).scheme != "https":
            raise ValueError("must be https")
        return v.rstrip("/")

    @model_validator(mode="after")
    def _check_http(self) -> "Settings":
        if self.transport == "http":
            if not _is_loopback(self.public_url) and urlparse(self.public_url).scheme != "https":
                raise ValueError("public_url must be https for remote deployments")
            if self.host not in LOOPBACK and not (self.tls_certfile and self.tls_keyfile) \
                    and urlparse(self.public_url).scheme != "https":
                raise ValueError("binding non-loopback requires TLS (or an https public_url behind a TLS proxy)")
            if not self.auth_issuer or not self.auth_jwks_url:
                raise ValueError("http transport requires auth_issuer and auth_jwks_url")
            for u in (self.auth_issuer, self.auth_jwks_url):
                if urlparse(u).scheme != "https" and not _is_loopback(u):
                    raise ValueError("auth URLs must be https")
        return self

    @property
    def audience(self) -> str:
        return self.auth_audience or self.public_url.rstrip("/")
