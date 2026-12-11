# buildops-mcp

Secure MCP server for the [BuildOps](https://developer.buildops.com/) public API.
Python, MCP SDK 1.x (`FastMCP`). Transports: **stdio** (local) and **streamable HTTP** (remote, OAuth 2.1).

## Status
Infrastructure complete and tested (client, security layer, gating, audit). Tools are **data-driven**:
add endpoints as JSON in `src/buildops_mcp/endpoints/*.json` (see `specs.py`). Only endpoints confirmed
from the docs are included so far; the rest are generated once the per-module OpenAPI specs are read.

## Quick start (stdio)
    python -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]'
    export BUILDOPS_CLIENT_ID=... BUILDOPS_CLIENT_SECRET=... BUILDOPS_TENANT_ID=...   # dev only (env backend)
    buildops-mcp serve
    pytest

## Security model (maps to project standards)
| Concern | Implementation |
|---|---|
| Remote auth | OAuth 2.1 resource server; RFC 9728 metadata at `/.well-known/oauth-protected-resource`; RFC 8707 audience check; JWKS-validated, pinned asymmetric algs, max token lifetime (`auth.py`) |
| No token passthrough | Tokens must have `aud` = this server; BuildOps is called with separate client-credentials token (`client.py`) |
| Confused deputy | Per-user approved `client_id` registry in SQLite; unapproved clients rejected (`consent.py`, `buildops-mcp consent approve`) |
| Least privilege | Scopes `buildops:read/write/delete`; filtered in `tools/list`, re-checked on call; writes/destructive also off by default via config |
| Destructive gating | `ENABLE_DESTRUCTIVE` + `buildops:delete` scope + `confirm=true` |
| Input validation | Pydantic models per tool, `extra=forbid`, bounded strings |
| Injection / traversal | No shell anywhere; path params must be a single safe segment; fixed upstream host |
| SSRF | https only, allow-listed host, no IP literals, redirects disabled |
| Transport | HTTPS required for remote; stdio/local binds 127.0.0.1; DNS-rebinding protection |
| Sessions | SDK uuid4 session ids bound to token `sub` (`sessions.py`) |
| Secrets | `SecretProvider`: file / AWS Secrets Manager / Vault KV2 (`env` = dev only) |
| Audit + rate limit | JSON-lines audit of every call with redaction; per-user token bucket inbound, token bucket + backoff outbound |

Note: in-process rate limiting and the session map are per-instance; run behind an API gateway for multi-replica deployments.

## Tools
261 tools generated from the official per-module OpenAPI specs (`scripts/generate_endpoints.py`):
141 read, 107 write, 13 destructive. Writes/destructive are hidden unless `BUILDOPS_MCP_ENABLE_WRITES` /
`BUILDOPS_MCP_ENABLE_DESTRUCTIVE` are true *and* the caller holds the matching scope. Because 141 read tools is a lot
of model context, set `BUILDOPS_MCP_ENABLED_MODULES='["service","master-data"]'` to expose only some modules.
Not exposed on purpose: password-setting endpoints and the multipart import upload.
Missing modules (Accounting, Assets, Inventory) will be added by re-running the generator once their specs exist.
