"""Typed async BuildOps HTTP client: OAuth client-credentials, retry/backoff, client-side
rate limit, pagination, and SSRF / path-traversal guards."""
from __future__ import annotations

import asyncio
import random
import re
import time
from typing import Any, AsyncIterator, Literal
from urllib.parse import urlparse

import httpx

from .config import Settings
from .errors import SecurityViolation, UpstreamError
from .ratelimit import TokenBucket
from .secrets import SecretProvider

Method = Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
PaginationStyle = Literal["none", "page", "offset", "cursor"]
_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-.:]{0,127}$")
_RETRY_STATUS = {429, 502, 503, 504}
_IDEMPOTENT = {"GET", "PUT", "DELETE"}


def _host_allowed(host: str, allowed: list[str]) -> bool:
    return any(host == a or host.endswith("." + a) for a in allowed)


def validate_base_url(url: str, allowed: list[str]) -> None:
    """SSRF guard for the single configured upstream: https + allowlisted host, no IP literals."""
    p = urlparse(url)
    host = p.hostname or ""
    if p.scheme != "https" or not host:
        raise SecurityViolation("upstream must be https")
    if re.fullmatch(r"[\d.]+|\[?[0-9a-fA-F:]+\]?", host):
        raise SecurityViolation("IP-literal upstream hosts are not allowed")
    if not _host_allowed(host, allowed):
        raise SecurityViolation(f"upstream host {host!r} not in allowlist")


def flatten_query(params: dict[str, Any]) -> list[tuple[str, str]]:
    """OpenAPI deepObject/explode serialisation: {a:{b:1}} -> a[b]=1, {a:[1,2]} -> a=1&a=2."""
    out: list[tuple[str, str]] = []

    def put(k: str, v: Any) -> None:
        if v is None:
            return
        if isinstance(v, dict):
            for kk, vv in v.items():
                put(f"{k}[{kk}]", vv)
        elif isinstance(v, (list, tuple)):
            for vv in v:
                put(k, vv)
        elif isinstance(v, bool):
            out.append((k, "true" if v else "false"))
        else:
            out.append((k, str(v)))

    for k, v in params.items():
        put(k, v)
    return out


def build_path(template: str, path_params: dict[str, Any]) -> str:
    """Fill ``/jobs/{job_id}`` safely. Every value must be a single clean path segment."""
    def sub(m: re.Match[str]) -> str:
        v = str(path_params[m.group(1)])
        if not _SEGMENT.match(v) or ".." in v:
            raise SecurityViolation(f"invalid value for path parameter {m.group(1)!r}")
        return v
    path = re.sub(r"\{(\w+)\}", sub, template)
    if not path.startswith("/"):
        raise SecurityViolation("path must start with /")
    return path


class BuildOpsClient:
    def __init__(self, settings: Settings, secrets: SecretProvider,
                 transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.s = settings
        validate_base_url(settings.buildops_base_url, settings.buildops_allowed_hosts)
        validate_base_url(settings.buildops_token_url, settings.buildops_allowed_hosts)
        self._secrets = secrets
        self._http = httpx.AsyncClient(
            base_url=settings.buildops_base_url,
            timeout=settings.upstream_timeout_s,
            follow_redirects=False,  # redirects could bounce us to an internal host
            transport=transport,
            headers={"Accept": "application/json", "User-Agent": "buildops-mcp/0.1"},
        )
        self._bucket = TokenBucket(settings.upstream_rps, max(1.0, settings.upstream_rps))
        self._token: str | None = None
        self._token_exp = 0.0
        self._token_lock = asyncio.Lock()

    async def aclose(self) -> None:
        await self._http.aclose()

    # ---- auth -------------------------------------------------------------------------
    async def _get_token(self, force: bool = False) -> str:
        async with self._token_lock:
            if not force and self._token and time.time() < self._token_exp - 60:
                return self._token
            body = {"clientId": self._secrets.get(self.s.secret_client_id),
                    "clientSecret": self._secrets.get(self.s.secret_client_secret),
                    "tenantId": self._secrets.get(self.s.secret_tenant_id)}  # scopes token to one tenant
            r = await self._http.post(self.s.buildops_token_url, json=body,
                                      headers={"Accept": "application/json"})
            if r.status_code >= 400:
                raise UpstreamError(r.status_code, "token request failed")
            body = r.json()
            self._token = body["access_token"]
            self._token_exp = time.time() + float(body.get("expires_in", 3600))
            return self._token

    async def _headers(self) -> dict[str, str]:
        # Every non-auth call needs Bearer token + tenantId header.
        return {"Authorization": f"Bearer {await self._get_token()}",
                "tenantId": self._secrets.get(self.s.secret_tenant_id)}

    # ---- core request -----------------------------------------------------------------
    async def request(self, method: Method, path: str, *, params: dict[str, Any] | None = None,
                      json: Any = None) -> Any:
        params = flatten_query(params or {})
        attempt, refreshed = 0, False
        while True:
            await self._bucket.acquire()
            try:
                r = await self._http.request(method, path, params=params, json=json,
                                             headers=await self._headers())
            except (httpx.TransportError, httpx.TimeoutException) as e:
                if method in _IDEMPOTENT and attempt < self.s.upstream_max_retries:
                    await self._sleep_backoff(attempt, None)
                    attempt += 1
                    continue
                raise UpstreamError(0, f"network error: {type(e).__name__}") from e
            if r.status_code == 401 and not refreshed:
                refreshed = True
                await self._get_token(force=True)
                continue
            if r.status_code in _RETRY_STATUS and attempt < self.s.upstream_max_retries \
                    and (method in _IDEMPOTENT or r.status_code == 429):
                await self._sleep_backoff(attempt, r.headers.get("Retry-After"))
                attempt += 1
                continue
            if r.status_code >= 400:
                raise UpstreamError(r.status_code, self._safe_error(r))
            if r.status_code == 204 or not r.content:
                return None
            return r.json()

    @staticmethod
    def _safe_error(r: httpx.Response) -> str:
        try:
            b = r.json()
            msg = b.get("message") or b.get("error") or b.get("detail") or str(b)
        except Exception:
            msg = r.text
        return str(msg)[:300]

    async def _sleep_backoff(self, attempt: int, retry_after: str | None) -> None:
        delay = min(30.0, 0.5 * 2 ** attempt) * (0.5 + random.random() / 2)
        if retry_after:
            try:
                delay = max(delay, min(60.0, float(retry_after)))
            except ValueError:
                pass
        await asyncio.sleep(delay)

    # ---- pagination -------------------------------------------------------------------
    async def paginate(self, path: str, *, params: dict[str, Any] | None = None,
                       style: PaginationStyle = "page", page_size: int = 100,
                       items_key: str | None = None, cursor_key: str = "nextToken",
                       cursor_param: str = "nextToken", page_param: str = "page",
                       size_param: str = "limit", offset_param: str = "offset",
                       max_items: int | None = None, max_pages: int | None = None,
                       ) -> tuple[list[Any], bool]:
        """Returns (items, truncated). Bounded by max_items / max_pages."""
        max_items = max_items or self.s.max_items_per_call
        max_pages = max_pages or self.s.max_pages_per_call
        out: list[Any] = []
        truncated = False
        async for items, more in self._pages(path, dict(params or {}), style, page_size, items_key,
                                             cursor_key, cursor_param, page_param, size_param,
                                             offset_param, max_pages):
            out.extend(items)
            if len(out) >= max_items:
                truncated = more or len(out) > max_items
                out = out[:max_items]
                break
            truncated = more  # set if the page budget ends while more data remains
        return out, truncated

    async def _pages(self, path, params, style, size, items_key, cursor_key, cursor_param,
                     page_param, size_param, offset_param, max_pages) -> AsyncIterator[tuple[list[Any], bool]]:
        cursor: str | None = None
        for n in range(max_pages):
            q = dict(params)
            if style == "page":
                q.update({page_param: n + 1, size_param: size})
            elif style == "offset":
                q.update({offset_param: n * size, size_param: size})
            elif style == "cursor":
                q[size_param] = size
                if cursor:
                    q[cursor_param] = cursor
            body = await self.request("GET", path, params=q)
            items = self._extract(body, items_key)
            if style == "none":
                yield items, False
                return
            if style == "cursor":
                cursor = body.get(cursor_key) if isinstance(body, dict) else None
                more = bool(cursor)
            else:
                total = body.get("totalCount") if isinstance(body, dict) else None
                more = (n + 1) * size < total if isinstance(total, int) else len(items) >= size
            yield items, more
            if not more:
                return

    @staticmethod
    def _extract(body: Any, items_key: str | None) -> list[Any]:
        if isinstance(body, list):
            return body
        if isinstance(body, dict):
            if items_key and isinstance(body.get(items_key), list):
                return body[items_key]
            for k in ("items", "data", "results", "records"):
                if isinstance(body.get(k), list):
                    return body[k]
        return [] if body is None else [body]
