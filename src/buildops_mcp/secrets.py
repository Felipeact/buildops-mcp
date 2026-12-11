"""Secrets-manager abstraction. Secrets are never hardcoded or put in container env
in production: use the file (mounted by your orchestrator from a vault), aws or vault backend.
The ``env`` backend exists for local development only and logs a warning."""
from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Protocol

import httpx

from .errors import ConfigError

log = logging.getLogger(__name__)


class SecretProvider(Protocol):
    def get(self, name: str) -> str: ...


class EnvSecretProvider:
    def __init__(self) -> None:
        log.warning("secrets backend 'env' is for local development only")

    def get(self, name: str) -> str:
        v = os.environ.get(name) or os.environ.get(name.upper())
        if not v:
            raise ConfigError(f"secret {name!r} not set")
        return v


class FileSecretProvider:
    """Reads one secret per file from a directory (Docker/K8s secrets, Vault agent sink)."""

    def __init__(self, base_dir: str) -> None:
        self.base = Path(base_dir).resolve()

    def get(self, name: str) -> str:
        target = (self.base / name).resolve()
        if not target.is_relative_to(self.base):  # path traversal guard
            raise ConfigError("invalid secret name")
        if not target.is_file():
            raise ConfigError(f"secret {name!r} not found")
        return target.read_text(encoding="utf-8").strip()


class AwsSecretsManagerProvider:
    def __init__(self, prefix: str = "", region: str | None = None) -> None:
        try:
            import boto3  # type: ignore
        except ImportError as e:  # pragma: no cover
            raise ConfigError("install buildops-mcp[aws] to use the aws backend") from e
        self._c = boto3.client("secretsmanager", region_name=region)
        self._prefix = prefix

    def get(self, name: str) -> str:  # pragma: no cover - needs AWS
        return self._c.get_secret_value(SecretId=f"{self._prefix}{name}")["SecretString"]


class VaultKV2Provider:
    """HashiCorp Vault KV v2 over HTTPS. Token comes from a file (Vault agent)."""

    def __init__(self, addr: str, mount: str, token_file: str) -> None:
        if not addr.startswith("https://"):
            raise ConfigError("Vault address must be https")
        self.addr, self.mount = addr.rstrip("/"), mount.strip("/")
        self.token = Path(token_file).read_text().strip()

    def get(self, name: str) -> str:  # pragma: no cover - needs Vault
        r = httpx.get(
            f"{self.addr}/v1/{self.mount}/data/{name}",
            headers={"X-Vault-Token": self.token},
            timeout=10,
            follow_redirects=False,
        )
        r.raise_for_status()
        return r.json()["data"]["data"]["value"]


def build_secret_provider(backend: str, *, secrets_dir: str, aws_prefix: str, vault_addr: str,
                          vault_mount: str, vault_token_file: str) -> SecretProvider:
    if backend == "env":
        return EnvSecretProvider()
    if backend == "file":
        return FileSecretProvider(secrets_dir)
    if backend == "aws":
        return AwsSecretsManagerProvider(prefix=aws_prefix)
    if backend == "vault":
        return VaultKV2Provider(vault_addr, vault_mount, vault_token_file)
    raise ConfigError(f"unknown secrets backend {backend!r}")
