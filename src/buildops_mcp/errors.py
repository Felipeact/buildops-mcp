"""Exception types. Messages are safe to show to the model/user (no secrets)."""


class BuildOpsMCPError(Exception):
    """Base class."""


class ConfigError(BuildOpsMCPError):
    pass


class AuthError(BuildOpsMCPError):
    """Caller identity / token problem."""


class ForbiddenError(BuildOpsMCPError):
    """Caller authenticated but lacks the scope or approval."""


class RateLimitedError(BuildOpsMCPError):
    def __init__(self, retry_after: float):
        super().__init__(f"Rate limit exceeded. Retry in {retry_after:.0f}s.")
        self.retry_after = retry_after


class UpstreamError(BuildOpsMCPError):
    """BuildOps API returned an error."""

    def __init__(self, status: int, message: str):
        super().__init__(f"BuildOps API error {status}: {message}")
        self.status = status


class SecurityViolation(BuildOpsMCPError):
    """Blocked by SSRF / path traversal / validation guard."""
