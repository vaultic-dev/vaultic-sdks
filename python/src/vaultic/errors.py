from __future__ import annotations

from typing import Any, Optional


class VaulticError(Exception):
    """Base class for everything the SDK raises. Messages never contain secret values."""

    def __init__(self, message: str, status: Optional[int] = None, details: Optional[dict] = None):
        super().__init__(message)
        self.status = status
        self.details = details


class NotFoundError(VaulticError): ...
class ForbiddenError(VaulticError): ...
class AuthenticationError(VaulticError): ...
class GoneError(VaulticError):
    """410: the previous value's grace window expired (or it was never rotated)."""
class PlanUpgradeRequiredError(VaulticError): ...
class NetworkError(VaulticError): ...


def error_from_response(status: int, body: Any) -> VaulticError:
    data = dict(body) if isinstance(body, dict) else {}
    message = data.pop("error", None)
    if not isinstance(message, str):
        message = f"Request failed with status {status}"
    details = data or None
    if status == 404:
        return NotFoundError(message, status, details)
    if status == 410:
        return GoneError(message, status, details)
    if status == 401:
        return AuthenticationError(message, status, details)
    if status == 403:
        if details and "requiredPlan" in details:
            return PlanUpgradeRequiredError(message, status, details)
        return ForbiddenError(message, status, details)
    return VaulticError(message, status, details)
