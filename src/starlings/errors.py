"""Stable, bounded authority API errors.

Only this module owns public messages and default remediation. Callers select a
contract code and may attach narrowly bounded, already-safe structured context.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
import json
import math
from types import MappingProxyType


# The newest minor this package defines, the minors a caller may select, and
# the minor a caller that selects none gets. The authority service's frozen
# surface is the same in 1.0 and 1.1, so each response names the minor its
# caller selected (``InProcessClient(api_version=...)``), never simply the
# newest: a 1.0 caller receives "1.0" in errors and capabilities.
API_VERSION = "1.1"
SUPPORTED_API_VERSIONS = ("1.0", "1.1")
DEFAULT_API_VERSION = "1.0"
SCHEMA_ID = "urn:starlings:authority-api:1"
MAX_RESOURCE_REF_LENGTH = 512
MAX_DETAILS_BYTES = 4096
MAX_DETAILS_DEPTH = 8
MAX_DETAILS_PROPERTIES = 16
MAX_DETAILS_ARRAY_ITEMS = 32
MAX_DETAILS_KEY_LENGTH = 64

_CATALOG = MappingProxyType({
    "policy_denied": ("The request is not authorized by the effective policy.", "review_policy_or_request_approval"),
    "stale_candidate": ("The candidate or expected reference is stale.", "refresh_candidate_and_replan"),
    "stale_review": ("The review does not match the current candidate or reference.", "request_review_for_current_candidate"),
    "failed_check": ("A required check completed unsuccessfully.", "inspect_bounded_evidence_then_revise_candidate"),
    "parked_conflict": ("The operation is parked and needs reconciliation.", "inspect_operation_and_reconcile"),
    "missing_dependency": ("A required task or lane dependency is missing.", "satisfy_or_redeclare_dependency"),
    "expired_authority": ("The authority for this request has expired or was consumed.", "read_operation_handle_or_retry_the_identical_accepted_request"),
    "ambiguous_publication": ("The publication outcome could not be established.", "read_operation_and_reconcile_publication"),
    "idempotency_conflict": ("The idempotency key is already bound to another request.", "use_original_request_or_new_key"),
    "incompatible_version": ("No compatible API version or capability is available.", "upgrade_client_or_negotiate_supported_range"),
    "invalid_request": ("The request is invalid.", "correct_request"),
    "unsupported": ("The requested method or resource is not supported.", "inspect_supported_methods"),
})


def _validate_json(value, depth=0):
    if depth > MAX_DETAILS_DEPTH:
        raise ValueError("error details exceed the maximum nesting depth")
    if value is None or type(value) in (bool, int, str):
        return
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("error details must contain finite JSON numbers")
        return
    if type(value) is list:
        if len(value) > MAX_DETAILS_ARRAY_ITEMS:
            raise ValueError("error detail array exceeds the supported item limit")
        for item in value:
            _validate_json(item, depth + 1)
        return
    if type(value) is dict:
        if len(value) > MAX_DETAILS_PROPERTIES or any(
            type(key) is not str or len(key) > MAX_DETAILS_KEY_LENGTH for key in value
        ):
            raise ValueError("error details exceed the supported object bounds")
        for item in value.values():
            _validate_json(item, depth + 1)
        return
    raise ValueError("error details must contain JSON values")


def _freeze(value):
    if type(value) is dict:
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if type(value) is list:
        return tuple(_freeze(item) for item in value)
    return value


def _thaw(value):
    if isinstance(value, MappingProxyType):
        return {key: _thaw(item) for key, item in value.items()}
    if type(value) is tuple:
        return [_thaw(item) for item in value]
    return value


@dataclass(frozen=True)
class Remediation:
    action: str
    resource_ref: str | None = None

    def to_dict(self):
        value = {"action": self.action}
        if self.resource_ref is not None:
            value["resourceRef"] = self.resource_ref
        return value


@dataclass(frozen=True)
class ApiError:
    code: str
    message: str
    retryable: bool
    remediation: Remediation
    details: dict | None = None
    api_version: str = DEFAULT_API_VERSION

    def __post_init__(self):
        if type(self.code) is not str or self.code not in _CATALOG:
            raise ValueError("unknown authority API error code")
        if self.api_version not in SUPPORTED_API_VERSIONS:
            raise ValueError("unsupported authority API version")
        message, action = _CATALOG[self.code]
        if type(self.message) is not str or self.message != message:
            raise ValueError("authority API error message must come from its stable catalog")
        if type(self.retryable) is not bool or self.retryable is not False:
            raise ValueError("authority API contract errors are nonretryable")
        if not isinstance(self.remediation, Remediation) or self.remediation.action != action:
            raise ValueError("authority API remediation must come from its stable catalog")
        resource_ref = self.remediation.resource_ref
        if resource_ref is not None and (
            type(resource_ref) is not str or not resource_ref or len(resource_ref) > MAX_RESOURCE_REF_LENGTH
        ):
            raise ValueError("error resource reference is invalid or too long")
        if self.details is not None:
            if type(self.details) is not dict:
                raise ValueError("error details must be an object")
            _validate_json(self.details)
            try:
                encoded = json.dumps(self.details, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
            except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
                raise ValueError("error details must be bounded JSON") from exc
            if len(encoded) > MAX_DETAILS_BYTES:
                raise ValueError("error details exceed the supported size limit")
            object.__setattr__(self, "details", _freeze(json.loads(encoded)))

    @classmethod
    def create(cls, code, *, resource_ref=None, details=None):
        try:
            message, action = _CATALOG[code]
        except (KeyError, TypeError) as exc:
            raise ValueError("unknown authority API error code") from exc
        if resource_ref is not None and (
            type(resource_ref) is not str or not resource_ref or len(resource_ref) > MAX_RESOURCE_REF_LENGTH
        ):
            raise ValueError("error resource reference is invalid or too long")
        if details is not None:
            if type(details) is not dict:
                raise ValueError("error details must be an object")
        return cls(code, message, False, Remediation(action, resource_ref), details)

    def for_version(self, api_version):
        """The same error as reported to a connection that selected ``api_version``."""
        if api_version not in SUPPORTED_API_VERSIONS:
            raise ValueError("unsupported authority API version")
        clone = copy.copy(self)
        object.__setattr__(clone, "api_version", api_version)
        return clone

    def to_dict(self):
        value = {
            "code": self.code,
            "message": self.message,
            "retryable": self.retryable,
            "remediation": self.remediation.to_dict(),
            "apiVersion": self.api_version,
            "schemaId": SCHEMA_ID,
        }
        if self.details is not None:
            value["details"] = _thaw(self.details)
        return value


def from_stored(value):
    """Normalize structured and legacy stored terminal errors without writing them back."""
    if type(value) is not dict:
        return ApiError.create("parked_conflict")
    code = value.get("code")
    if type(code) is not str or code not in _CATALOG:
        return ApiError.create("parked_conflict")
    details = value.get("details")
    remediation = value.get("remediation")
    resource_ref = remediation.get("resourceRef") if type(remediation) is dict else None
    try:
        error = ApiError.create(code, resource_ref=resource_ref, details=details)
    except (TypeError, ValueError):
        return ApiError.create("parked_conflict")
    # Messages and actions from historical JSON are deliberately ignored.
    return error


CATALOG = _CATALOG
