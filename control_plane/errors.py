"""Every refusal names its scope, its reason and the next step (CX-02)."""
from __future__ import annotations


class ControlPlaneError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(self, message: str, *, scope: str | None = None, next_step: str | None = None,
                 retry_after: float | None = None, **details):
        super().__init__(message)
        self.message = message
        self.scope = scope
        self.next_step = next_step
        self.retry_after = retry_after
        self.details = details

    def body(self, request_id: str | None = None) -> dict:
        return {"error": {
            "code": self.code, "message": self.message, "scope": self.scope,
            "reason": self.message, "next_step": self.next_step,
            "retryable": self.retry_after is not None or self.code in ("throttled", "capacity_exhausted"),
            "details": self.details, "request_id": request_id,
        }}


class Unauthorized(ControlPlaneError):
    status_code, code = 401, "unauthorized"


class Forbidden(ControlPlaneError):
    status_code, code = 403, "forbidden"


class NotFound(ControlPlaneError):
    status_code, code = 404, "not_found"


class Conflict(ControlPlaneError):
    status_code, code = 409, "conflict"


class ProjectPaused(Conflict):
    """A Strata project paused for inactivity (strata/inactivity.py): nothing wakes it but a restore."""
    code = "project_paused"


class IdempotencyMismatch(ControlPlaneError):
    status_code, code = 422, "idempotency_key_reused"


class PreconditionFailed(ControlPlaneError):
    status_code, code = 412, "precondition_failed"


class InvalidRequest(ControlPlaneError):
    status_code, code = 422, "invalid_request"


class PayloadTooLarge(ControlPlaneError):
    status_code, code = 413, "payload_too_large"


class QuotaExceeded(ControlPlaneError):
    status_code, code = 429, "quota_exceeded"


class ResumesBusy(QuotaExceeded):
    """A tenant is already waking as many computes as its plan allows at once. A wake already
    accepted waits for a slot in arrival order rather than failing (workflows.resume_one)."""


class LimitReached(ControlPlaneError):
    """A count limit that waiting doesn't lift, such as an account's Free organizations
    (limits.check_free_orgs). 403, not 429: clients that retry 429 must not retry this."""
    status_code, code = 403, "limit_reached"


class Throttled(ControlPlaneError):
    status_code, code = 429, "throttled"


class AdmissionDenied(ControlPlaneError):
    """Chargeable work refused for a cap, budget or allowance. Nothing was allocated."""
    status_code, code = 402, "admission_denied"


class CapacityExhausted(ControlPlaneError):
    status_code, code = 503, "capacity_exhausted"


class Unavailable(ControlPlaneError):
    """A dependency needed to do this safely is impaired; nothing was changed (HA-06)."""
    status_code, code = 503, "unavailable"


class KeyUnavailable(ControlPlaneError):
    """The tenant's customer-managed key is refused or unreachable, so its data can't be read (CMP-02)."""
    status_code, code = 403, "customer_key_unavailable"


class Unsupported(ControlPlaneError):
    status_code, code = 501, "unsupported"


class IllegalTransition(ControlPlaneError):
    status_code, code = 409, "illegal_transition"


# Failures inside workflows ---------------------------------------------------------------

class StepError(Exception):
    """Raised by a workflow step. `failure_class` is published on the operation (API-03)."""

    retryable = True

    def __init__(self, message: str, failure_class: str = "dependency", next_step: str | None = None):
        super().__init__(message)
        self.failure_class = failure_class
        self.next_step = next_step


class PermanentStepError(StepError):
    retryable = False
