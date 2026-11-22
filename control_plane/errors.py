class ControlPlaneError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(self, message: str, **details):
        super().__init__(message)
        self.message = message
        self.details = details


class Unauthorized(ControlPlaneError):
    status_code, code = 401, "unauthorized"


class Forbidden(ControlPlaneError):
    status_code, code = 403, "forbidden"


class NotFound(ControlPlaneError):
    status_code, code = 404, "not_found"


class Conflict(ControlPlaneError):
    status_code, code = 409, "conflict"


class PreconditionFailed(ControlPlaneError):
    status_code, code = 412, "precondition_failed"


class QuotaExceeded(ControlPlaneError):
    status_code, code = 422, "quota_exceeded"


class InvalidRequest(ControlPlaneError):
    status_code, code = 422, "invalid_request"
