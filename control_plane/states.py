"""The published resource state set and its allowed transitions (API-08).

Engines map their internal states onto this set through their adapter manifest. `deleted` is
not part of the published set: it marks a record kept for lineage after the resource is gone
(Mercury: "immutable resource IDs and lineage stay queryable after compute is gone").
"""
from __future__ import annotations

from . import clock
from .errors import IllegalTransition

PUBLISHED_STATES = (
    "creating", "ready", "updating", "scaling", "suspending", "suspended", "resuming",
    "degraded", "unavailable", "deleting", "failed",
)
TERMINAL = "deleted"

TRANSITIONS: dict[str, frozenset[str]] = {
    "creating": frozenset({"ready", "failed", "deleting"}),
    "ready": frozenset({"updating", "scaling", "suspending", "degraded", "unavailable", "deleting"}),
    "updating": frozenset({"ready", "failed", "degraded", "deleting"}),
    "scaling": frozenset({"ready", "failed", "degraded"}),
    "suspending": frozenset({"suspended", "failed", "ready"}),
    "suspended": frozenset({"resuming", "deleting", "updating"}),
    # A resume refused for limits or budget goes back to suspended, having allocated nothing.
    "resuming": frozenset({"ready", "failed", "suspended"}),
    "degraded": frozenset({"ready", "unavailable", "updating", "scaling", "suspending", "deleting", "failed"}),
    "unavailable": frozenset({"ready", "degraded", "resuming", "deleting", "failed"}),
    "deleting": frozenset({TERMINAL, "failed"}),
    "failed": frozenset({"creating", "updating", "deleting", "ready"}),
}

# States in which a compute resource holds capacity and accrues compute usage.
ACTIVE_COMPUTE = frozenset({"ready", "updating", "scaling", "degraded", "suspending"})


def can_transition(src: str, dst: str) -> bool:
    return src == dst or dst in TRANSITIONS.get(src, frozenset())


def transition(obj, dst: str, reason: str | None = None) -> None:
    """Move a resource or project to `dst`, refusing any transition the set does not allow."""
    src = obj.state
    if src == dst:
        if reason is not None:
            obj.state_reason = reason
        return
    if not can_transition(src, dst):
        raise IllegalTransition(f"{src} -> {dst} is not an allowed transition",
                                scope=getattr(obj, "id", None),
                                next_step="Wait for the in-flight operation to finish.")
    obj.state = dst
    obj.state_reason = reason
    obj.state_changed_at = clock.now()


def published() -> dict:
    return {"states": list(PUBLISHED_STATES),
            "transitions": {k: sorted(v) for k, v in TRANSITIONS.items()},
            "lineage_only": TERMINAL}
