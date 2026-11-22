"""Seeded randomized checks of invariants that example tests can miss."""
import random
from datetime import timedelta

import pytest
from sqlalchemy import select

from control_plane import clock, errors
from control_plane.models import LedgerEntry
from control_plane.states import PUBLISHED_STATES, TERMINAL, TRANSITIONS, can_transition, transition


class _Obj:
    def __init__(self, state):
        self.state, self.state_reason, self.state_changed_at, self.id = state, None, None, "res_x"


@pytest.mark.parametrize("seed", range(5))
def test_random_walks_never_take_a_disallowed_transition(seed):
    """API-08: from any state, an allowed move succeeds and a disallowed one is refused, unchanged."""
    rng = random.Random(seed)
    targets = list(PUBLISHED_STATES) + [TERMINAL]
    o = _Obj("creating")
    for _ in range(500):
        dst = rng.choice(targets)
        before = o.state
        if before == TERMINAL:
            break
        if can_transition(before, dst):
            transition(o, dst)
            assert o.state == dst
        else:
            with pytest.raises(errors.IllegalTransition):
                transition(o, dst)
            assert o.state == before
    assert set(TRANSITIONS) == set(PUBLISHED_STATES)


@pytest.mark.parametrize("seed", range(3))
def test_ledger_replay_is_identical_for_random_event_streams(dev, platform, seed):
    """FIN-01: any stream of events, duplicates, late and skewed ones included, rebuilds to the same ledger."""
    rng = random.Random(seed)
    led = platform.ledger
    now = clock.now()
    with platform.sessions() as db:
        led.finalize(db, dev.tenant_id, (now.replace(day=1) - timedelta(days=1)).strftime("%Y-%m"))
        for i in range(200):
            eid = f"e{rng.randrange(120)}"  # plenty of duplicates
            when = now + timedelta(minutes=rng.choice([-60 * 24 * 40, -30, 0, 10]))  # late, normal, skewed
            led.record(db, event_id=eid, tenant_id=dev.tenant_id, service="data_api", unit="data_api.requests",
                       quantity=rng.randrange(1, 1000), region="us-east-1", isolation="shared", occurred_at=when)
        db.commit()
        snap = sorted((e.event_id, e.quantity, e.amount, e.period, e.adjustment, e.skew_flagged)
                      for e in db.scalars(select(LedgerEntry).where(LedgerEntry.tenant_id == dev.tenant_id)))
        led.rebuild(db, dev.tenant_id)
        db.commit()
        again = sorted((e.event_id, e.quantity, e.amount, e.period, e.adjustment, e.skew_flagged)
                       for e in db.scalars(select(LedgerEntry).where(LedgerEntry.tenant_id == dev.tenant_id)))
    assert snap == again and len({s[0] for s in snap}) == len(snap)  # one billing effect per event
