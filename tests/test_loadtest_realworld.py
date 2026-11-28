"""The real-world load test's model of the fleet (loadtest/realworld.py) and its engine stand-in."""
import random
import statistics

import pytest

from loadtest.fleet_controller import FleetPostgres
from loadtest.realworld import (
    calibrate,
    db_quota,
    lognormal,
    selection_weight,
    tenant_sizes,
)
from loadtest.seed import endpoint_password


def test_tenant_sizes_sum_exactly_and_follow_a_power_law():
    sizes = tenant_sizes(1_000_000, 10_000, 0.9)
    assert len(sizes) == 10_000 and sum(sizes) == 1_000_000
    assert min(sizes) >= 1
    assert sizes == sorted(sizes, reverse=True)
    # a few very large tenants (a database per customer), most small
    assert sizes[0] > 50_000
    assert statistics.median(sizes) < 100
    assert sum(sizes[:100]) > 0.3 * 1_000_000


@pytest.mark.parametrize("total,tenants", [(10, 10), (101, 7), (10_000, 100)])
def test_tenant_sizes_edge_cases(total, tenants):
    sizes = tenant_sizes(total, tenants, 1.2)
    assert sum(sizes) == total and min(sizes) >= 1


def test_tenant_sizes_need_one_database_per_tenant():
    with pytest.raises(ValueError):
        tenant_sizes(5, 10, 0.9)


def test_calibration_hits_the_target_concurrency():
    sizes = tenant_sizes(1_000_000, 10_000, 0.9)
    c = calibrate(sizes, 500, 2_400)
    w = [selection_weight(s) for s in sizes]
    expected = 500 * sum(wi * db_quota(s, c) for wi, s in zip(w, sizes)) / sum(w)
    assert 2_300 <= expected <= 2_500


def test_db_quota_is_within_the_tenant():
    assert db_quota(1, 5.0) == 1
    assert db_quota(10_000, 0.5) == 50
    assert db_quota(4, 100.0) == 4


def test_lognormal_is_clamped():
    rng = random.Random(1)
    xs = [lognormal(rng, 60, hi=360) for _ in range(5_000)]
    assert min(xs) >= 1 and max(xs) <= 360
    assert 45 < statistics.median(xs) < 75


def test_endpoint_passwords_are_derived_per_endpoint():
    k = b"k" * 32
    assert endpoint_password(k, "res_a") == endpoint_password(k, "res_a")
    assert endpoint_password(k, "res_a") != endpoint_password(k, "res_b")
    assert endpoint_password(b"x" * 32, "res_a") != endpoint_password(k, "res_a")


def test_fleet_engine_knows_seeded_databases_suspended_until_resumed():
    pg = FleetPostgres()
    assert pg.role_state("e_seeded") == (True, False)  # present, no login: suspended
    pg.set_login("e_seeded", True)
    assert pg.role_state("e_seeded") == (True, True)
    pg.set_login("e_seeded", False)
    assert pg.role_state("e_seeded") == (True, False)
    assert pg.database_exists("b_seeded")
