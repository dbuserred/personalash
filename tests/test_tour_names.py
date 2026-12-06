"""The guided tour's own tenant names (demo/tour.py), checked without running the tour."""
from pathlib import Path


def test_tour_tenant_names_are_long_enough_and_cleanup_still_finds_the_old_ones():
    # An offboarded tenant keeps its name. With a 4-hex suffix, a new Acme met a name an earlier
    # run left behind ("409 that name is unavailable", staging 2026-12-06); now 8.
    import importlib.util

    spec = importlib.util.spec_from_file_location("tour_under_test", Path(__file__).parent.parent / "demo/tour.py")
    tour = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tour)
    src = (Path(__file__).parent.parent / "demo/tour.py").read_text()
    assert 'slug = f"acme-{uuid.uuid4().hex[:8]}"' in src
    for name in ("acme-20c8", "acme-1a2b3c4d", "dana-abcdef-123456"):
        assert tour.TOUR_TENANT.match(name), name          # old and new tour tenants are cleaned up
    for name in ("acme-corp", "acme-123456", "acme", "acme-1a2b3c4d5", "my-acme-20c8"):
        assert not tour.TOUR_TENANT.match(name), name      # nothing else is
