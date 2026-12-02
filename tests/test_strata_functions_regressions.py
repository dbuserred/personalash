"""Regressions in Strata Functions (control_plane/strata/functions/service.py): a function made
again under a deleted function's name is a new function, with its own deploy operations."""
from control_plane.models import Operation
from tests.test_strata_aws import aapp, ac, world  # noqa: F401
from tests.test_strata_functions import F, aws, cfg, connected, create, stub_create  # noqa: F401


def test_bh_recreate_function_with_same_name_after_delete(ac, aapp, world, aws):
    pid, h = connected(ac, aws, world)
    stub_create(aws, pid, "hello")
    r = create(ac, pid, h, template="hello")
    assert r.json()["operation"]["state"] == "succeeded", r.text
    first_op = r.json()["operation"]["id"]
    lam = aws.stub("lambda")
    n = F.aws_name(pid, "hello")
    lam.add_response("get_function", {"Configuration": cfg(pid, "hello"), "Tags": {"strata-project": pid}})
    lam.add_response("delete_function", {}, {"FunctionName": n})
    r = ac.delete(f"/strata/v1/projects/{pid}/functions/hello", headers=h)
    assert r.status_code == 202 and r.json()["operation"]["state"] == "succeeded", r.text
    # The same function again (same name, same template): a new function, a new deploy.
    stub_create(aws, pid, "hello")
    r = create(ac, pid, h, template="hello")
    assert r.status_code == 202, r.text
    assert r.json()["operation"]["state"] == "succeeded", r.text
    assert r.json()["operation"]["id"] != first_op
    with aapp.state.platform.sessions() as db:
        keys = {o.idempotency_key for o in db.query(Operation).filter(Operation.project_id == pid)
                if o.idempotency_key and o.idempotency_key.startswith("functions:")}
    assert len(keys) == 3, keys  # deploy, delete, deploy: three keys, none shared
