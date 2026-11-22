def test_signup_to_query_ready_postgres(client, dev, run):
    t = client.get(f"/v1/tenants/{dev.tenant_id}", headers=dev.h).json()
    assert t["state"] == "ready", t
    pid, op_id = dev.create_project("shop", run=run)
    op = dev.op(op_id)
    assert op["state"] == "succeeded", op
    proj = client.get(f"/v1/projects/{pid}", headers=dev.h).json()
    assert proj["state"] == "ready"
    ep = dev.one(pid, "endpoint")
    assert ep["state"] == "ready" and ep["outputs"]["host"].startswith("ep-")
