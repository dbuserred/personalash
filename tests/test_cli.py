"""CLI parity: API-01, CX-01, CX-03."""
import io
import json


def _cli(client, argv, token):
    from control_plane import cli

    out = io.StringIO()
    code = cli.run(["--token", token, *argv], client=client, out=out)
    text = out.getvalue()
    body = json.loads(text[text.index("{"):])
    return code, body, text


def test_cli_and_console_see_one_operation(client, dev, run, tmp_path, monkeypatch):
    monkeypatch.setenv("CPCTL_CONFIG", str(tmp_path / "cfg.json"))
    from control_plane import cli

    monkeypatch.setattr(cli, "CONFIG", tmp_path / "cfg.json")
    console = client.post("/v1/projects", json={"workspace_id": dev.workspace_id, "name": "web"},
                          headers=dev.headers("console", "same-key")).json()["operation"]
    code, body, text = _cli(client, ["--idempotency-key", "same-key", "projects", "create", "--name", "web",
                                     "--workspace", dev.workspace_id], dev.token)
    assert code == 0 and body["operation"] == console and body["replayed"] is True
    assert "no new work started" in text  # CX-03
    run()
    code, op_cli, _ = _cli(client, ["ops", "wait", console["id"]], dev.token)
    assert op_cli == client.get(f"/v1/operations/{console['id']}", headers=dev.headers("console")).json()
    assert op_cli["state"] == "succeeded"
    code, dry, _ = _cli(client, ["--dry-run", "projects", "create", "--name", "x", "--workspace", dev.workspace_id],
                        dev.token)
    assert dry["estimate"]["label"] == "estimate" and dry["admission"]["allowed"] is True  # CX-05
