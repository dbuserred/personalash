"""cpctl subcommands and the `python -m control_plane` entry points (API-01)."""
import io
import json

import pytest

from control_plane import cli


def _run(client, argv, monkeypatch, tmp_path, token=None):
    monkeypatch.setattr(cli, "CONFIG", tmp_path / "cpctl.json")
    out = io.StringIO()
    code = cli.run((["--token", token] if token else []) + argv, client=client, out=out)
    text = out.getvalue()
    return code, (json.loads(text[text.index("{"):]) if "{" in text else None)


def test_cpctl_end_to_end(client, run, monkeypatch, tmp_path):
    code, body = _run(client, ["signup", "--email", "cli@x.example", "--name", "Cli"], monkeypatch, tmp_path)
    assert code == 0 and (tmp_path / "cpctl.json").exists()  # token saved for later commands
    run()
    code, who = _run(client, ["whoami"], monkeypatch, tmp_path)
    assert code == 0 and who["kind"] == "user"
    code, created = _run(client, ["projects", "create", "--name", "cli-app"], monkeypatch, tmp_path)
    pid = created["project"]["id"]
    run()
    for sub in (["projects", "list"], ["projects", "get", pid], ["projects", "health", pid],
                ["projects", "usage", pid], ["projects", "logs", pid], ["services", "list", pid],
                ["resources", "list", pid], ["limits"]):
        code, body = _run(client, sub, monkeypatch, tmp_path)
        assert code == 0 and body, sub
    code, body = _run(client, ["services", "enable", pid, "auth"], monkeypatch, tmp_path)
    assert code == 0 and body["operation"]["type"] == "service.enable"
    code, body = _run(client, ["branches", "create", pid, "--name", "feat", "--ttl", "600"], monkeypatch, tmp_path)
    assert code == 0 and body["resource"]["kind"] == "branch"
    op = body["operation"]["id"]
    code, body = _run(client, ["ops", "get", op], monkeypatch, tmp_path)
    assert code == 0 and body["id"] == op
    code, body = _run(client, ["ops", "cancel", op], monkeypatch, tmp_path)
    assert code == 0 and body["state"] == "cancelled"
    run()
    for action in ("suspend", "resume"):
        code, body = _run(client, ["projects", action, pid], monkeypatch, tmp_path)
        assert code == 0
        run()
    code, body = _run(client, ["projects", "delete", pid], monkeypatch, tmp_path)
    assert code == 0 and body["operation"]["type"] == "project.delete"


def test_cpctl_reports_refusals_with_a_non_zero_exit(client, dev, monkeypatch, tmp_path):
    code, body = _run(client, ["projects", "get", "prj_" + "0" * 20], monkeypatch, tmp_path, token=dev.token)
    assert code == 1 and body["error"]["code"] == "not_found"


def test_module_entry_points(tmp_path, monkeypatch, capsys):
    from control_plane.__main__ import main

    monkeypatch.setenv("CP_DATABASE_URL", f"sqlite:///{tmp_path}/m.db")
    main(["migrate"])
    assert "migrate: ok" in capsys.readouterr().out
    main(["downgrade", "0002"])
    assert "downgrade: ok" in capsys.readouterr().out
    main(["digest"])
    assert len(capsys.readouterr().out.strip()) == 64
    main(["migrate"])
    capsys.readouterr()
    report_target = f"sqlite:///{tmp_path}/rebuilt.db"
    main(["rebuild", f"sqlite:///{tmp_path}/m.db", report_target])
    assert json.loads(capsys.readouterr().out)["confirmed_writes_match"] is True
    for bad in (["downgrade"], ["rebuild", "x"], ["drill", "nope"], ["unknown-command"]):
        with pytest.raises(SystemExit):
            main(bad)
    monkeypatch.delenv("CP_ADMIN_TOKEN", raising=False)
    with pytest.raises(SystemExit, match="CP_ADMIN_TOKEN"):
        main(["serve"])


def test_drill_entry_point_records_a_result(tmp_path, monkeypatch, capsys):
    from control_plane.__main__ import main

    monkeypatch.setenv("CP_DATABASE_URL", f"sqlite:///{tmp_path}/d.db")
    monkeypatch.setenv("CP_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CP_CONTROLLER_INTERVAL", "0")
    with pytest.raises(SystemExit) as e:
        main(["drill", "zone_loss"])
    assert e.value.code == 0 and json.loads(capsys.readouterr().out)["passed"] is True
