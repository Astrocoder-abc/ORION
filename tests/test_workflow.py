import os
import time

import pytest

from orion.core.application import Application
from orion.evidence.models import Status


@pytest.fixture
def app(tmp_path):
    a = Application(data_dir=tmp_path / "data")
    a.start()
    yield a
    a.shutdown()


AWS = "AKIA" + "Q3H7XK2M9ZPLRT4V"


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    (r / "app.py").write_text(f'KEY = "{AWS}"\nprint("hi")\n')
    (r / "requirements.txt").write_text("flask>=2.0\nrequests==2.31.0\n")
    (r / ".env").write_text("A=1\n")
    (r / "Dockerfile").write_text("FROM python:3.12\nCMD python app.py\n")
    (r / "package.json").write_text('{"dependencies": {"left-pad": "*"}}')
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text(f'K = "{AWS}"\n')
    try:
        os.symlink(outside, r / "link")
    except OSError:
        pass
    return r


def wait(app, n=1, timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if app.tasks.list() and len(app.tasks.list()) >= n and not app.tasks.active():
            return
        time.sleep(0.05)
    raise AssertionError("tasks did not finish")


def authorize(app, repo):
    app.submit_command("new assessment audit repo")
    assert app.submit_command(f"scope add {repo}").ok
    return app.submit_command("confirm authorization")


def test_nothing_runs_before_authorization(app, repo):
    app.submit_command("new assessment x")
    app.submit_command(f"scope add {repo}")
    r = app.submit_command("audit")
    assert not r.ok and "not been confirmed" in r.message
    assert not app.tasks.list()


def test_voice_cannot_confirm_authorization(app, repo):
    app.submit_command("new assessment x")
    app.submit_command(f"scope add {repo}")
    r = app.submit_command("confirm authorization", "voice")
    assert not r.ok and not app.assessments.current.authorized
    assert app.submit_command("confirm authorization", "typed").ok


def test_scope_change_revokes_authorization(app, repo, tmp_path):
    assert authorize(app, repo).ok
    app.submit_command(f"scope add {tmp_path}")
    assert not app.assessments.current.authorized


def test_audit_finds_issues_and_never_stores_secrets(app, repo):
    assert authorize(app, repo).ok
    assert app.submit_command("audit").ok
    wait(app)
    a = app.assessments.current
    fs = app.store.findings(a.id)
    rules = {f.rule_id for f in fs}
    assert {"secret_aws_access_key_id", "sensitive_file", "unpinned_python_deps", "docker_root_user",
            "npm_wildcard_version", "missing_lockfile"} <= rules
    aws = next(f for f in fs if f.rule_id == "secret_aws_access_key_id")
    assert aws.status == Status.POTENTIAL.value          # a pattern match is not proof
    assert all(f.status != Status.CONFIRMED.value for f in fs if f.rule_id.startswith("secret_"))
    # the symlinked outside folder must not have been read
    assert not any("secret.py" in f.asset for f in fs)
    # secret value must be absent from the db, artifacts and reports
    md, js = app.generate_report()
    blob = md.read_text() + js.read_text() + (app.data_dir / "orion.db").read_bytes().decode("latin-1")
    assert "Q3H7XK2M9ZPLRT4V" not in blob
    assert "NOT_TESTED" in md.read_text().upper().replace(" ", "_")


def test_audit_target_outside_scope_is_refused(app, repo, tmp_path):
    assert authorize(app, repo).ok
    other = tmp_path / "other"
    other.mkdir()
    r = app.submit_command(f"audit {other}")
    assert not r.ok and "not within" in r.message
    assert not app.tasks.list()


def test_discovery_requires_approval_and_reports_missing_tool(app, repo):
    app.submit_command("new assessment net")
    app.submit_command("scope add 127.0.0.1")
    app.submit_command("confirm authorization")
    r = app.submit_command("discover 127.0.0.1")
    assert r.ok and "AP-1" in r.message and not app.tasks.list()      # waiting, nothing started
    ok, _ = app.approvals.resolve("AP-1", True, "typed")
    assert ok
    wait(app)
    a = app.assessments.current
    checks = app.store.checks(a.id)
    task = app.tasks.list()[0]
    if app.registry.get("nmap").installed:
        assert task.state in ("completed", "failed")
    else:
        assert task.state == "failed" and "nmap" in task.message
        assert any(c["status"] == "not_tested" and "nmap" in c["tool"] for c in checks)
        assert app.store.findings(a.id) == []                         # no invented results


def test_emergency_stop_blocks_new_work_and_is_reported(app, repo):
    assert authorize(app, repo).ok
    msg = app.emergency_stop("test")
    assert "EMERGENCY STOP" in msg
    r = app.submit_command("audit")
    assert not r.ok and "emergency stop" in r.message
    app.submit_command("resume operations")
    assert app.submit_command("audit").ok


def test_simulate_then_go_ahead(app, repo):
    assert authorize(app, repo).ok
    r = app.submit_command(f"simulate audit repository {repo}")
    assert "Nothing has been touched" in r.message and not app.tasks.list()
    assert app.submit_command("go ahead").ok
    wait(app)
    assert app.store.findings(app.assessments.current.id)
    assert not app.submit_command("go ahead").ok                       # one-shot


def test_retest_marks_fixed_issue_verified(app, repo):
    assert authorize(app, repo).ok
    app.submit_command("audit")
    wait(app, 1)
    (repo / "Dockerfile").write_text("FROM python:3.12\nUSER app\nCMD python app.py\n")
    assert app.submit_command("retest").ok
    wait(app, 2)
    a = app.assessments.current
    fs = {f.rule_id: f for f in app.store.findings(a.id)}
    assert fs["docker_root_user"].status == Status.RETESTED_VERIFIED.value
    assert fs["docker_root_user"].retests[-1]["result"] == "not_reproduced"
    assert fs["secret_aws_access_key_id"].retests[-1]["result"] == "reproduced"
    assert fs["secret_aws_access_key_id"].status == Status.POTENTIAL.value


def test_report_without_completed_checks_does_not_claim_safety(app, repo):
    assert authorize(app, repo).ok
    md, _ = app.generate_report()
    text = md.read_text()
    assert "not evidence that the targets are secure" in text
    assert "No check has completed" in text


def test_explain_finding_uses_rules_provider(app, repo):
    assert authorize(app, repo).ok
    app.submit_command("audit")
    wait(app)
    r = app.submit_command("explain finding 1")
    assert r.ok and "How to fix it" in r.message


def test_state_persists_across_restart(app, repo, tmp_path):
    assert authorize(app, repo).ok
    app.submit_command("audit")
    wait(app)
    aid = app.assessments.current.id
    app.shutdown()
    again = Application(data_dir=tmp_path / "data")
    assert again.assessments.current.id == aid and again.store.findings(aid)
    again.shutdown()
