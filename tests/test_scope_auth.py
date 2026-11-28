import os
from datetime import datetime, timedelta

import pytest

from orion.assessment.state import Assessment
from orion.core.events import EventBus
from orion.security.approvals import ApprovalManager
from orion.security.audit import AuditLog
from orion.security.authorization import ActionRequest, AuthorizationEngine
from orion.security.emergency_stop import EmergencyStop
from orion.security.scope import Scope, ScopeError, parse_target


# ---- scope ---------------------------------------------------------------
def test_parse_targets():
    assert parse_target("10.0.0.5").kind == "ip"
    assert parse_target("10.0.0.0/24").kind == "network"
    assert parse_target("Example.COM").value == "example.com"
    assert parse_target("https://App.Example.com:8443/x").value == "app.example.com"
    assert parse_target("*.example.com").kind == "wildcard"
    with pytest.raises(ScopeError):
        parse_target("not a target!!")
    with pytest.raises(ScopeError):
        parse_target("")


def test_exclusion_beats_authorization():
    s = Scope()
    s.add_target("10.0.0.0/24")
    s.exclude_target("10.0.0.7")
    assert s.contains("10.0.0.6").in_scope
    assert not s.contains("10.0.0.7").in_scope
    assert not s.contains("10.0.1.1").in_scope


def test_hostnames_are_not_resolved_and_wildcard_excludes_apex():
    s = Scope()
    s.add_target("*.example.com")
    assert s.contains("app.example.com").in_scope
    assert not s.contains("example.com").in_scope
    assert not s.contains("93.184.216.34").in_scope
    assert not s.contains("evilexample.com").in_scope


def test_path_scope_uses_resolved_paths(tmp_path):
    root = tmp_path / "proj"
    (root / "src").mkdir(parents=True)
    s = Scope()
    s.add_target(str(root))
    assert s.contains(str(root / "src")).in_scope
    assert not s.contains(str(root / ".." / "other")).in_scope
    assert not s.contains(str(tmp_path)).in_scope
    s.exclude_target(str(root / "src"))
    assert not s.contains(str(root / "src")).in_scope


def test_scope_roundtrip():
    s = Scope(objective="x")
    s.add_target("10.0.0.1")
    assert Scope.from_dict(s.to_dict()).authorized == s.authorized


# ---- authorization -----------------------------------------------------------
@pytest.fixture
def env(tmp_path):
    a = Assessment("A-1", "test")
    a.scope.add_target(str(tmp_path))
    a.scope.add_target("10.0.0.0/30")
    estop = EmergencyStop()
    eng = AuthorizationEngine(lambda aid: a if aid == "A-1" else None, estop, AuditLog(tmp_path / "audit.jsonl"))
    return a, eng, estop, tmp_path


def req(action, target, source="typed"):
    return ActionRequest("A-1", action, target, {}, source)


def test_denied_until_authorization_confirmed(env):
    a, eng, _, tmp = env
    assert eng.evaluate(req("repo_audit", str(tmp))).code == "not_authorized"
    a.authorized_at = "now"
    assert eng.evaluate(req("repo_audit", str(tmp))).allowed


def test_unknown_actions_are_refused(env):
    a, eng, _, tmp = env
    a.authorized_at = "now"
    for action in ("shell", "exploit", "run_command", "crack_passwords"):
        assert eng.evaluate(req(action, "10.0.0.1")).code == "unknown_action"


def test_out_of_scope_refused_whatever_the_source(env):
    a, eng, _, _ = env
    a.authorized_at = "now"
    for source in ("typed", "voice", "ui", "ai", "agent"):
        d = eng.evaluate(req("discover", "10.9.9.9", source))
        assert not d.allowed and d.code == "out_of_scope"


def test_discovery_needs_approval_but_local_audit_does_not(env):
    a, eng, _, tmp = env
    a.authorized_at = "now"
    assert eng.evaluate(req("discover", "10.0.0.1")).needs_approval
    assert not eng.evaluate(req("repo_audit", str(tmp))).needs_approval


def test_emergency_stop_blocks_everything(env):
    a, eng, estop, tmp = env
    a.authorized_at = "now"
    estop.trigger("test")
    assert eng.evaluate(req("repo_audit", str(tmp))).code == "emergency_stop"
    estop.clear()
    assert eng.evaluate(req("repo_audit", str(tmp))).allowed


def test_category_prohibition_window_and_rate_limit(env):
    a, eng, _, tmp = env
    a.authorized_at = "now"
    a.scope.categories = ["local_audit"]
    assert eng.evaluate(req("discover", "10.0.0.1")).code == "category_not_permitted"
    a.scope.prohibited = ["repo_audit"]
    assert eng.evaluate(req("repo_audit", str(tmp))).code == "prohibited"
    a.scope.prohibited = []
    a.scope.window_end = (datetime.now() - timedelta(hours=1)).isoformat()
    assert eng.evaluate(req("repo_audit", str(tmp))).code == "outside_window"
    a.scope.window_end = None
    a.scope.max_actions_per_minute = 2
    for _ in range(2):
        eng.note_execution("A-1")
    assert eng.evaluate(req("repo_audit", str(tmp))).code == "rate_limited"


def test_ai_and_agents_cannot_resolve_approvals():
    mgr = ApprovalManager()
    ran = []
    ap = mgr.create("discover", "10.0.0.1", "d", "ai", lambda: ran.append(1) or "started")
    for src in ("ai", "agent", "system"):
        ok, _ = mgr.resolve(ap.id, True, src)
        assert not ok
    assert not ran and mgr.pending()
    ok, msg = mgr.resolve(ap.id, True, "typed")
    assert ok and ran == [1]


def test_audit_log_redacts_secrets(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    log.log("x", note='password = "hunter2hunter2"', key="AKIA" + "Q3H7XK2M9ZPLRT4V")
    text = (tmp_path / "a.jsonl").read_text()
    assert "hunter2hunter2" not in text and "Q3H7XK2M9ZPLRT4V" not in text
