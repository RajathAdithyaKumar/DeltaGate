from deltagate.history import History
from deltagate.engine import Finding, Report
from deltagate.models import Snapshot


def test_sqlite_first_seen(tmp_path):
    h = History(tmp_path / "regressions.db")
    initial = Snapshot(account_id="123456789012")
    after = Snapshot(account_id="123456789012", metadata={"revision": 1})
    f = Finding(source="user", target="role", action="iam:CreateUser", resource="*",
                steps=[{"operation": "sts:AssumeRole", "from": "user", "to": "role"}],
                context={"aws:sourceip": "127.0.0.1"}, symbolic_values={})
    report = Report(status="fail", findings=[f])
    first = h.save(initial, after, report)
    h.save(initial, after, report)
    fingerprint = h.fingerprint(f.source, f.target, f.action, f.resource, f.steps)
    seen = h.first_seen(fingerprint)
    assert seen is not None
    assert seen["run_id"] == first
    assert seen["source"] == "user"
    assert h.first_seen("bad-fingerprint") is None
