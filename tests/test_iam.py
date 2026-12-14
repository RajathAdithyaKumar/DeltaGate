"""Focused regression tests for evaluator semantics, including vacuous quantifiers."""
import z3
import pytest
from deltagate.iam import Context, IAMEvaluator, condition_expr, policy_decision, glob_match
from deltagate.models import Inconclusive, Principal, Snapshot


def sat(expr):
    s = z3.Solver()
    s.add(expr)
    return s.check() == z3.sat


def rule(effect="Allow", action="iam:*", resource="*", **rest):
    return {"Statement": [{"Effect": effect, "Action": action, "Resource": resource, **rest}]}


def test_explicit_deny_overrides():
    context = Context()
    actor = Principal("arn:aws:iam::123456789012:user/alice", kind="user",
                      policies=[rule(), rule("Deny", "iam:CreateUser")])
    graph = Snapshot(account_id="123456789012", principals={actor.arn: actor})
    assert not sat(IAMEvaluator(graph, context).permitted(actor, "iam:CreateUser", "*"))
    assert sat(IAMEvaluator(graph, context).permitted(actor, "iam:ListRoles", "*"))


def test_boundary_and_session_restrict():
    actor = Principal("arn:aws:iam::123456789012:role/worker", policies=[rule()],
                      boundary=rule(action="iam:ListRoles"),
                      sessions=[rule(action="iam:ListRoles")])
    iam = IAMEvaluator(Snapshot(account_id="123456789012"), Context())
    assert sat(iam.permitted(actor, "iam:ListRoles", "*"))
    assert not sat(iam.permitted(actor, "iam:CreateUser", "*"))


def test_scp_layer_intersection():
    actor = Principal("arn:aws:iam::123456789012:user/test", kind="user", policies=[rule()])
    graph = Snapshot(account_id="123456789012", scp_layers=[[rule(action="iam:ListRoles")]])
    iam = IAMEvaluator(graph, Context())
    assert sat(iam.permitted(actor, "iam:ListRoles", "*"))
    assert not sat(iam.permitted(actor, "iam:CreateUser", "*"))


def test_forall_vacuous_and_forany_missing():
    ctx = Context(fixed={"aws:TagKeys": None})
    yes = condition_expr({"ForAllValues:StringEquals": {"aws:TagKeys": ["env"]}}, ctx, {})
    no = condition_expr({"ForAnyValue:StringEquals": {"aws:TagKeys": ["env"]}}, ctx, {})
    assert sat(yes)
    assert not sat(no)


def test_ifexists_and_negative_absent():
    ctx = Context(fixed={"aws:SourceIp": None})
    assert sat(condition_expr({"StringEqualsIfExists": {"aws:SourceIp": "10.0.0.1"}}, ctx, {}))
    assert sat(condition_expr({"StringNotEquals": {"aws:SourceIp": "10.0.0.1"}}, ctx, {}))
    assert not sat(condition_expr({"StringEquals": {"aws:SourceIp": "10.0.0.1"}}, ctx, {}))


def test_unknown_request_context_is_symbolic():
    ctx = Context()
    e = condition_expr({"StringEquals": {"sts:ExternalId": "partner-123"}}, ctx, {})
    assert sat(e)
    s = z3.Solver()
    s.add(e, ctx.get("sts:ExternalId")[1][0] != "partner-123")
    assert s.check() == z3.unsat


def test_policy_variables_and_notresource():
    ctx = Context(fixed={"aws:username": "alice"})
    pat = "arn:aws:iam::123456789012:user/${aws:username}"
    assert sat(glob_match(ctx.as_str("arn:aws:iam::123456789012:user/alice"), pat, ctx))
    assert not sat(glob_match(ctx.as_str("arn:aws:iam::123456789012:user/bob"), pat, ctx))
    doc = {"Statement": [{"Effect": "Allow", "NotAction": "s3:*",
                          "NotResource": "arn:aws:iam::*:role/*"}]}
    allow, _ = policy_decision([doc], "iam:CreateUser", "arn:aws:iam::123456789012:user/test", ctx, {})
    assert sat(allow)
    deny, _ = policy_decision([doc], "s3:GetObject", "arn:aws:s3:::bucket/key", ctx, {})
    assert not sat(deny)


def test_ip_address_cidr():
    ctx = Context(fixed={"aws:SourceIp": "192.168.1.7"})
    assert sat(condition_expr({"IpAddress": {"aws:SourceIp": "192.168.1.0/24"}}, ctx, {}))
    assert not sat(condition_expr({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, ctx, {}))


def test_unsupported_operator_fails_closed():
    with pytest.raises(Inconclusive):
        condition_expr({"BinaryEquals": {"aws:key": "encoded"}}, Context(), {})


def test_account_root_trust_means_account_delegation():
    actor = Principal("arn:aws:iam::123456789012:user/alice", kind="user",
                      policies=[rule(action="sts:AssumeRole", resource="*")])
    role = Principal("arn:aws:iam::123456789012:role/admin", trust={"Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole",
         "Principal": {"AWS": "arn:aws:iam::123456789012:root"}}]})
    graph = Snapshot(account_id="123456789012", principals={actor.arn: actor, role.arn: role})
    assert sat(IAMEvaluator(graph, Context()).assume(actor, role))


def test_symbolic_resource_is_free_string():
    ctx = Context()
    resource = {"$symbolic": "aws_iam_role_policy.demo.resource"}
    expr = glob_match(ctx.as_str("arn:aws:iam::123456789012:role/Target"), resource, ctx)
    assert sat(expr)
    solver = z3.Solver()
    solver.add(expr, ctx.as_str(resource) != "arn:aws:iam::123456789012:role/Target")
    assert solver.check() == z3.unsat
