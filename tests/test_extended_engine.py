"""Z3 execution regressions (run with pip install -e '.[dev]')."""
import pytest
import z3
from deltagate.engine import Goal, compare
from deltagate.iam import Context, IAMEvaluator
from deltagate.models import Principal, Snapshot
from deltagate.catalog import sensitive_goals, service_arguments

ACCOUNT = "123456789012"
USR = f"arn:aws:iam::{ACCOUNT}:user/attacker"
TARGET = f"arn:aws:iam::{ACCOUNT}:user/privileged"
GOAL = Goal("iam:CreateRole", f"arn:aws:iam::{ACCOUNT}:role/demo")


def policy(action, resource="*"):
    return {"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}


def test_create_access_key_chain_is_a_delta():
    source = Principal(USR, kind="user", policies=[])
    user = Principal(TARGET, kind="user", policies=[policy("iam:CreateRole")])
    before = Snapshot(account_id=ACCOUNT, principals={USR:source, TARGET:user})
    after = Snapshot.from_dict(before.to_dict())
    after.principals[USR].policies.append(policy("iam:CreateAccessKey", TARGET))
    report = compare(before, after, [GOAL], depth=1)
    assert report.status == "fail"
    assert any("CreateAccessKey" in step["operation"] for f in report.findings for step in f.steps)


def test_self_policy_mutation_detected_and_boundary_blocks():
    src = Principal(USR, kind="user", policies=[])
    b = Snapshot(account_id=ACCOUNT, principals={USR:src})
    a = Snapshot.from_dict(b.to_dict())
    a.principals[USR].policies.append(policy("iam:PutUserPolicy", USR))
    assert compare(b, a, [GOAL], depth=0).status == "fail"
    b.principals[USR].boundary = policy("iam:PutUserPolicy", USR)
    a.principals[USR].boundary = policy("iam:PutUserPolicy", USR)
    assert compare(b, a, [GOAL], depth=0).status == "pass"


def test_notprincipal_deny_with_boundary_blocks():
    src = Principal(USR, kind="user", policies=[policy("s3:GetObject")],
                    boundary=policy("s3:GetObject"))
    graph = Snapshot(account_id=ACCOUNT, principals={USR:src})
    resource = "arn:aws:s3:::example/object"
    policy_doc = {"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource":"*"},
        {"Effect": "Deny", "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:user/other"},
         "Action": "s3:GetObject", "Resource": "*"}]}
    expr = IAMEvaluator(graph, Context()).permitted(src, "s3:GetObject", resource,
                                                      resource_policy=policy_doc)
    solver = z3.Solver(); solver.add(expr)
    assert solver.check() == z3.unsat


def test_cross_account_assume_requires_source_and_trust():
    other = "222222222222"
    target = f"arn:aws:iam::{other}:role/audit"
    src = Principal(USR, kind="user", policies=[policy("sts:AssumeRole", target)])
    role = Principal(target, kind="role", trust={"Statement":[{
        "Effect":"Allow", "Principal":{"AWS":USR}, "Action":"sts:AssumeRole"}]},
        policies=[policy("iam:CreateRole")])
    graph = Snapshot(account_id=ACCOUNT, principals={USR:src,target:role},
        scp_by_account={ACCOUNT:[], other:[]}, rcp_by_account={other:[]})
    solver = z3.Solver(); solver.add(IAMEvaluator(graph, Context()).assume(src, role))
    assert solver.check() == z3.sat
    src.policies = []
    solver = z3.Solver(); solver.add(IAMEvaluator(graph, Context()).assume(src, role))
    assert solver.check() == z3.unsat


def test_service_routes_require_complete_inputs():
    with pytest.raises(Exception):
        service_arguments({"kind":"ecs", "resource_arn":"arn:aws:ecs:x:y:task/foo"})
    svc, requirements = service_arguments({"kind":"ecs",
        "resource_arn":"arn:aws:ecs:us-east-1:123456789012:task/cluster/task-id",
        "create_resource_arn":"*", "mandatory_resource_arn":"*"})
    assert len(requirements) == 3


def test_catalog_contains_specific_resources():
    b = Snapshot(account_id=ACCOUNT, principals={USR:Principal(USR, kind="user")})
    assert any(g.action == "iam:CreateAccessKey" and g.resource == USR for g in sensitive_goals(b))


def test_root_trust_is_delegation_not_implicit_grant():
    role_arn = f"arn:aws:iam::{ACCOUNT}:role/Auditor"
    source = Principal(USR, kind="user", policies=[])
    role = Principal(role_arn, trust={"Statement":[{
        "Effect":"Allow", "Action":"sts:AssumeRole",
        "Principal":{"AWS":f"arn:aws:iam::{ACCOUNT}:root"}}]})
    graph = Snapshot(account_id=ACCOUNT, principals={USR:source,role_arn:role})
    solver=z3.Solver(); solver.add(IAMEvaluator(graph, Context()).assume(source,role))
    assert solver.check()==z3.unsat
    source.policies.append(policy("sts:AssumeRole", role_arn))
    solver=z3.Solver(); solver.add(IAMEvaluator(graph, Context()).assume(source,role))
    assert solver.check()==z3.sat
