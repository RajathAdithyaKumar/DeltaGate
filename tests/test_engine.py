"""Thirty safe/escalating Terraform policy and trust variants."""
import pytest
from deltagate.engine import Goal, compare
from deltagate.models import Snapshot
from deltagate.terraform import project

GOAL = Goal("iam:CreateUser", "arn:aws:iam::123456789012:user/deltagate-probe")


@pytest.mark.parametrize("scenario", range(30))
def test_corpus_variant(corpus, scenario):
    spec = corpus[scenario]
    before = Snapshot.from_dict(spec["baseline"])
    good = project(before, spec["safe_plan"])
    bad = project(before, spec["escalating_plan"])
    safe = compare(before, good, [GOAL], depth=2)
    risky = compare(before, bad, [GOAL], depth=2)
    assert safe.status == "pass", (spec["scenario"], safe.to_dict())
    assert risky.status == "fail", (spec["scenario"], risky.to_dict())
    assert any(item.steps for item in risky.findings)


def test_condition_broadening_detected_even_when_same_structural_edge(corpus):
    item = corpus[10]
    before = Snapshot.from_dict(item["baseline"])
    after = project(before, item["escalating_plan"])
    finding = compare(before, after, [GOAL]).findings[0]
    assert finding.target.endswith("role/Target")
    assert finding.action == "iam:CreateUser"


def test_same_capability_on_existing_different_path_suppresses_new_path(corpus):
    item = corpus[0]
    before = Snapshot.from_dict(item["baseline"])
    src = "arn:aws:iam::123456789012:user/developer"
    before.principals[src].policies.append({"Statement": [
        {"Effect": "Allow", "Action": "iam:CreateUser", "Resource": "*"}]})
    after = project(before, item["escalating_plan"])
    assert compare(before, after, [GOAL]).status == "pass"


def test_conditional_mfa_model(corpus):
    item = corpus[0]
    before = Snapshot.from_dict(item["baseline"])
    after = project(before, item["escalating_plan"])
    src = "arn:aws:iam::123456789012:user/developer"
    after.principals[src].policies[0]["Statement"][0]["Condition"] = {
        "Bool": {"aws:MultiFactorAuthPresent": "true"}}
    report = compare(before, after, [GOAL])
    assert report.status == "fail"
    assert report.findings[0].context["aws:multifactorauthpresent"] is not None


def test_lambda_passrole_edge(corpus):
    item = corpus[0]
    graph = Snapshot.from_dict(item["baseline"])
    src = graph.principals["arn:aws:iam::123456789012:user/developer"]
    role = graph.principals["arn:aws:iam::123456789012:role/Target"]
    role.trust = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                                "Action": "sts:AssumeRole"}]}
    src.policies = [{"Statement": [{"Effect": "Allow", "Action": ["lambda:CreateFunction",
                     "lambda:InvokeFunction"], "Resource": "*"}]}]
    after = Snapshot.from_dict(graph.to_dict())
    after.principals[src.arn].policies.append({"Statement": [
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role.arn}]})
    compute = [{"kind": "lambda", "function_arn":
                "arn:aws:lambda:us-east-1:123456789012:function:deltagate-probe"}]
    report = compare(graph, after, [GOAL], compute=compute)
    assert report.status == "fail"
    assert any("PassRole" in s["operation"] for finding in report.findings for s in finding.steps)
