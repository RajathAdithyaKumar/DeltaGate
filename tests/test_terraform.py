import json
import pytest
from deltagate.models import Inconclusive, Snapshot
from deltagate.terraform import project, unknowns


def test_unknown_arn_is_symbolic():
    transformed = unknowns({"Resource": ""}, {"Resource": True}, "aws_iam_role_policy.test")
    assert transformed["Resource"] == {"$symbolic": "aws_iam_role_policy.test.Resource"}


def test_unknown_role_trust_is_inconclusive(sample):
    before, spec = sample
    plan = spec["escalating_plan"]
    plan["resource_changes"][0]["change"]["after_unknown"] = {"assume_role_policy": True}
    with pytest.raises(Inconclusive, match="entire policy document"):
        project(before, plan)


def test_unknown_policy_resource_works_as_symbol(sample):
    before, spec = sample
    plan = {"resource_changes": [{"type": "aws_iam_role_policy", "address": "aws_iam_role_policy.demo",
          "change": {"actions": ["create"], "before": None,
            "after": {"name": "test", "role": "Target", "policy": json.dumps({"Statement": [{
              "Effect": "Allow", "Action": "iam:CreateUser", "Resource": "*"}]})},
            "after_unknown": {}}}]}
    result = project(before, plan)
    assert len(result.principals["arn:aws:iam::123456789012:role/Target"].policies) == 2


def test_unsupported_iam_resource_fails(sample):
    before, _ = sample
    with pytest.raises(Inconclusive, match="unsupported authorization-changing"):
        project(before, {"resource_changes": [{"type": "aws_iam_access_key",
                 "address": "aws_iam_access_key.bad", "change": {"actions": ["create"],
                 "before": None, "after": {"user": "dev"}}}]})
