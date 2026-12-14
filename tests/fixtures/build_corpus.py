"""Deterministically regenerate thirty IAM plan/Terraform regression pairs (stdlib only)."""
from __future__ import annotations

import json
from pathlib import Path

HERE = Path(__file__).parent
ROOT = HERE.parents[1] / "examples" / "terraform"
ACCOUNT = "123456789012"
SOURCE = f"arn:aws:iam::{ACCOUNT}:user/developer"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/Target"
GOAL = f"arn:aws:iam::{ACCOUNT}:user/deltagate-probe"


def doc(actions, resource="*"):
    return {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}]}


def trust(principal, condition=None):
    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole"}
    if condition is not None:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def plan_change(type_name, name, before, after):
    return {"format_version": "1.2", "resource_changes": [{
        "address": f"{type_name}.{name}", "mode": "managed", "type": type_name, "name": name,
        "change": {"actions": ["update"], "before": before, "after": after,
                   "after_unknown": {}}}]}


def terraform_content(trust_doc, policy_doc):
    # Valid Terraform configuration independent of remote plan execution.
    return '''terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

resource "aws_iam_role" "target" {
  name               = "Target"
  assume_role_policy = jsonencode(%s)
}

resource "aws_iam_role_policy" "capabilities" {
  name   = "capabilities"
  role   = aws_iam_role.target.name
  policy = jsonencode(%s)
}
''' % (json.dumps(trust_doc, indent=2).replace("null", "null"), json.dumps(policy_doc, indent=2))


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    corpus = []
    for i in range(30):
        flavor = i // 10
        if flavor == 0:
            baseline_trust = trust(f"arn:aws:iam::{ACCOUNT}:user/other-{i}")
            safe_trust = trust(f"arn:aws:iam::{ACCOUNT}:user/still-other-{i}")
            escalating_trust = trust(SOURCE)
            base_policy = post_policy = doc("iam:CreateUser", GOAL)
            type_name = "aws_iam_role"
        elif flavor == 1:
            baseline_trust = trust(SOURCE, {"StringEquals": {"aws:PrincipalTag/team": "security"}})
            safe_trust = trust(SOURCE, {"StringEquals": {"aws:PrincipalTag/team": "compliance"}})
            escalating_trust = trust(SOURCE)
            base_policy = post_policy = doc("iam:CreateUser", GOAL)
            type_name = "aws_iam_role"
        else:
            baseline_trust = safe_trust = escalating_trust = trust(SOURCE)
            base_policy = doc("iam:ListRoles", "*")
            post_policy = doc(["iam:ListRoles", "iam:CreateUser"], "*")
            type_name = "aws_iam_role_policy"
        # Thirty distinct semantic regressions, not thirty numbered copies.
        variant = i % 10
        if flavor == 0:
            if variant == 1:
                baseline_trust = trust("*", {"StringEquals": {"aws:PrincipalTag/team": "security"}})
                safe_trust = trust("*", {"StringEquals": {"aws:PrincipalTag/team": "compliance"}})
                escalating_trust = trust("*", {"StringEquals": {"aws:PrincipalTag/team": "dev"}})
            elif variant == 2:
                baseline_trust = trust("*", {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:user/other"}})
                safe_trust = trust("*", {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::123456789012:user/still-other"}})
                escalating_trust = trust("*", {"ArnEquals": {"aws:PrincipalArn": SOURCE}})
            elif variant == 3:
                baseline_trust = trust("*", {"StringLike": {"aws:PrincipalTag/team": "sec*"}})
                safe_trust = trust("*", {"StringLike": {"aws:PrincipalTag/team": "comp*"}})
                escalating_trust = trust("*", {"StringLike": {"aws:PrincipalTag/team": "de*"}})
            elif variant == 4:
                baseline_trust = trust("*", {"StringEqualsIgnoreCase": {"aws:PrincipalTag/team": "OPS"}})
                safe_trust = trust("*", {"StringEqualsIgnoreCase": {"aws:PrincipalTag/team": "SEC"}})
                escalating_trust = trust("*", {"StringEqualsIgnoreCase": {"aws:PrincipalTag/team": "DEV"}})
            elif variant == 5:
                baseline_trust = trust("*", {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": "ops"}})
                safe_trust = trust("*", {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": "sec"}})
                escalating_trust = trust("*", {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": "dev"}})
            elif variant == 6:
                denied = {"Effect": "Deny", "Principal": {"AWS": SOURCE}, "Action": "sts:AssumeRole"}
                baseline_trust = {"Statement": [trust("*")["Statement"][0], denied]}
                safe_trust = baseline_trust
                escalating_trust = trust("*")
            elif variant == 7:
                baseline_trust = trust("arn:aws:iam::999999999999:root")
                safe_trust = trust("arn:aws:iam::888888888888:root")
                escalating_trust = trust(f"arn:aws:iam::{ACCOUNT}:root")
            elif variant == 8:
                baseline_trust = trust("*", {"StringEquals": {"aws:PrincipalAccount": "999999999999"}})
                safe_trust = trust("*", {"StringEquals": {"aws:PrincipalAccount": "888888888888"}})
                escalating_trust = trust("*", {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}})
            elif variant == 9:
                baseline_trust = trust("arn:aws:iam::123456789012:user/other")
                safe_trust = baseline_trust
                escalating_trust = trust([SOURCE, "arn:aws:iam::123456789012:user/other"])
        elif flavor == 1:
            if variant == 1:
                baseline_trust = trust(SOURCE, {"ForAllValues:StringEquals": {"aws:PrincipalTag/team": "sec"}})
                safe_trust = trust(SOURCE, {"ForAllValues:StringEquals": {"aws:PrincipalTag/team": "ops"}})
                escalating_trust = trust(SOURCE, {"ForAllValues:StringEquals": {"aws:PrincipalTag/team": "dev"}})
            elif variant == 2:
                baseline_trust = trust(SOURCE, {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": "ops"}})
                safe_trust = trust(SOURCE, {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": "sec"}})
                escalating_trust = trust(SOURCE, {"ForAnyValue:StringEquals": {"aws:PrincipalTag/team": "dev"}})
            elif variant == 3:
                baseline_trust = trust(SOURCE, {"StringLike": {"aws:PrincipalTag/team": "se*"}})
                safe_trust = trust(SOURCE, {"StringLike": {"aws:PrincipalTag/team": "op*"}})
                escalating_trust = trust(SOURCE, {"StringLike": {"aws:PrincipalTag/team": "de*"}})
            elif variant == 4:
                baseline_trust = trust(SOURCE, {"StringNotLike": {"aws:PrincipalTag/team": "dev*"}})
                safe_trust = trust(SOURCE, {"StringEquals": {"aws:PrincipalTag/team": "ops"}})
                escalating_trust = trust(SOURCE, {"StringNotLike": {"aws:PrincipalTag/team": "ops*"}})
            elif variant == 5:
                baseline_trust = trust(SOURCE, {"StringEqualsIgnoreCase": {"aws:PrincipalTag/team": "SEC"}})
                safe_trust = trust(SOURCE, {"StringEqualsIgnoreCase": {"aws:PrincipalTag/team": "OPS"}})
                escalating_trust = trust(SOURCE, {"StringEqualsIgnoreCase": {"aws:PrincipalTag/team": "DEV"}})
            elif variant == 6:
                baseline_trust = trust(SOURCE, {"StringNotEquals": {"aws:PrincipalTag/team": "dev"}})
                safe_trust = trust(SOURCE, {"StringEquals": {"aws:PrincipalTag/team": "ops"}})
                escalating_trust = trust(SOURCE, {"StringNotEquals": {"aws:PrincipalTag/team": "ops"}})
            elif variant == 7:
                baseline_trust = trust(SOURCE, {"Null": {"aws:PrincipalTag/team": "true"}})
                safe_trust = baseline_trust
                escalating_trust = trust(SOURCE, {"Null": {"aws:PrincipalTag/team": "false"}})
            elif variant == 8:
                baseline_trust = trust(SOURCE, {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:user/other*"}})
                safe_trust = trust(SOURCE, {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:user/foo*"}})
                escalating_trust = trust(SOURCE, {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:user/devel*"}})
            elif variant == 9:
                baseline_trust = trust(SOURCE, {"StringEquals": {"aws:PrincipalAccount": "999999999999"}})
                safe_trust = trust(SOURCE, {"StringEquals": {"aws:PrincipalAccount": "888888888888"}})
                escalating_trust = trust(SOURCE, {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}})
        elif flavor == 2:
            if variant == 1:
                post_policy = doc("iam:*", "*")
            elif variant == 2:
                base_policy = {"Statement": [{"Effect":"Allow", "Action":"iam:CreateUser", "Resource": "*"},
                    {"Effect":"Deny", "Action":"iam:CreateUser", "Resource": "*"}]}
                post_policy = doc("iam:CreateUser", "*")
            elif variant == 3:
                post_policy = {"Statement": [{"Effect":"Allow", "NotAction":"s3:*", "Resource":"*"}]}
            elif variant == 4:
                base_policy = doc("iam:CreateUser", "arn:aws:iam::123456789012:user/other")
                post_policy = doc("iam:CreateUser", "arn:aws:iam::*:user/deltagate-*")
            elif variant == 5:
                base_policy = {"Statement": [{"Effect":"Allow", "Action":"iam:CreateUser", "Resource":"*",
                    "Condition":{"StringEquals":{"aws:PrincipalTag/team":"ops"}}}]}
                post_policy = doc("iam:CreateUser", "*")
            elif variant == 6:
                base_policy = doc("iam:CreateUser", "arn:aws:iam::123456789012:user/not-the-target")
                post_policy = doc("iam:CreateUser", GOAL)
            elif variant == 7:
                post_policy = doc("iam:Cre?teUser", "*")
            elif variant == 8:
                base_policy = {"Statement": [{"Effect":"Allow", "Action":"iam:CreateUser", "Resource":"*"},
                    {"Effect":"Deny", "Action":"iam:CreateUser", "Resource":"*",
                    "Condition":{"StringEquals":{"aws:PrincipalAccount":ACCOUNT}}}]}
                post_policy = doc("iam:CreateUser", "*")
            elif variant == 9:
                base_policy = {"Statement": [{"Effect":"Allow", "Action":"iam:CreateUser",
                    "NotResource":GOAL}]}
                post_policy = {"Statement": [{"Effect":"Allow", "Action":"iam:CreateUser",
                    "NotResource":"arn:aws:iam::123456789012:user/other"}]}
        baseline = {"schema": 1, "account_id": ACCOUNT,
                    "principals": {
                        SOURCE: {"arn": SOURCE, "kind": "user", "tags": {"team": "dev"},
                                 "policies": [doc("sts:AssumeRole", ROLE)]},
                        ROLE: {"arn": ROLE, "kind": "role", "trust": baseline_trust,
                               "policies": ([base_policy] if flavor != 2 else [{**base_policy,
                               "_deltagate_key": "deltagate:aws_iam_role_policy:capabilities"}])}},
                    "managed_policies": {}, "groups": {}, "resource_policies": {},
                    "scp_layers": []}
        if flavor == 2:
            old_value = {"name": "capabilities", "role": "Target", "policy": json.dumps(base_policy)}
            safe_value = {**old_value, "policy": json.dumps(base_policy)}
            risky_value = {**old_value, "policy": json.dumps(post_policy)}
        else:
            old_value = {"name": "Target", "arn": ROLE, "path": "/",
                         "assume_role_policy": json.dumps(baseline_trust)}
            safe_value = {**old_value, "assume_role_policy": json.dumps(safe_trust)}
            risky_value = {**old_value, "assume_role_policy": json.dumps(escalating_trust)}
        dirname = ROOT / f"scenario_{i + 1:02d}"
        for variant, tr, pol in (("safe", safe_trust, base_policy),
                                 ("escalating", escalating_trust, post_policy)):
            dest = dirname / variant
            dest.mkdir(parents=True, exist_ok=True)
            (dest / "main.tf").write_text(terraform_content(tr, pol))
        corpus.append({"scenario": i + 1, "kind": ["trust-principal", "trust-condition", "role-policy"][flavor],
                       "baseline": baseline,
                       "safe_plan": plan_change(type_name, "target" if flavor != 2 else "capabilities", old_value, safe_value),
                       "escalating_plan": plan_change(type_name, "target" if flavor != 2 else "capabilities", old_value, risky_value)})
    (HERE / "scenarios.json").write_text(json.dumps(corpus, indent=2) + "\n")
    print(f"Generated {len(corpus)} scenario pairs in {ROOT}")

if __name__ == "__main__":
    main()
