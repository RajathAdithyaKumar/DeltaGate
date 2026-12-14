"""Deterministic layered-IAM differential fuzzer and live AWS simulator oracle.

The pure-Python reference deliberately covers a *finite*, published operator
subset. The AWS simulator is an optional independent oracle, NOT a live request.
Simulator errors become reproducible skipped cases, never silently accepted.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
import ipaddress
import json
import logging
from pathlib import Path
import random
import re
from typing import Any
import z3

from .iam import Context, policy_decision
from .models import Inconclusive

LOG = logging.getLogger(__name__)
ACTIONS = ["iam:CreateUser", "iam:ListRoles", "s3:GetObject", "sts:AssumeRole"]
RESOURCES = ["*", "arn:aws:iam::123456789012:user/demo", "arn:aws:s3:::demo/test"]


@dataclass
class FuzzCase:
    seed: int
    policy: dict[str, Any]
    action: str
    resource: str
    context: dict[str, Any]
    boundary: dict[str, Any] | None = None
    scp_layers: list[list[dict[str, Any]]] | None = None


@dataclass
class Divergence:
    case: FuzzCase
    actual: str
    expected: str
    oracle: str


def _fnmatch(text: str, pattern: str) -> bool:
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, text) is not None


def _conditions(conditions: dict[str, Any], context: dict[str, Any]) -> bool:
    for raw, items in conditions.items():
        quantifier = ""
        operator = raw
        if ":" in raw and raw.split(":")[0] in {"ForAllValues", "ForAnyValue"}:
            quantifier, operator = raw.split(":", 1)
        ifexists = operator.endswith("IfExists")
        if ifexists:
            operator = operator[:-8]
        for key, raw_expected in items.items():
            val = context.get(key)
            received = val if isinstance(val, list) else [] if val is None else [val]
            expected = raw_expected if isinstance(raw_expected, list) else [raw_expected]
            if operator == "Null":
                if (val is None) != (str(expected[0]).lower() == "true"):
                    return False
                continue
            def single(v: Any) -> bool:
                positive = []
                for e in expected:
                    if operator in {"StringEquals", "StringNotEquals"}:
                        positive.append(str(v) == str(e))
                    elif operator in {"StringLike", "StringNotLike"}:
                        positive.append(_fnmatch(str(v), str(e)))
                    elif operator == "Bool":
                        positive.append(str(v).lower() == str(e).lower())
                    elif operator in {"NumericGreaterThan", "NumericLessThanEquals"}:
                        try:
                            numeric = float(v)
                            positive.append(numeric > float(e) if operator == "NumericGreaterThan"
                                            else numeric <= float(e))
                        except (ValueError, TypeError):
                            positive.append(False)
                    elif operator == "IpAddress":
                        try:
                            positive.append(ipaddress.ip_address(v) in ipaddress.ip_network(e, strict=False))
                        except ValueError:
                            positive.append(False)
                    else:
                        raise ValueError(f"unfuzzed condition operator: {raw}")
                return not any(positive) if operator in {"StringNotEquals", "StringNotLike"} else any(positive)
            if quantifier == "ForAllValues":
                valid = all(single(v) for v in received)
            elif quantifier == "ForAnyValue":
                valid = any(single(v) for v in received)
            elif val is None:
                valid = bool(ifexists or operator in {"StringNotEquals", "StringNotLike"})
            else:
                valid = any(single(v) for v in received)
            if not valid:
                return False
    return True


def _reference_policy(docs: list[dict[str, Any]], case: FuzzCase) -> str:
    allows = False
    denies = False
    for doc in docs:
        for stmt in doc["Statement"]:
            ak = "Action" if "Action" in stmt else "NotAction"
            rk = "Resource" if "Resource" in stmt else "NotResource"
            actions = stmt[ak] if isinstance(stmt[ak], list) else [stmt[ak]]
            resources = stmt[rk] if isinstance(stmt[rk], list) else [stmt[rk]]
            am = any(_fnmatch(case.action.lower(), p.lower()) for p in actions)
            rm = any(_fnmatch(case.resource, p) for p in resources)
            if ak == "NotAction":
                am = not am
            if rk == "NotResource":
                rm = not rm
            if am and rm and _conditions(stmt.get("Condition", {}), case.context):
                if stmt["Effect"] == "Deny":
                    denies = True
                else:
                    allows = True
    return "explicitDeny" if denies else "allowed" if allows else "implicitDeny"


def reference(case: FuzzCase) -> str:
    decisions = [_reference_policy([case.policy], case)]
    if case.boundary:
        decisions.append(_reference_policy([case.boundary], case))
    for layer in case.scp_layers or []:
        decisions.append(_reference_policy(layer, case))
    if "explicitDeny" in decisions:
        return "explicitDeny"
    return "allowed" if all(d == "allowed" for d in decisions) else "implicitDeny"


def local(case: FuzzCase) -> str:
    keys = {key for doc in ([case.policy] + ([case.boundary] if case.boundary else []) +
            [d for layer in case.scp_layers or [] for d in layer])
            for stmt in doc.get("Statement", [])
            for conditions in [stmt.get("Condition", {})]
            for entries in conditions.values() for key in entries}
    # All unspecified keys are definitely absent in an oracle test. In gate mode
    # they are instead existential symbolic values.
    fixed = {key: case.context.get(key) for key in keys}
    ctx = Context(fixed=fixed)
    allowed = []
    denied = []
    for layer in [[case.policy]] + ([[case.boundary]] if case.boundary else []) + (case.scp_layers or []):
        a, d = policy_decision(layer, case.action, case.resource, ctx, {})
        allowed.append(a)
        denied.append(d)
    solver = z3.Solver()
    solver.add(z3.Or(*denied))
    if solver.check() == z3.sat:
        return "explicitDeny"
    solver = z3.Solver()
    solver.add(z3.And(*allowed))
    return "allowed" if solver.check() == z3.sat else "implicitDeny"


def generate(seed: int) -> FuzzCase:
    r = random.Random(seed)
    action, resource = r.choice(ACTIONS), r.choice(RESOURCES)
    choices = ["StringEquals", "StringNotEquals", "StringLike", "StringNotLike",
               "ForAllValues:StringEquals", "ForAnyValue:StringEquals", "StringEqualsIfExists",
               "Bool", "Null", "IpAddress", "NumericGreaterThan"]
    def policy(count: int = 3) -> dict[str, Any]:
        statements = []
        for _ in range(r.randint(1, count)):
            ak, rk = r.choice(["Action", "NotAction"]), r.choice(["Resource", "NotResource"])
            stmt = {"Effect": r.choice(["Allow", "Deny"]),
                    ak: r.sample(["*", "iam:*", "s3:*", "sts:*", action], 2),
                    rk: [r.choice(["*", resource, "arn:aws:iam::*:role/*"])]}
            if r.random() < 0.6:
                op = r.choice(choices)
                key, value = (("aws:MultiFactorAuthPresent", "true") if op == "Bool" else
                    ("aws:MultiFactorAuthPresent", "false") if op == "Null" else
                    ("aws:SourceIp", "192.168.1.0/24") if op == "IpAddress" else
                    ("aws:MultiFactorAuthAge", "100") if op == "NumericGreaterThan" else
                    ("aws:PrincipalTag/team", r.choice(["sec", "dev", "s*"])))
                stmt["Condition"] = {op: {key: [value]}}
            statements.append(stmt)
        return {"Version": "2012-10-17", "Statement": statements}
    c: dict[str, Any] = {}
    if r.random() > .25:
        c["aws:PrincipalTag/team"] = r.choice(["sec", "dev", "ops"])
    if r.random() > .5:
        c["aws:MultiFactorAuthPresent"] = r.choice(["true", "false"])
    if r.random() > .5:
        c["aws:SourceIp"] = r.choice(["192.168.1.1", "10.5.2.3"])
    if r.random() > .5:
        c["aws:MultiFactorAuthAge"] = r.choice(["3", "101"])
    boundary = policy(2) if r.random() < .4 else None
    scps = [[policy(2)]] if r.random() < .4 else None
    return FuzzCase(seed, policy(), action, resource, c, boundary, scps)


class AWSOracle:
    def __init__(self, client: Any):
        self.client = client

    def evaluate(self, case: FuzzCase) -> str:
        args: dict[str, Any] = {"PolicyInputList": [json.dumps(case.policy)],
            "ActionNames": [case.action], "ResourceArns": [case.resource]}
        if case.boundary:
            args["PermissionsBoundaryPolicyInputList"] = [json.dumps(case.boundary)]
        if case.scp_layers:
            args["OrderedOrganizationPolicyInputList"] = [
                {"ServiceControlPolicyInputList": [json.dumps(doc) for doc in layer]}
                for layer in case.scp_layers]
        for key, val in case.context.items():
            if val is None:
                continue
            typ = "boolean" if key == "aws:MultiFactorAuthPresent" else "ip" if key == "aws:SourceIp" else "numeric" if key == "aws:MultiFactorAuthAge" else "string"
            args.setdefault("ContextEntries", []).append({
                "ContextKeyName": key,
                "ContextKeyValues": [str(v) for v in (val if isinstance(val, list) else [val])],
                "ContextKeyType": typ})
        result = self.client.simulate_custom_policy(**args)
        evaluations = result.get("EvaluationResults", [])
        if len(evaluations) != 1 or result.get("IsTruncated"):
            raise Inconclusive("AWS simulator returned multiple/truncated results")
        return evaluations[0]["EvalDecision"]


def fuzz(count: int, seed: int = 1, aws: AWSOracle | None = None,
         output: str | Path | None = None) -> list[Divergence]:
    if not 1 <= count <= 100000:
        raise ValueError("count out of range")
    discrepancies: list[Divergence] = []
    skips: list[dict[str, Any]] = []
    for index in range(count):
        case = generate(seed + index)
        expected = reference(case)
        actual = local(case)
        if actual != expected:
            discrepancies.append(Divergence(case, actual, expected, "reference"))
        if aws is not None:
            try:
                verdict = aws.evaluate(case)
            except Exception as exc:
                skips.append({"case": asdict(case), "error": str(exc)})
                LOG.warning("aws_simulator_skipped", extra={"seed": case.seed, "error": str(exc)})
                continue
            if verdict != actual:
                discrepancies.append(Divergence(case, actual, verdict, "aws"))
    if output:
        destination = Path(output)
        destination.write_text(json.dumps([asdict(d) for d in discrepancies], indent=2) + "\n")
        destination.with_suffix(".skips.json").write_text(json.dumps(skips, indent=2) + "\n")
    return discrepancies
