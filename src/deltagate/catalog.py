"""Auditable escalation primitives: precise IAM transition preconditions.

These are *possible* routes. Application/business prerequisites (e.g. runnable code,
instance launch quotas, role session access) must be separately verified with AWS.
The detector never assumes the attacker can execute a service workload unless a
configured launch AND control operation are both authorized.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .models import Inconclusive


@dataclass(frozen=True)
class ServicePrimitive:
    service_principal: str
    passrole_to: str
    create_action: str
    control_action: str
    mandatory_action: str | None = None


SERVICE_PRIMITIVES: dict[str, ServicePrimitive] = {
    "lambda": ServicePrimitive("lambda.amazonaws.com", "lambda.amazonaws.com",
                               "lambda:CreateFunction", "lambda:InvokeFunction"),
    "ecs": ServicePrimitive("ecs-tasks.amazonaws.com", "ecs-tasks.amazonaws.com",
                            "ecs:RegisterTaskDefinition", "ecs:RunTask", "ecs:ExecuteCommand"),
    "ec2": ServicePrimitive("ec2.amazonaws.com", "ec2.amazonaws.com",
                            "ec2:RunInstances", "ssm:StartSession"),
    "glue": ServicePrimitive("glue.amazonaws.com", "glue.amazonaws.com",
                             "glue:CreateJob", "glue:StartJobRun", "s3:PutObject"),
    "codebuild": ServicePrimitive("codebuild.amazonaws.com", "codebuild.amazonaws.com",
                                  "codebuild:CreateProject", "codebuild:StartBuild"),
    "states": ServicePrimitive("states.amazonaws.com", "states.amazonaws.com",
                               "states:CreateStateMachine", "states:StartExecution"),
}


def service_arguments(spec: dict[str, Any]) -> tuple[ServicePrimitive, list[tuple[str, str]]]:
    """Resolve concrete multi-resource API checks; unknown targets fail closed."""
    if not isinstance(spec, dict):
        raise Inconclusive("compute route must be an object")
    kind = spec.get("kind")
    if kind not in SERVICE_PRIMITIVES:
        raise Inconclusive(f"unsupported compute route: {kind}")
    primitive = SERVICE_PRIMITIVES[kind]
    resource = spec.get("function_arn") if kind == "lambda" else spec.get("resource_arn")
    if not isinstance(resource, str) or not resource:
        raise Inconclusive(f"{kind} route requires known resource_arn (function_arn for Lambda)")
    create_resource = spec.get("create_resource_arn", resource)
    if not isinstance(create_resource, str):
        raise Inconclusive(f"{kind} create_resource_arn must be concrete")
    requirements = [(primitive.create_action, create_resource),
                    (primitive.control_action, resource)]
    if primitive.mandatory_action:
        dependent = spec.get("mandatory_resource_arn")
        if not isinstance(dependent, str) or not dependent:
            raise Inconclusive(f"{kind} route requires mandatory_resource_arn for {primitive.mandatory_action}")
        requirements.append((primitive.mandatory_action, dependent))
    extras = spec.get("required", [])
    if not isinstance(extras, list):
        raise Inconclusive("compute required must be an action/resource list")
    for entry in extras:
        if not isinstance(entry, dict) or not isinstance(entry.get("action"), str) or not isinstance(entry.get("resource"), str):
            raise Inconclusive("compute required entries must have action and resource")
        requirements.append((entry["action"], entry["resource"]))
    return primitive, requirements


def sensitive_goals(snapshot: Any, *, limit: int = 500) -> list[Any]:
    """Enumerate concrete goal resources for reviewed privilege-changing actions.

    Resource-complete IAM analysis is impossible without an account-specific
    action/resource catalog; explicitly cap enumeration rather than silently skip.
    """
    from .engine import Goal
    account = snapshot.account_id
    goals = {
        Goal("iam:CreateUser", f"arn:aws:iam::{account}:user/deltagate-probe"),
        Goal("iam:CreateRole", f"arn:aws:iam::{account}:role/deltagate-probe"),
        Goal("iam:CreatePolicy", f"arn:aws:iam::{account}:policy/deltagate-probe"),
    }
    for p in snapshot.principals.values():
        if p.kind == "role":
            # PassRole and AssumeRole alone are *edges*, not escalation goals.
            # Treating either permission alone as a finding would defeat a delta gate.
            for action in ("iam:PutRolePolicy",
                           "iam:AttachRolePolicy", "iam:UpdateAssumeRolePolicy"):
                goals.add(Goal(action, p.arn))
        elif p.kind == "user":
            for action in ("iam:CreateAccessKey", "iam:PutUserPolicy"):
                goals.add(Goal(action, p.arn))
        for policy in p.attached:
            goals.add(Goal("iam:CreatePolicyVersion", policy))
    if len(goals) > limit:
        raise Inconclusive(f"sensitive-goal catalog has {len(goals)} entries; limit {limit}. "
                           "Partition inventory or raise explicit cap; never truncate.")
    return sorted(goals, key=lambda g: (g.action, g.resource))
