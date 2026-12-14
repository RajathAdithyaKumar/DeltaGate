"""Bounded path-sensitive reachability queries and semantic before/after regression."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any
import logging
import z3

from .iam import Context, IAMEvaluator, policy_decision
from .models import Inconclusive, Principal, Snapshot
from .catalog import service_arguments

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class Goal:
    action: str
    resource: str


@dataclass
class Finding:
    source: str
    target: str
    action: str
    resource: str
    steps: list[dict[str, str]]
    context: dict[str, Any]
    symbolic_values: dict[str, str]
    classification: str = "new-reachable-permission"


@dataclass
class Report:
    status: str
    findings: list[Finding] = field(default_factory=list)
    checked_sources: int = 0
    checked_queries: int = 0
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class Reachability:
    """Enumerates bounded acyclic role paths and computes a shared SMT formula."""

    def __init__(self, graph: Snapshot, context: Context, depth: int = 3,
                 max_paths: int = 20000, compute: list[dict[str, str]] | None = None):
        self.graph = graph
        self.iam = IAMEvaluator(graph, context)
        self.depth = depth
        self.max_paths = max_paths
        self.compute = compute or []
        self.count = 0
        self._edges: dict[tuple[str, str], z3.BoolRef] = {}
        self._goals: dict[tuple[str, str, str], z3.BoolRef] = {}

    def _assume(self, src: Principal, dst: Principal) -> z3.BoolRef:
        key = (src.arn, dst.arn)
        if key not in self._edges:
            self._edges[key] = self.iam.assume(src, dst)
        return self._edges[key]

    def _goal(self, principal: Principal, goal: Goal) -> z3.BoolRef:
        key = (principal.arn, goal.action, goal.resource)
        if key not in self._goals:
            resource_policy = self.graph.resource_policies.get(goal.resource)
            if resource_policy is None and goal.resource.startswith("arn:aws:s3:::"):
                bucket_arn = goal.resource.split("/", 1)[0]
                resource_policy = self.graph.resource_policies.get(bucket_arn)
            self._goals[key] = self.iam.permitted(principal, goal.action, goal.resource,
                                                  resource_policy=resource_policy)
        return self._goals[key]

    def _service_edge(self, source: Principal, target: Principal,
                      spec: dict[str, str]) -> z3.BoolRef:
        if target.trust is None:
            return z3.BoolVal(False)
        route, checks = service_arguments(spec)
        trusted_allow, trusted_deny = policy_decision(
            [target.trust], "sts:AssumeRole", target.arn, self.iam.ctx,
            {"aws:PrincipalIsAWSService": True, "aws:PrincipalType": "AWSService"},
            route.service_principal)
        guards = [self.iam.permitted(source, "iam:PassRole", target.arn,
                                    extra_context={"iam:PassedToService": route.passrole_to}),
                  trusted_allow, z3.Not(trusted_deny)]
        guards.extend(self.iam.permitted(source, action, resource) for action, resource in checks)
        return z3.And(*guards)

    def _grant_goal(self, actor: Principal, goal: Goal) -> z3.BoolRef:
        # A policy-mutation privilege is useful only if a hypothetical new policy
        # could actually grant the goal past boundaries, session policies, SCPs etc.
        from copy import deepcopy
        strengthened = deepcopy(actor)
        strengthened.policies.append({"Statement": [{"Effect": "Allow",
            "Action": goal.action, "Resource": goal.resource}]})
        return self.iam.permitted(strengthened, goal.action, goal.resource)

    def _self_mutations(self, principal: Principal, goal: Goal) -> list[tuple[z3.BoolRef, str]]:
        """Credentials being used can edit their own effective permissions.

        Future resource policy grants and policy attachments requiring an existing
        admin policy are deliberately not presumed, avoiding false proofs.
        """
        result: list[tuple[z3.BoolRef, str]] = []
        if principal.kind == "user":
            result.append((self.iam.permitted(principal, "iam:PutUserPolicy", principal.arn),
                           "iam:PutUserPolicy(self)"))
        elif principal.kind in {"role", "session"}:
            role_arn = principal.arn
            result.append((self.iam.permitted(principal, "iam:PutRolePolicy", role_arn),
                           "iam:PutRolePolicy(self)"))
        for policy_arn in principal.attached:
            result.append((self.iam.permitted(principal, "iam:CreatePolicyVersion", policy_arn),
                           "iam:CreatePolicyVersion(SetAsDefault)"))
        if result:
            attainable = self._grant_goal(principal, goal)
            result = [(z3.And(grant, attainable), name) for grant, name in result]
        return result

    def _credential_edge(self, source: Principal, target: Principal) -> z3.BoolRef:
        # CreateAccessKey returns a usable new secret for an IAM user. A required
        # fresh access-key quota is an external prerequisite; record as possibility.
        return self.iam.permitted(source, "iam:CreateAccessKey", target.arn)

    def paths(self, source: str, goal: Goal) -> list[tuple[z3.BoolRef, list[dict[str, str]]]]:
        if source not in self.graph.principals:
            return []
        items: list[tuple[z3.BoolRef, list[dict[str, str]]]] = []
        # No resource-identity inference across accounts: unmodeled cross-account topology is rejected.
        def visit(principal: Principal, visited: set[str], guards: list[z3.BoolRef],
                  steps: list[dict[str, str]]) -> None:
            self.count += 1
            if self.count > self.max_paths:
                raise Inconclusive(f"path enumeration cap {self.max_paths} exceeded")
            items.append((z3.And(*guards, self._goal(principal, goal)), list(steps)))
            for mutation, operation in self._self_mutations(principal, goal):
                items.append((z3.And(*guards, mutation), steps + [
                    {"operation": operation, "from": principal.arn, "to": principal.arn}]))
            if len(steps) >= self.depth:
                return
            for target in sorted(self.graph.principals.values(), key=lambda p: p.arn):
                if target.arn in visited:
                    continue
                if target.kind == "user":
                    edge = self._credential_edge(principal, target)
                    visit(target, visited | {target.arn}, guards + [edge],
                          steps + [{"operation": "iam:CreateAccessKey", "from": principal.arn,
                                    "to": target.arn}])
                    continue
                if target.kind != "role" or target.trust is None:
                    continue
                edge = self._assume(principal, target)
                visit(target, visited | {target.arn}, guards + [edge],
                      steps + [{"operation": "sts:AssumeRole", "from": principal.arn,
                                "to": target.arn}])
                for compute in self.compute:
                    route, _ = service_arguments(compute)
                    edge = self._service_edge(principal, target, compute)
                    visit(target, visited | {target.arn}, guards + [edge],
                          steps + [{"operation": "iam:PassRole+" + compute["kind"],
                                    "from": principal.arn, "to": target.arn}])
        visit(self.graph.principals[source], {source}, [], [])
        return items


def _solve(constraint: z3.BoolRef, timeout_ms: int) -> z3.ModelRef | None:
    solver = z3.Solver()
    solver.set(timeout=timeout_ms)
    solver.add(constraint)
    state = solver.check()
    if state == z3.unknown:
        raise Inconclusive(f"SMT solver returned unknown: {solver.reason_unknown()}")
    return solver.model() if state == z3.sat else None


def _symbolic_assignments(model: z3.ModelRef) -> dict[str, str]:
    return {str(decl): str(model[decl]) for decl in model.decls()
            if str(decl).startswith("tf_")}


def compare(before: Snapshot, after: Snapshot, goals: list[Goal],
            context_values: dict[str, Any] | None = None, depth: int = 3,
            timeout_ms: int = 5000, max_paths: int = 20000,
            max_findings: int = 100,
            compute: list[dict[str, str]] | None = None) -> Report:
    if before.account_id != after.account_id or not before.account_id:
        raise Inconclusive("before/after snapshots must have the same known account ID")
    if not goals:
        raise Inconclusive("at least one concrete action/resource goal is required")
    if depth < 0 or depth > 6:
        raise Inconclusive("depth must be between 0 and 6")
    shared = Context(fixed=context_values or {})
    baseline = Reachability(before, shared, depth, max_paths, compute)
    projected = Reachability(after, shared, depth, max_paths, compute)
    report = Report(status="pass", notes=[
        "Possible-access SMT model, bounded assume-role chains; not an AWS authorization proof.",
        "New principals are analyzed as targets, not assumed to be accessible entrypoints.",
    ])
    # Compare access under the SAME symbolic request context; this detects broadened conditions.
    for source in sorted(set(before.principals) & set(after.principals)):
        report.checked_sources += 1
        for goal in goals:
            report.checked_queries += 1
            old_paths = baseline.paths(source, goal)
            new_paths = projected.paths(source, goal)
            old_reach = z3.Or(*[condition for condition, _ in old_paths])
            for expr, steps in new_paths:
                model = _solve(z3.And(expr, z3.Not(old_reach)), timeout_ms)
                if model is None:
                    continue
                target = steps[-1]["to"] if steps else source
                report.findings.append(Finding(source=source, target=target,
                    action=goal.action, resource=goal.resource, steps=steps,
                    context=shared.witness(model), symbolic_values=_symbolic_assignments(model)))
                if len(report.findings) >= max_findings:
                    raise Inconclusive(f"max_findings limit {max_findings} reached; results incomplete")
    if report.findings:
        report.status = "fail"
    LOG.info("gate_complete", extra={"status": report.status,
                "findings": len(report.findings), "queries": report.checked_queries})
    return report
