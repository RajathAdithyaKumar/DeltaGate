"""SMT representation of IAM's supported policy language and permission intersections.

Unknown request keys have symbolic presence and value. This is a *possible access*
query, not a replacement for AWS authorization; unsupported semantics raise Inconclusive.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Mapping
import z3

from .models import Inconclusive, Principal, Snapshot, parse_document

ALL_CHARS = z3.Star(z3.AllChar(z3.ReSort(z3.StringSort())))
_VAR = re.compile(r"\$\{([^}]+)\}")
_SUPPORTED = {
    "StringEquals", "StringNotEquals", "StringLike", "StringNotLike",
    "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase",
    "ArnEquals", "ArnNotEquals", "ArnLike", "ArnNotLike",
    "Bool", "Null", "IpAddress", "NotIpAddress",
    "NumericEquals", "NumericNotEquals", "NumericLessThan", "NumericLessThanEquals",
    "NumericGreaterThan", "NumericGreaterThanEquals",
    "DateEquals", "DateNotEquals", "DateLessThan", "DateLessThanEquals",
    "DateGreaterThan", "DateGreaterThanEquals",
}


def _all(items: list[z3.BoolRef]) -> z3.BoolRef:
    return z3.And(*items) if items else z3.BoolVal(True)


def _any(items: list[z3.BoolRef]) -> z3.BoolRef:
    return z3.Or(*items) if items else z3.BoolVal(False)


def _seq(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _known_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise Inconclusive(f"{field_name}: expected a known string, got {value!r}")
    return value


@dataclass
class Context:
    """Per-analysis namespace shared across baseline and post-change solvers."""
    fixed: Mapping[str, Any] = field(default_factory=dict)
    values: dict[str, z3.SeqRef] = field(default_factory=dict)
    present: dict[str, z3.BoolRef] = field(default_factory=dict)

    @staticmethod
    def norm(key: str) -> str:
        return key.lower()

    def get(self, key: str, overrides: Mapping[str, Any] | None = None) -> tuple[z3.BoolRef, list[z3.SeqRef]]:
        norm = self.norm(key)
        local = {str(k).lower(): v for k, v in (overrides or {}).items()}
        if norm.startswith("aws:principaltag/") and local.get("__principal_tags_complete__") and norm not in local:
            return z3.BoolVal(False), []
        supplied = dict(local)
        supplied.update({str(k).lower(): v for k, v in self.fixed.items() if str(k).lower() not in supplied})
        if norm in supplied:
            val = supplied[norm]
            if val is None:
                return z3.BoolVal(False), []
            return z3.BoolVal(True), [self.as_str(v) for v in _seq(val)]
        if norm not in self.values:
            safe = re.sub(r"[^a-zA-Z0-9_]", "_", norm)
            self.values[norm] = z3.String(f"context_{safe}")
            self.present[norm] = z3.Bool(f"has_{safe}")
        return self.present[norm], [self.values[norm]]

    def as_str(self, value: Any) -> z3.SeqRef:
        if isinstance(value, z3.SeqRef):
            return value
        if isinstance(value, dict):
            if set(value) != {"$symbolic"}:
                raise Inconclusive("unexpected structured value in IAM string field")
            name = str(value["$symbolic"])
            return z3.String("tf_" + re.sub(r"[^a-zA-Z0-9_]", "_", name))
        if isinstance(value, bool):
            value = str(value).lower()
        return z3.StringVal(str(value))

    def witness(self, model: z3.ModelRef) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, presence in sorted(self.present.items()):
            exists = z3.is_true(model.eval(presence, model_completion=True))
            value = model.eval(self.values[key], model_completion=True)
            result[key] = (value.as_string() if z3.is_string_value(value) else str(value)) if exists else None
        return result


def _pattern_regex(pattern: str, ctx: Context, overrides: Mapping[str, Any], wildcard: bool) -> z3.ReRef:
    """Build exact Z3 string-regex terms; IAM variables expand at evaluation time."""
    parts: list[z3.ReRef] = []
    tokens = re.split(r"(\$\{[^}]+\}|\*|\?)" if wildcard else r"(\$\{[^}]+\})", pattern)
    for token in tokens:
        if not token:
            continue
        if wildcard and token == "*":
            parts.append(ALL_CHARS)
        elif wildcard and token == "?":
            parts.append(z3.AllChar(z3.ReSort(z3.StringSort())))
        elif _VAR.fullmatch(token):
            key = token[2:-1]
            exists, values = ctx.get(key, overrides)
            if not values:
                parts.append(z3.Re(""))
            elif len(values) == 1:
                parts.append(z3.Re(values[0]))
            else:
                raise Inconclusive(f"policy variable {key} is not scalar")
        else:
            parts.append(z3.Re(token))
    return z3.Concat(*parts) if parts else z3.Re("")


def glob_match(value: z3.SeqRef, pattern: Any, ctx: Context,
               overrides: Mapping[str, Any] | None = None, wildcard: bool = True) -> z3.BoolRef:
    overrides = overrides or {}
    if isinstance(pattern, dict) and "$symbolic" in pattern:
        # Terraform-computed ARNs are free symbols, not skipped checks.
        return value == ctx.as_str(pattern)
    name = _known_string(pattern, "pattern")
    existence = [ctx.get(match.group(1), overrides)[0] for match in _VAR.finditer(name)]
    return z3.And(*existence, z3.InRe(value, _pattern_regex(name, ctx, overrides, wildcard)))


def _ip_match(value: z3.SeqRef, cidr: str) -> z3.BoolRef:
    """Constrain to a complete IPv4 dotted quad inside a network (not prefix matching)."""
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError as exc:
        raise Inconclusive(f"invalid CIDR {cidr}: {exc}") from exc
    if network.version != 4:
        raise Inconclusive("IPv6 symbolic IP constraints require separate modeling")
    # Bounded exact IPv4 regex generated by summarizing each valid octet range.
    low, high = int(network.network_address), int(network.broadcast_address)
    octets = [z3.Int(f"ip_octet_{abs(hash(value.sexpr() + cidr))}_{i}") for i in range(4)]
    decimal = [z3.IntToStr(o) for o in octets]
    ipv4 = z3.Concat(decimal[0], z3.StringVal("."), decimal[1], z3.StringVal("."), decimal[2], z3.StringVal("."), decimal[3])
    number = octets[0] * 16777216 + octets[1] * 65536 + octets[2] * 256 + octets[3]
    return z3.And(value == ipv4, *[z3.And(o >= 0, o <= 255) for o in octets], number >= low, number <= high)


def _condition_value(op: str, req: z3.SeqRef, expected: Any, ctx: Context,
                     overrides: Mapping[str, Any]) -> z3.BoolRef:
    negated = op.startswith(("StringNot", "ArnNot", "NumericNot", "DateNot", "NotIp"))
    if op in {"StringEquals", "StringNotEquals", "ArnEquals", "ArnNotEquals"}:
        match = glob_match(req, expected, ctx, overrides, wildcard=False)
    elif op in {"StringLike", "StringNotLike", "ArnLike", "ArnNotLike"}:
        match = glob_match(req, expected, ctx, overrides, wildcard=True)
    elif op in {"StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"}:
        # Z3 does not provide a full Unicode casefold; for constant expected ASCII keys
        # express ASCII-insensitive matching using a regex of character alternatives.
        if not isinstance(expected, str) or _VAR.search(expected):
            raise Inconclusive("case-insensitive variable/pattern unsupported")
        components = []
        for c in expected:
            if c in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ":
                components.append(z3.Union(z3.Re(c.lower()), z3.Re(c.upper())))
            else:
                components.append(z3.Re(c))
        match = z3.InRe(req, z3.Concat(*components)) if components else req == ""
    elif op == "Bool":
        match = req == str(expected).lower()
    elif op in {"IpAddress", "NotIpAddress"}:
        if op == "NotIpAddress":
            # Reject invalid IP strings even in negative matches, unlike not(ip_in_range).
            match = _ip_match(req, "0.0.0.0/0") & z3.Not(_ip_match(req, str(expected)))
            negated = False
        else:
            match = _ip_match(req, str(expected))
    elif op.startswith("Numeric"):
        if not z3.is_string_value(req):
            raise Inconclusive("symbolic numeric request context requires a bounded numeric domain; cannot approximate as integers")
        try:
            from decimal import Decimal, InvalidOperation
            observed = Decimal(req.as_string())
            if not observed.is_finite():
                raise InvalidOperation
            n = z3.RealVal(str(observed))
            target = z3.RealVal(str(expected))
        except (z3.Z3Exception, ValueError, InvalidOperation) as exc:
            raise Inconclusive(f"invalid numeric request/policy value {expected}") from exc
        match = {
            "NumericEquals": lambda: n == target,
            "NumericNotEquals": lambda: n == target,
            "NumericLessThan": lambda: n < target,
            "NumericLessThanEquals": lambda: n <= target,
            "NumericGreaterThan": lambda: n > target,
            "NumericGreaterThanEquals": lambda: n >= target,
        }[op]()
        match = z3.Not(match) if negated else match
        negated = False
    elif op.startswith("Date"):
        # ISO-8601 lexicographic ordering works only with canonical UTC formats.
        if not isinstance(expected, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", expected):
            raise Inconclusive("Date comparisons require canonical UTC timestamps")
        date_re = z3.Concat(z3.Loop(z3.Range("0", "9"), 4, 4), z3.Re("-"),
                 z3.Loop(z3.Range("0", "9"), 2, 2), z3.Re("-"),
                 z3.Loop(z3.Range("0", "9"), 2, 2), z3.Re("T"),
                 z3.Loop(z3.Range("0", "9"), 2, 2), z3.Re(":"),
                 z3.Loop(z3.Range("0", "9"), 2, 2), z3.Re(":"),
                 z3.Loop(z3.Range("0", "9"), 2, 2), z3.Re("Z"))
        digits = z3.Concat(z3.SubString(req, 0, 4), z3.SubString(req, 5, 2),
                           z3.SubString(req, 8, 2), z3.SubString(req, 11, 2),
                           z3.SubString(req, 14, 2), z3.SubString(req, 17, 2))
        num = z3.StrToInt(digits)
        target_num = int(expected.replace("-", "").replace(":", "").replace("T", "").replace("Z", ""))
        numeric_comp = {"DateEquals": num == target_num,
                        "DateNotEquals": num != target_num,
                        "DateLessThan": num < target_num,
                        "DateLessThanEquals": num <= target_num,
                        "DateGreaterThan": num > target_num,
                        "DateGreaterThanEquals": num >= target_num}[op]
        month = z3.StrToInt(z3.SubString(req, 5, 2))
        day = z3.StrToInt(z3.SubString(req, 8, 2))
        hour = z3.StrToInt(z3.SubString(req, 11, 2))
        minute = z3.StrToInt(z3.SubString(req, 14, 2))
        second = z3.StrToInt(z3.SubString(req, 17, 2))
        match = z3.And(z3.InRe(req, date_re), month >= 1, month <= 12,
                       day >= 1, day <= 31, hour >= 0, hour <= 23,
                       minute >= 0, minute <= 59, second >= 0, second <= 59,
                       numeric_comp)
        negated = False
    else:
        raise Inconclusive(f"unsupported condition operator {op}")
    return z3.Not(match) if negated else match


def condition_expr(conditions: Mapping[str, Any], ctx: Context,
                   overrides: Mapping[str, Any]) -> z3.BoolRef:
    clauses: list[z3.BoolRef] = []
    for raw_op, key_values in conditions.items():
        quantifier = None
        op = raw_op
        if op.startswith("ForAllValues:") or op.startswith("ForAnyValue:"):
            quantifier, op = op.split(":", 1)
        ifexists = op.endswith("IfExists")
        if ifexists:
            op = op[:-8]
        if op not in _SUPPORTED:
            raise Inconclusive(f"unsupported IAM condition operator: {raw_op}")
        if not isinstance(key_values, dict):
            raise Inconclusive(f"{raw_op} requires an object")
        for key, expected_raw in key_values.items():
            present, received = ctx.get(key, overrides)
            if op == "Null":
                expected = str(_seq(expected_raw)[0]).lower()
                if expected not in {"true", "false"}:
                    raise Inconclusive("Null must compare to true/false")
                clauses.append(z3.Not(present) if expected == "true" else present)
                continue
            expected_values = _seq(expected_raw)
            negative = op.startswith(("StringNot", "ArnNot", "NumericNot", "DateNot", "NotIp"))
            # A negated comparison with multiple policy values is NOR, not OR.
            def compare(v: z3.SeqRef) -> z3.BoolRef:
                values = [_condition_value(op, v, e, ctx, overrides) for e in expected_values]
                return _all(values) if negative else _any(values)
            comparisons = [compare(v) for v in received]
            if quantifier == "ForAllValues":
                body = _all(comparisons)
                clauses.append(z3.Or(z3.Not(present), body))
            elif quantifier == "ForAnyValue":
                body = _any(comparisons)
                clauses.append(z3.And(present, body))
            else:
                body = _any(comparisons)
                if ifexists or negative:
                    clauses.append(z3.Or(z3.Not(present), body))
                else:
                    clauses.append(z3.And(present, body))
    return _all(clauses)


def _statement_matches(stmt: dict[str, Any], action: str, resource: Any,
                       ctx: Context, overrides: Mapping[str, Any],
                       principal: str | None = None) -> z3.BoolRef:
    if "Action" in stmt and "NotAction" in stmt or "Resource" in stmt and "NotResource" in stmt:
        raise Inconclusive("Action/NotAction or Resource/NotResource both present")
    if "Action" not in stmt and "NotAction" not in stmt:
        raise Inconclusive("statement has neither Action nor NotAction")
    action_key = "Action" if "Action" in stmt else "NotAction"
    action_pats = _seq(stmt[action_key])
    if any(not isinstance(p, str) for p in action_pats):
        raise Inconclusive("symbolic Action/NotAction wildcard language is unsupported")
    action_match = _any([glob_match(ctx.as_str(action.lower()), p.lower() if isinstance(p, str) else p, ctx, overrides)
                         for p in action_pats])
    if action_key == "NotAction":
        action_match = z3.Not(action_match)
    resource_key = "Resource" if "Resource" in stmt else "NotResource"
    if resource_key in stmt:
        resource_match = _any([glob_match(ctx.as_str(resource), p, ctx, overrides) for p in _seq(stmt[resource_key])])
        if resource_key == "NotResource":
            resource_match = z3.Not(resource_match)
    else:
        resource_match = z3.BoolVal(True)  # trust policies allow omitted Resource
    principal_match = z3.BoolVal(True)
    if principal is not None:
        if "Principal" in stmt and "NotPrincipal" in stmt:
            raise Inconclusive("both Principal and NotPrincipal present")
        if "Principal" not in stmt and "NotPrincipal" not in stmt:
            raise Inconclusive("resource/trust statement missing Principal")
        inverted = "NotPrincipal" in stmt
        spec = stmt.get("NotPrincipal", stmt.get("Principal"))
        if spec == "*":
            principal_match = z3.BoolVal(True)
        elif isinstance(spec, dict):
            aws = _seq(spec.get("AWS", []))
            service = _seq(spec.get("Service", []))
            federation = _seq(spec.get("Federated", []))
            def principal_rule(pat: Any) -> z3.BoolRef:
                if isinstance(pat, str) and (pat.endswith(":root") or re.fullmatch(r"\d{12}", pat)):
                    account = pat.split(":")[4] if ":" in pat else pat
                    return z3.BoolVal(principal.split(":")[4] == account if ":" in principal else False)
                return glob_match(ctx.as_str(principal), pat, ctx, overrides)
            principal_match = _any([principal_rule(pat) for pat in aws + service + federation])
        elif isinstance(spec, str):
            principal_match = glob_match(ctx.as_str(principal), spec, ctx, overrides)
        else:
            raise Inconclusive("unsupported Principal shape")
        if inverted:
            principal_match = z3.Not(principal_match)
    cond = condition_expr(stmt.get("Condition", {}), ctx, overrides)
    return z3.And(action_match, resource_match, principal_match, cond)


def policy_decision(documents: list[dict[str, Any]], action: str, resource: Any,
                    ctx: Context, overrides: Mapping[str, Any],
                    principal: str | None = None) -> tuple[z3.BoolRef, z3.BoolRef]:
    """Returns (has_any_allow, has_any_explicit_deny); caller combines policy types."""
    allowed: list[z3.BoolRef] = []
    denied: list[z3.BoolRef] = []
    for index, source in enumerate(documents):
        document = parse_document(source, f"policy[{index}]")
        for stmt in _seq(document["Statement"]):
            if not isinstance(stmt, dict):
                raise Inconclusive("statement must be object")
            effect = stmt.get("Effect")
            if effect not in {"Allow", "Deny"}:
                raise Inconclusive(f"invalid policy Effect {effect}")
            if principal is None and "Resource" not in stmt and "NotResource" not in stmt:
                raise Inconclusive("identity policy statement lacks Resource/NotResource")
            match = _statement_matches(stmt, action, resource, ctx, overrides, principal)
            (allowed if effect == "Allow" else denied).append(match)
    return _any(allowed), _any(denied)


class IAMEvaluator:
    """Single-account IAM identity grants plus policy restrictions and role trust."""

    def __init__(self, snapshot: Snapshot, context: Context):
        self.graph = snapshot
        self.ctx = context

    @staticmethod
    def _account(arn: str) -> str:
        parts = arn.split(":")
        return parts[4] if len(parts) >= 6 else ""

    def _overrides(self, identity: Principal) -> dict[str, Any]:
        account = self._account(identity.arn)
        overrides: dict[str, Any] = {"aws:PrincipalArn": (identity.session_of or identity.arn) if identity.kind == "session" else identity.arn,
            "aws:PrincipalAccount": account,
            "aws:PrincipalIsAWSService": False,
            "aws:PrincipalType": "AssumedRole" if identity.kind == "session" else
                "User" if identity.kind == "user" else "Role",
            "__principal_tags_complete__": True}
        if ":user/" in identity.arn:
            overrides["aws:username"] = identity.arn.split("/")[-1]
        else:
            overrides["aws:username"] = None
        for key, value in identity.tags.items():
            overrides[f"aws:PrincipalTag/{key}"] = value
        return overrides

    def policies(self, principal: Principal) -> list[dict[str, Any]]:
        if principal.kind == "session":
            if not principal.session_of or principal.session_of not in self.graph.principals:
                raise Inconclusive(f"role session lacks collected base role: {principal.arn}")
            principal = self.graph.principals[principal.session_of]
        docs = list(principal.policies)
        arns = list(principal.attached)
        for group in principal.groups:
            if group not in self.graph.groups:
                raise Inconclusive(f"missing group {group}")
            data = self.graph.groups[group]
            docs += list(data.get("policies", []))
            arns += list(data.get("attached", []))
        for arn in arns:
            if arn not in self.graph.managed_policies:
                raise Inconclusive(f"managed policy document not collected: {arn}")
            docs.append(self.graph.managed_policies[arn])
        return docs

    def permitted(self, identity: Principal, action: str, resource: Any,
                  *, resource_policy: dict[str, Any] | None = None,
                  extra_context: Mapping[str, Any] | None = None) -> z3.BoolRef:
        overrides = self._overrides(identity)
        overrides.update(extra_context or {})
        iallow, ideny = policy_decision(self.policies(identity), action, resource, self.ctx, overrides)
        boundary_identity = (self.graph.principals[identity.session_of]
            if identity.kind == "session" and identity.session_of in self.graph.principals
            else identity)
        boundary = (self.graph.managed_policies.get(boundary_identity.boundary_arn)
                    if boundary_identity.boundary_arn else boundary_identity.boundary)
        if boundary_identity.boundary_arn and boundary is None:
            raise Inconclusive(f"boundary policy unavailable: {boundary_identity.boundary_arn}")
        if boundary is not None:
            ballow, bdeny = policy_decision([boundary], action, resource, self.ctx, overrides)
        else:
            ballow, bdeny = z3.BoolVal(True), z3.BoolVal(False)
        if identity.sessions:
            sallow, sdeny = policy_decision(identity.sessions, action, resource, self.ctx, overrides)
        else:
            sallow, sdeny = z3.BoolVal(True), z3.BoolVal(False)
        scp_allows: list[z3.BoolRef] = []
        scp_denies: list[z3.BoolRef] = []
        origin_account = self._account(identity.arn)
        target_account = self._account(resource) if isinstance(resource, str) else origin_account
        if isinstance(resource, str) and resource.startswith("arn:aws:s3:::"):
            bucket = resource.split("/", 1)[0]
            target_account = self.graph.metadata.get("resource_owners", {}).get(bucket)
            if not isinstance(target_account, str):
                raise Inconclusive(f"S3 bucket owner account not inventoried: {bucket}")
        if not target_account:
            target_account = origin_account
        if origin_account != self.graph.account_id and origin_account not in self.graph.scp_by_account:
            raise Inconclusive(f"missing originating account SCP inventory: {origin_account}")
        if target_account != origin_account and target_account not in self.graph.rcp_by_account:
            raise Inconclusive(f"missing target account RCP inventory: {target_account}")
        scp = self.graph.scp_by_account.get(origin_account,
                   self.graph.scp_layers if origin_account == self.graph.account_id else [])
        for layer in scp:
            allow, deny = policy_decision(layer, action, resource, self.ctx, overrides)
            scp_allows.append(allow)
            scp_denies.append(deny)
        rcp_allows: list[z3.BoolRef] = []
        rcp_denies: list[z3.BoolRef] = []
        # RCPs apply to a specific list of AWS services, not all resource types.
        rcp_services = {"s3", "sqs", "sns", "kms", "secretsmanager", "sts", "ec2",
            "lambda", "codebuild", "ecr", "events", "logs", "dynamodb", "s3express"}
        rcp_layers = self.graph.rcp_by_account.get(target_account, []) if action.split(":")[0].lower() in rcp_services else []
        for layer in rcp_layers:
            allow, deny = policy_decision(layer, action, resource, self.ctx, overrides,
                                          identity.arn)
            rcp_allows.append(allow)
            rcp_denies.append(deny)
        rallow, rdeny = z3.BoolVal(False), z3.BoolVal(False)
        role_allow = z3.BoolVal(False)
        if resource_policy is not None:
            rallow, rdeny = policy_decision([resource_policy], action, resource, self.ctx, overrides, identity.arn)
            if identity.kind == "session":
                if not identity.session_of:
                    raise Inconclusive("assumed-role session missing session_of")
                role_allow, role_deny = policy_decision([resource_policy], action, resource,
                                        self.ctx, overrides, identity.session_of)
                rdeny = z3.Or(rdeny, role_deny)
        no_deny = z3.Not(z3.Or(ideny, bdeny, sdeny, rdeny, *scp_denies, *rcp_denies))
        identity_grant = z3.And(iallow, ballow, sallow)
        # Cross-account calls require a grant on EACH side. A same-account
        # resource-policy user exemption does not apply across account boundaries.
        if target_account != origin_account:
            if resource_policy is None:
                raise Inconclusive(f"cross-account resource policy missing for {resource}")
            return z3.And(no_deny, *scp_allows, *rcp_allows, identity_grant, rallow)
        # Same-account direct resource-policy user grants bypass *implicit* identity/boundary
        # denies; IAM-role ARN grants remain subject to boundary/session intersections.
        if identity.kind == "session":
            grant = z3.Or(identity_grant, rallow, z3.And(role_allow, ballow, sallow))
        elif identity.kind == "user" and not identity.sessions:
            grant = z3.Or(identity_grant, rallow)
        else:
            grant = z3.Or(identity_grant, z3.And(rallow, ballow, sallow))
        # IAM NotPrincipal Deny can deny an IAM principal with a boundary even
        # where it would not otherwise match (AWS-specific exception).
        boundary_special_denies: list[z3.BoolRef] = []
        if resource_policy is not None and boundary is not None:
            for stmt in (resource_policy.get("Statement", [])
                         if isinstance(resource_policy.get("Statement", []), list)
                         else [resource_policy.get("Statement")]):
                if isinstance(stmt, dict) and stmt.get("Effect") == "Deny" and "NotPrincipal" in stmt:
                    # With boundaries, NotPrincipal Deny targets the principal
                    # regardless of exclusion, but still requires matching
                    # Action, Resource, and Condition.
                    effective = dict(stmt)
                    effective.pop("NotPrincipal")
                    effective["Principal"] = "*"
                    boundary_special_denies.append(_statement_matches(
                        effective, action, resource, self.ctx, overrides, identity.arn))
        return z3.And(no_deny, z3.Not(_any(boundary_special_denies)), *scp_allows,
                      *rcp_allows, grant)

    def assume(self, source: Principal, target: Principal) -> z3.BoolRef:
        if target.trust is None:
            return z3.BoolVal(False)
        statements = target.trust.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        if any(isinstance(stmt, dict) and "NotPrincipal" in stmt for stmt in statements):
            raise Inconclusive("NotPrincipal is invalid in IAM role trust policy")
        cross = self._account(source.arn) != self._account(target.arn)
        if cross:
            # The trust policy is applied by the target account separately; the
            # source identity must have an explicit outgoing sts:AssumeRole grant.
            # The outgoing identity grant is evaluated against the TARGET ARN,
            # without mistakenly treating the trust document as a same-account grant.
            overrides = self._overrides(source)
            allow, deny = policy_decision(self.policies(source), "sts:AssumeRole", target.arn,
                                          self.ctx, overrides)
            caller = z3.And(allow, z3.Not(deny))
            origin = self._account(source.arn)
            if origin not in self.graph.scp_by_account and origin != self.graph.account_id:
                raise Inconclusive(f"missing SCP inventory for source account {origin}")
            layers = self.graph.scp_by_account.get(origin, self.graph.scp_layers)
            for layer in layers:
                a, d = policy_decision(layer, "sts:AssumeRole", target.arn, self.ctx, overrides)
                caller = z3.And(caller, a, z3.Not(d))
            if source.boundary is not None or source.boundary_arn is not None:
                boundary = self.graph.managed_policies.get(source.boundary_arn) if source.boundary_arn else source.boundary
                if boundary is None:
                    raise Inconclusive("cross-account caller boundary missing")
                a, d = policy_decision([boundary], "sts:AssumeRole", target.arn, self.ctx, overrides)
                caller = z3.And(caller, a, z3.Not(d))
            if source.sessions:
                a, d = policy_decision(source.sessions, "sts:AssumeRole", target.arn, self.ctx, overrides)
                caller = z3.And(caller, a, z3.Not(d))
        else:
            # Trusting the account root delegates to *identity-policy* grants;
            # only a direct same-account principal ARN trust can independently
            # grant an IAM user sts:AssumeRole without an identity Allow.
            from copy import deepcopy
            direct_statements = []
            all_statements = target.trust.get("Statement", [])
            if isinstance(all_statements, dict):
                all_statements = [all_statements]
            for statement in all_statements:
                if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
                    continue
                specified = statement.get("Principal")
                aws = specified.get("AWS", []) if isinstance(specified, dict) else []
                aws_values = aws if isinstance(aws, list) else [aws]
                if source.arn in aws_values:
                    direct_statements.append(deepcopy(statement))
            direct_doc = {"Statement": direct_statements}
            caller = self.permitted(source, "sts:AssumeRole", target.arn,
                resource_policy=direct_doc if direct_statements else None)
        overrides = self._overrides(source)
        trusted_allow, trusted_deny = policy_decision([target.trust], "sts:AssumeRole", target.arn,
                                                       self.ctx, overrides, source.arn)
        return z3.And(caller, trusted_allow, z3.Not(trusted_deny))
