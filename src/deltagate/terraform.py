"""Project Terraform plan JSON onto a saved IAM graph; no provider execution needed."""
from __future__ import annotations

from copy import deepcopy
import json
import re
from pathlib import Path
from typing import Any

from .models import DeltaGateError, Inconclusive, Principal, Snapshot, parse_document


def unknowns(after: Any, flags: Any, path: str) -> Any:
    """Preserve Terraform-computed leaves as distinct *stable* symbolic constants."""
    if flags is True:
        return {"$symbolic": path}
    if isinstance(after, dict) or isinstance(flags, dict):
        result = deepcopy(after) if isinstance(after, dict) else {}
        for key, status in (flags if isinstance(flags, dict) else {}).items():
            result[key] = unknowns(result.get(key), status, f"{path}.{key}")
        return result
    if isinstance(flags, list):
        result = deepcopy(after) if isinstance(after, list) else [None] * len(flags)
        for index, status in enumerate(flags):
            while index >= len(result):
                result.append(None)
            result[index] = unknowns(result[index], status, f"{path}.{index}")
        return result
    return deepcopy(after)


def _concrete(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise Inconclusive(f"{label} changes graph topology but is not known at plan time")
    return value


def _identity_arn(kind: str, obj: dict[str, Any], account: str, address: str) -> str:
    if isinstance(obj.get("arn"), str):
        return obj["arn"]
    name = _concrete(obj.get("name"), f"{address}.name")
    path = obj.get("path", "/")
    path = _concrete(path, f"{address}.path")
    return f"arn:aws:iam::{account}:{kind}/{path.strip('/') + '/' if path.strip('/') else ''}{name}"


def _policy_arn(obj: dict[str, Any], account: str, address: str) -> str:
    if isinstance(obj.get("arn"), str):
        return obj["arn"]
    name = _concrete(obj.get("name"), f"{address}.name")
    path = _concrete(obj.get("path", "/"), f"{address}.path")
    return f"arn:aws:iam::{account}:policy/{path.strip('/') + '/' if path.strip('/') else ''}{name}"


def _find_identity(snapshot: Snapshot, kind: str, name: str) -> str:
    matches = [p.arn for p in snapshot.principals.values()
               if p.kind == kind and p.arn.rsplit("/", 1)[-1] == name]
    if len(matches) > 1:
        raise Inconclusive(f"ambiguous {kind} IAM name {name}")
    return matches[0] if matches else f"arn:aws:iam::{snapshot.account_id}:{kind}/{name}"


def _find_group(snapshot: Snapshot, name: str) -> str:
    matches = [arn for arn in snapshot.groups if arn.rsplit("/", 1)[-1] == name]
    if len(matches) > 1:
        raise Inconclusive(f"ambiguous IAM group name {name}")
    return matches[0] if matches else f"arn:aws:iam::{snapshot.account_id}:group/{name}"


def _inline(snapshot: Snapshot, kind: str, obj: dict[str, Any], field: str, document: dict[str, Any],
            deleting: bool) -> None:
    identity = obj.get(kind)
    if not isinstance(identity, str):
        raise Inconclusive(f"inline policy principal {kind} must be known")
    arn = _find_group(snapshot, identity) if kind == "group" else _find_identity(snapshot, kind, identity)
    if kind == "group":
        owner = snapshot.groups.setdefault(arn, {"policies": [], "attached": []})
    else:
        owner = snapshot.principals.setdefault(arn, Principal(arn=arn, kind=kind))
    policies = owner["policies"] if isinstance(owner, dict) else owner.policies
    # Terraform policy resource names become stable metadata Sid-free markers.
    entry_name = _concrete(obj.get("name"), "inline policy name")
    marker = "deltagate:" + field + ":" + entry_name
    policies[:] = [p for p in policies if p.get("_deltagate_key") != marker]
    if not deleting:
        doc = deepcopy(document)
        doc["_deltagate_key"] = marker
        policies.append(doc)


def _attach(snapshot: Snapshot, kind: str, obj: dict[str, Any], deleting: bool) -> None:
    policy_arn = _concrete(obj.get("policy_arn"), "policy attachment ARN")
    if kind == "group":
        group = _concrete(obj.get("group"), "group attachment owner")
        owner = snapshot.groups.setdefault(_find_group(snapshot, group),
                                           {"policies": [], "attached": []})
        attached = owner["attached"]
    else:
        name = _concrete(obj.get(kind), "policy attachment owner")
        arn = _find_identity(snapshot, kind, name)
        owner = snapshot.principals.setdefault(arn, Principal(arn=arn, kind=kind))
        attached = owner.attached
    attached[:] = [p for p in attached if p != policy_arn]
    if not deleting:
        attached.append(policy_arn)


def _apply_one(snapshot: Snapshot, type_name: str, obj: dict[str, Any], deleting: bool,
               address: str) -> None:
    account = snapshot.account_id
    if type_name in {"aws_iam_role", "aws_iam_user"}:
        kind = type_name.removeprefix("aws_iam_")
        arn = _identity_arn(kind, obj, account, address)
        if deleting:
            snapshot.principals.pop(arn, None)
            return
        old = snapshot.principals.get(arn, Principal(arn=arn, kind=kind))
        old.kind = kind
        if kind == "role":
            old.trust = parse_document(obj.get("assume_role_policy"), "role trust")
        if "permissions_boundary" in obj:
            boundary_arn = obj["permissions_boundary"]
            if boundary_arn is None:
                old.boundary = None
                old.boundary_arn = None
            elif isinstance(boundary_arn, str):
                if boundary_arn not in snapshot.managed_policies:
                    raise Inconclusive(f"boundary policy document unavailable: {boundary_arn}")
                old.boundary = snapshot.managed_policies[boundary_arn]
                old.boundary_arn = boundary_arn
            else:
                raise Inconclusive("symbolic permissions boundary requires AWS resolution")
        if "tags" in obj:
            if not isinstance(obj["tags"], dict) or any(not isinstance(v, str) for v in obj["tags"].values()):
                raise Inconclusive("symbolic principal tags not representable as graph metadata")
            old.tags = obj["tags"]
        snapshot.principals[arn] = old
    elif type_name == "aws_iam_policy":
        arn = _policy_arn(obj, account, address)
        if deleting:
            snapshot.managed_policies.pop(arn, None)
        else:
            snapshot.managed_policies[arn] = parse_document(obj.get("policy"), address)
    elif type_name == "aws_iam_group":
        name = _concrete(obj.get("name"), "group name")
        arn = f"arn:aws:iam::{account}:group/{name}"
        if deleting:
            snapshot.groups.pop(arn, None)
        else:
            snapshot.groups.setdefault(arn, {"policies": [], "attached": []})
    elif type_name in {"aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}:
        kind = type_name.split("_")[2]
        # Terraform's `role`, `user`, `group` attributes are names, not ARNs.
        _inline(snapshot, kind, obj, type_name, parse_document(obj.get("policy"), address)
                if not deleting else {"Statement": []}, deleting)
    elif type_name in {"aws_iam_role_policy_attachment", "aws_iam_user_policy_attachment",
                       "aws_iam_group_policy_attachment"}:
        _attach(snapshot, type_name.split("_")[2], obj, deleting)
    elif type_name == "aws_iam_policy_attachment":
        policy_arn = _concrete(obj.get("policy_arn"), "policy attachment ARN")
        for attr, kind in (("roles", "role"), ("users", "user"), ("groups", "group")):
            values = obj.get(attr, [])
            if not isinstance(values, list):
                raise Inconclusive(f"{address}.{attr} must be known")
            for value in values:
                name = _concrete(value, f"{address}.{attr}")
                if kind == "group":
                    owner = snapshot.groups.setdefault(_find_group(snapshot, name),
                                                         {"policies": [], "attached": []})
                    attached = owner["attached"]
                else:
                    arn = _find_identity(snapshot, kind, name)
                    owner = snapshot.principals.setdefault(arn, Principal(arn=arn, kind=kind))
                    attached = owner.attached
                attached[:] = [a for a in attached if a != policy_arn]
                if not deleting:
                    attached.append(policy_arn)
    elif type_name == "aws_iam_user_group_membership":
        username = _concrete(obj.get("user"), "membership user")
        arn = _find_identity(snapshot, "user", username)
        user = snapshot.principals.setdefault(arn, Principal(arn=arn, kind="user"))
        user.groups = ([] if deleting else [_find_group(snapshot, _concrete(g, "group name"))
                                           for g in obj.get("groups", [])])
    elif type_name == "aws_iam_group_membership":
        group = _find_group(snapshot, _concrete(obj.get('group'), 'membership group'))
        members = obj.get("users", [])
        if not isinstance(members, list):
            raise Inconclusive("group membership users unknown")
        for user in snapshot.principals.values():
            if user.kind == "user" and group in user.groups:
                user.groups.remove(group)
        if not deleting:
            for name in members:
                arn = _find_identity(snapshot, "user", _concrete(name, 'member'))
                user = snapshot.principals.setdefault(arn, Principal(arn=arn, kind="user"))
                user.groups.append(group)
    elif type_name in {"aws_s3_bucket_policy", "aws_sqs_queue_policy"}:
        if type_name == "aws_s3_bucket_policy":
            bucket = _concrete(obj.get("bucket"), "S3 bucket name")
            arn = f"arn:aws:s3:::{bucket}"
        else:
            url = _concrete(obj.get("queue_url"), "SQS queue URL")
            arn = snapshot.metadata.get("queue_urls", {}).get(url)
            if not isinstance(arn, str):
                raise Inconclusive(f"SQS URL-to-ARN mapping requires collected queue ARN: {url}")
        if deleting:
            snapshot.resource_policies.pop(arn, None)
        else:
            snapshot.resource_policies[arn] = parse_document(obj.get("policy"), address)
    elif type_name == "aws_secretsmanager_secret_policy":
        arn = _concrete(obj.get("secret_arn"), f"{address}.secret_arn")
        if deleting:
            snapshot.resource_policies.pop(arn, None)
        else:
            snapshot.resource_policies[arn] = parse_document(obj.get("policy"), address)
    elif type_name == "aws_sns_topic_policy":
        arn = _concrete(obj.get("arn"), f"{address}.arn")
        if deleting:
            snapshot.resource_policies.pop(arn, None)
        else:
            snapshot.resource_policies[arn] = parse_document(obj.get("policy"), address)
    elif type_name.startswith("aws_"):
        # Fail-closed for ALL unrecognized AWS managed resource types, not just aws_iam_*.
        # Important: Organizations, KMS, Lambda permission, Secrets Manager, EC2 instance
        # profiles, access keys, and account-level controls MUST NEVER silently pass.
        raise Inconclusive(f"unsupported authorization-changing Terraform resource: {type_name}")


def project(snapshot: Snapshot, plan: dict[str, Any]) -> Snapshot:
    if not isinstance(plan.get("resource_changes"), list):
        raise DeltaGateError("terraform show -json must contain resource_changes")
    result = deepcopy(snapshot)
    changes = plan["resource_changes"]
    # Two-pass processing: managed policy docs first, then role boundary resolution.
    order = {"aws_iam_policy": 0, "aws_iam_group": 1, "aws_iam_role": 2, "aws_iam_user": 2}
    for change in sorted(changes, key=lambda x: order.get(x.get("type"), 3)):
        if change.get("mode", "managed") == "data":
            continue
        actions = change.get("change", {}).get("actions", [])
        if actions == ["no-op"] or not actions:
            continue
        if actions not in (["create"], ["update"], ["delete"], ["delete", "create"], ["create", "delete"]):
            raise Inconclusive(f"unsupported Terraform action {actions}")
        typ = change.get("type", "")
        address = change.get("address", "unknown")
        before = change["change"].get("before")
        after = unknowns(change["change"].get("after"), change["change"].get("after_unknown", {}), address)
        # Updates to relationship/policy resources must remove the *old* edge/document.
        # Identity updates must preserve their attached policies and graph node.
        relationship = typ in {
            "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy",
            "aws_iam_group_policy", "aws_iam_role_policy_attachment",
            "aws_iam_user_policy_attachment", "aws_iam_group_policy_attachment",
            "aws_iam_user_group_membership", "aws_iam_group_membership",
            "aws_iam_policy_attachment", "aws_sns_topic_policy",
            "aws_secretsmanager_secret_policy",
            "aws_s3_bucket_policy", "aws_sqs_queue_policy",
        }
        if ("delete" in actions or ("update" in actions and relationship)) and isinstance(before, dict):
            _apply_one(result, typ, before, True, address)
        # Terraform may encode an IAM identity's rename as update or replace.
        if actions == ["update"] and typ in {"aws_iam_role", "aws_iam_user"} and isinstance(before, dict):
            old_arn = _identity_arn(typ.removeprefix("aws_iam_"), before, result.account_id, address)
            new_arn = _identity_arn(typ.removeprefix("aws_iam_"), after, result.account_id, address) if isinstance(after, dict) else old_arn
            if old_arn != new_arn:
                result.principals.pop(old_arn, None)
        if "create" in actions or "update" in actions:
            if not isinstance(after, dict):
                raise Inconclusive(f"{address}: no after object")
            _apply_one(result, typ, after, False, address)
    # Managed boundary updates must propagate to existing IAM entities. Snapshots
    # collected before boundary_arn was added still retain their literal boundary.
    for principal in result.principals.values():
        if principal.boundary_arn:
            if principal.boundary_arn not in result.managed_policies:
                raise Inconclusive(f"boundary document was removed: {principal.boundary_arn}")
            principal.boundary = result.managed_policies[principal.boundary_arn]
    result.metadata["projection"] = "terraform-show-json"
    return result


def load_plan(path: str | Path) -> dict[str, Any]:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DeltaGateError(f"invalid Terraform plan JSON {path}: {exc}") from exc
