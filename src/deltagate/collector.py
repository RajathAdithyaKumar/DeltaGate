"""Read-only AWS IAM and AWS Organizations authorization inventory."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from typing import Any

from .models import Inconclusive, Principal, Snapshot, parse_document

LOG = logging.getLogger(__name__)


def _inline(items: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    result = []
    for entry in items:
        doc = parse_document(entry["PolicyDocument"])
        doc["_deltagate_key"] = f"deltagate:aws_iam_{kind}_policy:{entry['PolicyName']}"
        result.append(doc)
    return result


def _attached(items: list[dict[str, Any]]) -> list[str]:
    return [entry["PolicyArn"] for entry in items]


class AWSCollector:
    def __init__(self, session: Any, include_organizations: bool = True,
                 resource_services: tuple[str, ...] = ()):
        self.session = session
        self.include_organizations = include_organizations
        self.resource_services = resource_services
        if set(resource_services) - {"s3", "sqs", "sns", "secretsmanager"}:
            raise Inconclusive("unsupported resource inventory service")

    def collect(self) -> Snapshot:
        from botocore.exceptions import ClientError, BotoCoreError
        try:
            account = self.session.client("sts").get_caller_identity()["Account"]
            snap = Snapshot(account_id=account)
            iam = self.session.client("iam")
            pages = iam.get_paginator("get_account_authorization_details").paginate(
                Filter=["User", "Group", "Role", "LocalManagedPolicy", "AWSManagedPolicy"])
            for page in pages:
                for item in page.get("Policies", []):
                    version = next((v for v in item.get("PolicyVersionList", [])
                                    if v["VersionId"] == item.get("DefaultVersionId")), None)
                    if version:
                        snap.managed_policies[item["Arn"]] = parse_document(version["Document"])
                for item in page.get("GroupDetailList", []):
                    snap.groups[item["Arn"]] = {
                        "policies": _inline(item.get("GroupPolicyList", []), "group"),
                        "attached": _attached(item.get("AttachedManagedPolicies", [])),
                    }
                for item in page.get("UserDetailList", []):
                    p = Principal(arn=item["Arn"], kind="user",
                        policies=_inline(item.get("UserPolicyList", []), "user"),
                        attached=_attached(item.get("AttachedManagedPolicies", [])),
                        groups=[f"arn:aws:iam::{account}:group/{name}" for name in item.get("GroupList", [])],
                        tags={x["Key"]: x["Value"] for x in item.get("Tags", [])})
                    if item.get("PermissionsBoundary"):
                        p.boundary_arn = item["PermissionsBoundary"]["PermissionsBoundaryArn"]
                        p.boundary = self._managed(iam, snap, p.boundary_arn)
                    snap.principals[p.arn] = p
                for item in page.get("RoleDetailList", []):
                    p = Principal(arn=item["Arn"], kind="role",
                        policies=_inline(item.get("RolePolicyList", []), "role"),
                        attached=_attached(item.get("AttachedManagedPolicies", [])),
                        trust=parse_document(item["AssumeRolePolicyDocument"]),
                        tags={x["Key"]: x["Value"] for x in item.get("Tags", [])})
                    if item.get("PermissionsBoundary"):
                        p.boundary_arn = item["PermissionsBoundary"]["PermissionsBoundaryArn"]
                        p.boundary = self._managed(iam, snap, p.boundary_arn)
                    snap.principals[p.arn] = p
            # User GroupList contains *names*, while groups can have IAM paths.
            by_name = {arn.rsplit("/", 1)[-1]: arn for arn in snap.groups}
            for principal in snap.principals.values():
                if principal.kind == "user":
                    principal.groups = [by_name.get(g.rsplit("/", 1)[-1], g)
                                        for g in principal.groups]
            if self.include_organizations:
                snap.scp_layers = self._organization_layers(account, "SERVICE_CONTROL_POLICY")
                snap.scp_by_account[account] = snap.scp_layers
                snap.rcp_by_account[account] = self._organization_layers(account, "RESOURCE_CONTROL_POLICY")
            if self.resource_services:
                self._resource_policies(snap)
            snap.metadata.update({"collected_at": datetime.now(timezone.utc).isoformat(),
                             "organizations_collected": self.include_organizations,
                             "resource_services": list(self.resource_services),
                             "limitations": "Service ACLs, KMS grants, VPC endpoints and non-inventoried services are not evaluated"})
            LOG.info("baseline_collected", extra={"principals": len(snap.principals), "account": account})
            return snap
        except (ClientError, BotoCoreError, KeyError, TypeError) as exc:
            raise Inconclusive(f"AWS baseline incomplete: {exc}") from exc

    @staticmethod
    def _managed(iam: Any, snap: Snapshot, arn: str) -> dict[str, Any]:
        if arn not in snap.managed_policies:
            policy = iam.get_policy(PolicyArn=arn)["Policy"]
            doc = iam.get_policy_version(PolicyArn=arn,
                VersionId=policy["DefaultVersionId"])["PolicyVersion"]["Document"]
            snap.managed_policies[arn] = parse_document(doc)
        return snap.managed_policies[arn]

    def _organization_layers(self, account: str, policy_type: str) -> list[list[dict[str, Any]]]:
        from botocore.exceptions import ClientError
        org = self.session.client("organizations")
        try:
            roots = org.list_roots().get("Roots", [])
            if roots and not any(entry.get("Type") == policy_type and
                                 entry.get("Status") == "ENABLED"
                                 for root in roots for entry in root.get("PolicyTypes", [])):
                return []
            targets: list[str] = []
            current = account
            while True:
                targets.append(current)
                parents = org.list_parents(ChildId=current).get("Parents", [])
                if len(parents) != 1:
                    raise Inconclusive(f"expected one Organizations parent for {current}")
                current = parents[0]["Id"]
                if parents[0]["Type"] == "ROOT":
                    targets.append(current)
                    break
            layers: list[list[dict[str, Any]]] = []
            for target in reversed(targets):
                policies: list[dict[str, Any]] = []
                pages = org.get_paginator("list_policies_for_target").paginate(
                    TargetId=target, Filter=policy_type)
                for page in pages:
                    for policy in page.get("Policies", []):
                        content = org.describe_policy(PolicyId=policy["Id"])["Policy"]["Content"]
                        policies.append(parse_document(content))
                if not policies and policy_type == "SERVICE_CONTROL_POLICY":
                    raise Inconclusive(f"Organizations SCP layer has no policies: {target}")
                if policies:
                    layers.append(policies)
            return layers
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "AWSOrganizationsNotInUseException":
                return []
            raise Inconclusive(f"cannot read {policy_type} hierarchy: {exc}") from exc

    def _resource_policies(self, snap: Snapshot) -> None:
        """Paginated read-only inventory; permission failures MUST abort collection."""
        from botocore.exceptions import ClientError
        def code(exc: ClientError) -> str:
            return str(exc.response.get("Error", {}).get("Code", ""))

        if "s3" in self.resource_services:
            s3 = self.session.client("s3")
            # ListBuckets optionally returns ContinuationToken on large inventories.
            token = None
            while True:
                request = {"ContinuationToken": token} if token else {}
                page = s3.list_buckets(**request)
                for bucket in page.get("Buckets", []):
                    name = bucket["Name"]
                    snap.metadata.setdefault("resource_owners", {})[f"arn:aws:s3:::{name}"] = snap.account_id
                    try:
                        policy = s3.get_bucket_policy(Bucket=name)["Policy"]
                    except ClientError as exc:
                        if code(exc) in {"NoSuchBucketPolicy", "NoSuchBucket", "NoSuchPolicy"}:
                            continue
                        raise
                    snap.resource_policies[f"arn:aws:s3:::{name}"] = parse_document(policy)
                token = page.get("ContinuationToken")
                if not token:
                    break
        if "sqs" in self.resource_services:
            sqs = self.session.client("sqs")
            for page in sqs.get_paginator("list_queues").paginate():
                for queue_url in page.get("QueueUrls", []):
                    attrs = sqs.get_queue_attributes(QueueUrl=queue_url,
                        AttributeNames=["QueueArn", "Policy"])["Attributes"]
                    if "Policy" in attrs:
                        snap.resource_policies[attrs["QueueArn"]] = parse_document(attrs["Policy"])
                    # Resolve Terraform queue_url -> ARN for projection.
                    snap.metadata.setdefault("queue_urls", {})[queue_url] = attrs["QueueArn"]
        if "sns" in self.resource_services:
            sns = self.session.client("sns")
            for page in sns.get_paginator("list_topics").paginate():
                for topic in page.get("Topics", []):
                    arn = topic["TopicArn"]
                    policy = sns.get_topic_attributes(TopicArn=arn)["Attributes"].get("Policy")
                    if policy:
                        snap.resource_policies[arn] = parse_document(policy)
        if "secretsmanager" in self.resource_services:
            sm = self.session.client("secretsmanager")
            for page in sm.get_paginator("list_secrets").paginate():
                for secret in page.get("SecretList", []):
                    arn = secret["ARN"]
                    try:
                        policy = sm.get_resource_policy(SecretId=arn).get("ResourcePolicy")
                    except ClientError as exc:
                        if code(exc) in {"ResourceNotFoundException"}:
                            continue
                        raise
                    if policy:
                        snap.resource_policies[arn] = parse_document(policy)
