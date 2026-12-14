from unittest.mock import MagicMock
from deltagate.collector import AWSCollector


def test_paginated_account_inventory_without_real_aws():
    user = {"Arn": "arn:aws:iam::123456789012:user/alice", "UserPolicyList": [
        {"PolicyName": "policy", "PolicyDocument": {"Statement": [
            {"Effect": "Allow", "Action": "iam:ListRoles", "Resource": "*"}]}}],
        "GroupList": ["sec"], "AttachedManagedPolicies": []}
    policy = {"Arn": "arn:aws:iam::123456789012:policy/review", "DefaultVersionId": "v1",
              "PolicyVersionList": [{"VersionId": "v1", "Document": {"Statement": []}}]}
    pages = [{"UserDetailList": [user], "Policies": [policy]}, {"GroupDetailList": [
        {"Arn": "arn:aws:iam::123456789012:group/sec", "GroupPolicyList": [],
         "AttachedManagedPolicies": []}]}]
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}
    iam = MagicMock()
    iam.get_paginator.return_value.paginate.return_value = pages
    session = MagicMock()
    session.client.side_effect = lambda service: {"sts": sts, "iam": iam}[service]
    snap = AWSCollector(session, include_organizations=False).collect()
    assert len(snap.principals) == 1
    assert len(snap.groups) == 1
    assert len(snap.managed_policies) == 1
    assert snap.principals[user["Arn"]].policies[0]["_deltagate_key"].endswith(":policy")
