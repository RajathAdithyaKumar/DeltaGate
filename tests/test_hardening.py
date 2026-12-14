"""Dependency-independent fail-closed regressions and provenance verification."""
from io import BytesIO
import hashlib
import json
from pathlib import Path
import zipfile
from unittest.mock import MagicMock
import pytest

from deltagate.models import Inconclusive, Snapshot, Principal, merge_snapshots
from deltagate.terraform import project
from deltagate.collector import AWSCollector


def one_change(kind, after=None, before=None, action="create"):
    return {"resource_changes": [{"type": kind, "address": kind + ".test",
        "mode": "managed", "change": {"actions": [action], "before": before,
                                          "after": after or {}, "after_unknown": {}}}]}


@pytest.mark.parametrize("kind", [
    "aws_organizations_policy_attachment", "aws_kms_key", "aws_lambda_permission",
    "aws_iam_access_key", "aws_iam_instance_profile", "aws_ec2_instance_connect_endpoint",
    "aws_secretsmanager_secret", "aws_cloudtrail", "aws_iam_account_password_policy",
    "aws_s3_bucket_public_access_block", "aws_ecs_task_definition",
    "aws_ssm_parameter", "aws_s3_access_point_policy",
])
def test_unmodeled_aws_changes_never_silently_pass(kind):
    with pytest.raises(Inconclusive, match="unsupported authorization-changing"):
        project(Snapshot(account_id="123456789012"), one_change(kind))


def test_non_aws_derived_resources_do_not_fail_gate():
    snap = Snapshot(account_id="123456789012")
    out = project(snap, one_change("random_id", {"hex": "1234"}))
    assert out.principals == {}


def test_managed_policy_change_propagates_to_existing_boundary():
    account = "123456789012"
    arn = f"arn:aws:iam::{account}:policy/Boundary"
    original = {"Statement": [{"Effect":"Allow", "Action":"iam:ListRoles", "Resource":"*"}]}
    changed = {"Statement": [{"Effect":"Allow", "Action":"iam:*", "Resource":"*"}]}
    user = Principal(arn=f"arn:aws:iam::{account}:user/demo", kind="user",
                     boundary=original, boundary_arn=arn)
    snap = Snapshot(account_id=account, principals={user.arn: user}, managed_policies={arn: original})
    out = project(snap, one_change("aws_iam_policy", {"name": "Boundary", "arn": arn,
                    "policy": json.dumps(changed)},
                    {"name": "Boundary", "arn": arn, "policy": json.dumps(original)}, "update"))
    assert out.principals[user.arn].boundary == changed
    assert snap.principals[user.arn].boundary == original


def test_cross_account_merge_requires_org_inventory():
    primary = Snapshot(account_id="111111111111")
    external = Snapshot(account_id="222222222222")
    with pytest.raises(Inconclusive, match="organizations inventory"):
        merge_snapshots(primary, [external])
    external.metadata["organizations_collected"] = True
    merged = merge_snapshots(primary, [external])
    assert "222222222222" in merged.scp_by_account


def test_sqs_policy_mapping_projected():
    url = "https://sqs.us-east-1.amazonaws.com/123456789012/queue"
    arn = "arn:aws:sqs:us-east-1:123456789012:queue"
    snap = Snapshot(account_id="123456789012", metadata={"queue_urls": {url: arn}})
    doc = {"Statement": [{"Effect":"Allow", "Principal":"*", "Action":"sqs:SendMessage", "Resource":arn}]}
    out = project(snap, one_change("aws_sqs_queue_policy", {"queue_url":url,"policy":json.dumps(doc)}))
    assert out.resource_policies[arn] == doc


def test_corpus_variations_are_semantically_different():
    corpus = json.loads((Path(__file__).parent / "fixtures/scenarios.json").read_text())
    assert len(corpus) == 30
    # Semantic input pair uniqueness, not just renamed Terraform resource names.
    signatures = {json.dumps([row["baseline"]["principals"],
                             row["escalating_plan"]["resource_changes"][0]["change"]["after"]],
                             sort_keys=True) for row in corpus}
    assert len(signatures) == 30


def test_verified_plan_artifact_rejects_wrong_sha():
    import importlib.util
    source = Path(__file__).resolve().parents[1]/"scripts/fetch_attested_plan.py"
    module = importlib.util.module_from_spec(importlib.util.spec_from_file_location("fetch_plan", source))
    assert module.__spec__ and module.__spec__.loader
    module.__spec__.loader.exec_module(module)
    plan = json.dumps({"resource_changes": []}).encode()
    manifest = {"head_sha":"a"*40, "pr_number":12, "run_id":111,
                "repository":"owner/repo", "plan_sha256":hashlib.sha256(plan).hexdigest()}
    data = BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("manifest.json", json.dumps(manifest))
        z.writestr("plan.json", plan)
    valid = module.verified_artifact(data.getvalue(), head="a"*40, pr=12, run=111, repository="owner/repo")
    assert valid == plan
    with pytest.raises(module.ProvenanceError, match="head_sha"):
        module.verified_artifact(data.getvalue(), head="b"*40, pr=12, run=111, repository="owner/repo")


def test_resource_inventory_s3_and_sqs_without_live_aws():
    from botocore.exceptions import ClientError
    client_s3 = MagicMock()
    client_s3.list_buckets.return_value = {"Buckets":[{"Name":"reports"}]}
    s3doc = {"Statement":[{"Effect":"Allow", "Action":"s3:GetObject",
                             "Principal":"*", "Resource":"arn:aws:s3:::reports/*"}]}
    client_s3.get_bucket_policy.return_value = {"Policy":json.dumps(s3doc)}
    client_sqs = MagicMock()
    url = "https://sqs.us-east-1.amazonaws.com/123456789012/q"
    client_sqs.get_paginator.return_value.paginate.return_value = [{"QueueUrls":[url]}]
    client_sqs.get_queue_attributes.return_value = {"Attributes":{
        "QueueArn":"arn:aws:sqs:us-east-1:123456789012:q", "Policy":json.dumps(s3doc)}}
    session = MagicMock()
    session.client.side_effect = lambda name: {"s3":client_s3, "sqs":client_sqs}[name]
    snap = Snapshot(account_id="123456789012")
    AWSCollector(session, False, ("s3", "sqs"))._resource_policies(snap)
    assert len(snap.resource_policies) == 2
    assert snap.metadata["queue_urls"][url] == "arn:aws:sqs:us-east-1:123456789012:q"


def test_live_baseline_completeness_fails_closed():
    from deltagate.models import validate_baseline
    with pytest.raises(Inconclusive, match="Organizations"):
        validate_baseline(Snapshot(account_id="123456789012"))


def test_scout_crosscheck_reports_nonoverlap(tmp_path):
    from deltagate.scout import compare_scout
    dg = tmp_path / 'report.json'
    sc = tmp_path / 'scoutsuite.json'
    dg.write_text(json.dumps({'findings':[{'source':'arn:aws:iam::123456789012:user/abc',
                                          'target':'arn:aws:iam::123456789012:role/Target'}]}))
    sc.write_text(json.dumps({'findings': {'scout': {'items': ['arn:aws:iam::123456789012:user/xyz']}}}))
    out = compare_scout(dg, sc)
    assert out['no_principal_overlap'] == 1
