#!/usr/bin/env python3
"""Download a successful, explicitly approved Terraform plan for THIS PR HEAD.

The workflow responsible for the plan must live on the protected default branch;
the PR checkout does not get an AWS role in the unprivileged analysis workflow.
Artifacts are never extracted to paths taken from the ZIP (zip-slip resistant).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request
import zipfile


class ProvenanceError(Exception):
    pass


class GitHubApi:
    def __init__(self, repo: str, token: str):
        if not token:
            raise ProvenanceError("GH_TOKEN missing")
        self.root = f"https://api.github.com/repos/{repo}"
        self.token = token

    def call(self, path: str) -> bytes:
        req = urllib.request.Request(self.root + "/" + path, headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "DeltaGate/0.2"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read(50_000_000 + 1)
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ProvenanceError(f"GitHub API request failed: {exc}") from exc

    def json(self, path: str) -> dict:
        return json.loads(self.call(path))


def verified_artifact(data: bytes, *, head: str, pr: int, run: int,
                      repository: str) -> bytes:
    if len(data) > 50_000_000:
        raise ProvenanceError("artifact too large")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            if sorted(names) != ["manifest.json", "plan.json"]:
                raise ProvenanceError("plan artifact must contain manifest.json and plan.json only")
            info = archive.getinfo("plan.json")
            if info.file_size > 30_000_000:
                raise ProvenanceError("uncompressed plan exceeds 30 MB")
            plan = archive.read("plan.json")
            manifest = json.loads(archive.read("manifest.json"))
    except (ValueError, zipfile.BadZipFile, KeyError) as exc:
        raise ProvenanceError(f"corrupted plan artifact: {exc}") from exc
    expected = {"head_sha": head, "pr_number": pr, "run_id": run,
                "repository": repository, "plan_sha256": sha256(plan).hexdigest()}
    for key, value in expected.items():
        if manifest.get(key) != value:
            raise ProvenanceError(f"manifest mismatch: {key}")
    decoded = json.loads(plan)
    if not isinstance(decoded.get("resource_changes"), list):
        raise ProvenanceError("artifact is not a Terraform show -json plan")
    return plan


def fetch(api: GitHubApi, head: str, pr_number: int, branch: str,
          repo: str, ttl_hours: int = 24) -> bytes:
    pr = api.json(f"pulls/{pr_number}")
    if pr["head"]["sha"] != head or pr["base"]["ref"] != branch:
        raise ProvenanceError("PR HEAD changed or unexpected target branch")
    runs = api.json("actions/workflows/plan.yml/runs?event=workflow_dispatch&status=success&per_page=100")
    for run in runs.get("workflow_runs", []):
        if run.get("event") != "workflow_dispatch" or run.get("head_branch") != branch:
            continue
        completed = run.get("updated_at", "")
        try:
            ts = datetime.fromisoformat(completed.replace("Z", "+00:00"))
            age_seconds = (datetime.now(timezone.utc) - ts).total_seconds()
        except ValueError:
            continue
        if not 0 <= age_seconds <= ttl_hours * 3600:
            continue
        run_id = int(run["id"])
        artifacts = api.json(f"actions/runs/{run_id}/artifacts?per_page=100")
        for artifact in artifacts.get("artifacts", []):
            if artifact.get("name") != "deltagate-attested-plan" or artifact.get("expired"):
                continue
            try:
                data = api.call(f"actions/artifacts/{artifact['id']}/zip")
                return verified_artifact(data, head=head, pr=pr_number,
                                         run=run_id, repository=repo)
            except ProvenanceError:
                continue
    raise ProvenanceError("no verified successful plan artifact for current PR SHA")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--head-sha", required=True)
    ap.add_argument("--pr", type=int, required=True)
    ap.add_argument("--branch", required=True)
    ap.add_argument("--repository", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    if len(args.head_sha) != 40 or any(c not in "0123456789abcdef" for c in args.head_sha):
        raise ProvenanceError("head SHA must be a full git commit hash")
    api = GitHubApi(args.repository, os.environ.get("GH_TOKEN", ""))
    data = fetch(api, args.head_sha, args.pr, args.branch, args.repository)
    path = Path(args.output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    print(f"Verified attested plan for PR #{args.pr} at {args.head_sha}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ProvenanceError as exc:
        print(f"PROVENANCE ERROR: {exc}", file=__import__("sys").stderr)
        raise SystemExit(2)
