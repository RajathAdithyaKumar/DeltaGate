# DeltaGate v0.2 validation — 2026-10-21

## Executed in artifact build environment

- `PYTHONPATH=src pytest -q tests/test_terraform.py tests/test_collector.py tests/test_hardening.py`: **27 passed**.
- `python -m compileall -q src tests scripts`: **passed**.
- `bash -n scripts/*.sh`: **passed**.
- Projection for all 30 paired scenario entries, safe and escalating: **60/60 completed**.
- ZIP archive CRC test: verify after packaging.

## Not executed or not proven

- The complete Z3-dependent Pytest suite **cannot run in the artifact build environment** because the `z3-solver` Python package is absent. A pip install was attempted and failed due to DNS/package-registry connectivity. Syntax validation is not SMT runtime validation.
- No AWS IAM live simulator tests or actual authorization attempts were run: the environment has no authorized AWS credentials.
- No GitHub Actions workflow was actually executed in a GitHub repository, and a secure Terraform plan/role trust workflow has not been deployment-tested.
- The 30 cases are **synthetic regression fixtures**, not proof of coverage against all real-world AWS attack paths.

## Required acceptance commands

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
pytest -q
scripts/run_demo.sh
deltagate fuzz --seed 7 --count 300 --output local-oracle.json
# Only in a specifically authorized, read-only sandbox account:
deltagate fuzz --seed 7 --count 50 --aws --output aws-oracle.json
```

A production merge gate needs a completed Z3 test run, differential oracle triage, integration testing in a sandbox AWS Organization, reviewed IAM inventory completeness, and plan-provenance/security hardening. `PASS` is scoped to the modeled actions, principals, resources, and reachability depth; it is not a proof that no IAM escalation exists anywhere in the environment.
