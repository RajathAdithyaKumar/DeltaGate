Terraform IAM Checker
Checks whether a Terraform plan would give an existing AWS IAM user or role new access to a sensitive action or resource. It applies the plan to an IAM baseline and uses Z3 to compare which permissions are reachable before and after the change, including changes to IAM conditions and role trust.
Quick start
Use Python 3.11 or newer. The examples run locally with sample JSON files and require no AWS credentials.
v0.2 demo fix: In src/deltagate/iam.py, have _pattern_regex return parts[0] when len(parts) == 1, before calling z3.Concat. The bundled demo fails on Z3 4.16 without this fix.

python -m pip install -e .
deltagate analyze --baseline examples/baseline.json --plan examples/plan-escalating.json --config examples/config.json --report report.json
The sample reports one new access path. Run the same command with examples/plan-safe.json to see a passing result.
Exit code	Meaning
0	No new access found within the modeled scope
1	At least one configured action and resource became reachable
2	Analysis failed or was inconclusive


Use your own plan
Collect a snapshot with deltagate baseline --output baseline.json using read-only AWS credentials. Export your saved plan with terraform show -json and update the [example config](examples/config.json) with the actions and resources you want to check.

The GitHub Actions workflows check a plan tied to a PR commit and can post the results as a comment. See [validation status](VALIDATION.md) and [supported scope and CI setup](docs/PRODUCTION_READINESS.md) before using the check to enforce merges.
