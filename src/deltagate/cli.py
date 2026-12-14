"""CLI entrypoints. Exit: 0 pass, 1 newly satisfiable access, 2 inconclusive/error."""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import sys
from typing import Any

from .models import DeltaGateError, Inconclusive, Snapshot

LOG = logging.getLogger(__name__)


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        fields: dict[str, Any] = {"level": record.levelname, "logger": record.name,
                                 "message": record.getMessage()}
        for key in ("status", "findings", "queries", "principals", "account", "seed", "error"):
            if hasattr(record, key):
                fields[key] = getattr(record, key)
        return json.dumps(fields)


def _goals(path: str) -> tuple[list[Any], dict[str, Any], dict[str, Any]]:
    from .engine import Goal
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    items = data.get("goals", [])
    if not isinstance(items, list) or any(not isinstance(g.get("action"), str) or
            not isinstance(g.get("resource"), str) for g in items):
        raise DeltaGateError("goals must be a list of {action, resource} strings")
    if not isinstance(data.get("context", {}), dict):
        raise DeltaGateError("context must be a JSON object")
    return [Goal(**{k: g[k] for k in ("action", "resource")}) for g in items], data.get("context", {}), data


def _comment(report: Any) -> str:
    status = "BLOCKED" if report.status == "fail" else "PASS"
    lines = [f"## DeltaGate: {status}",
             f"Compared {report.checked_queries} access queries across {report.checked_sources} existing principals."]
    for idx, item in enumerate(report.findings[:20], 1):
        chain = " → ".join([item.source] + [s["to"] for s in item.steps])
        lines.extend([f"### New path {idx}: `{item.action}` on `{item.resource}`",
                      f"**Chain:** `{chain}`", "**SMT satisfying context (conditional possibility):**",
                      "```json", json.dumps({"context": item.context,
                                               "terraform_unknowns": item.symbolic_values}, indent=2), "```"])
    if len(report.findings) > 20:
        lines.append(f"Additional findings not shown: {len(report.findings) - 20}")
    lines.append("_Model limitations and AWS simulator differences are documented in README.md._")
    return "\n\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="deltagate", description=__doc__)
    parser.add_argument("--log-level", default="INFO")
    sub = parser.add_subparsers(dest="command", required=True)
    baseline = sub.add_parser("baseline", help="collect IAM + Organizations snapshot using current AWS credentials")
    baseline.add_argument("--output", required=True)
    baseline.add_argument("--without-organizations", action="store_true")
    baseline.add_argument("--profile")
    baseline.add_argument("--resource-services", default="s3,sqs,sns,secretsmanager",
        help="comma separated resource-policy inventories; empty disables")
    analyze = sub.add_parser("analyze", help="compare baseline against a Terraform plan JSON")
    analyze.add_argument("--baseline", required=True)
    analyze.add_argument("--plan", required=True)
    analyze.add_argument("--config", required=True)
    analyze.add_argument("--report", default="report.json")
    analyze.add_argument("--comment-file")
    analyze.add_argument("--history")
    analyze.add_argument("--depth", type=int, default=3)
    analyze.add_argument("--catalog", action="store_true", help="also query built-in sensitive IAM goals")
    analyze.add_argument("--catalog-limit", type=int, default=500)
    analyze.add_argument("--external-snapshot", action="append", default=[], help="additional AWS account inventory")
    analyze.add_argument("--strict-baseline", action="store_true", help="require complete recent AWS inventory")
    analyze.add_argument("--max-baseline-age-hours", type=int, default=48)
    analyze.add_argument("--timeout-ms", type=int, default=5000)
    analyze.add_argument("--max-paths", type=int, default=20000)
    fuzz_parser = sub.add_parser("fuzz", help="seeded independent oracle fuzzing + optional AWS comparisons")
    fuzz_parser.add_argument("--count", type=int, default=300)
    fuzz_parser.add_argument("--seed", type=int, default=1)
    fuzz_parser.add_argument("--aws", action="store_true")
    fuzz_parser.add_argument("--output", default="divergences.json")
    scout = sub.add_parser("scout-compare", help="optional cross-check with ScoutSuite JSON")
    scout.add_argument("--report", required=True)
    scout.add_argument("--scoutsuite", required=True)
    scout.add_argument("--output", default="scout-crosscheck.json")
    history = sub.add_parser("history", help="when did this exact path fingerprint first appear?")
    history.add_argument("--database", required=True)
    history.add_argument("--fingerprint", required=True)
    args = parser.parse_args(argv)
    root = logging.getLogger()
    root.handlers.clear()
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonLogFormatter())
    root.addHandler(handler)
    root.setLevel(getattr(logging, args.log_level.upper(), logging.INFO))
    try:
        if args.command == "baseline":
            import boto3
            from .collector import AWSCollector
            snapshot = AWSCollector(boto3.Session(profile_name=args.profile),
                include_organizations=not args.without_organizations,
                resource_services=tuple(s for s in args.resource_services.split(",") if s)).collect()
            snapshot.save(args.output)
            print(f"Wrote {args.output}")
            return 0
        if args.command == "analyze":
            from .engine import compare
            from .history import History
            from .terraform import load_plan, project
            before = Snapshot.load(args.baseline)
            if args.strict_baseline:
                from .models import validate_baseline
                validate_baseline(before, max_age_hours=args.max_baseline_age_hours)
            after = project(before, load_plan(args.plan))
            goals, context, data = _goals(args.config)
            if args.external_snapshot:
                from .models import merge_snapshots
                external = [Snapshot.load(p) for p in args.external_snapshot]
                before = merge_snapshots(before, external)
                after = merge_snapshots(after, external)
            if args.catalog or data.get("catalog_goals", False):
                from .catalog import sensitive_goals
                goals = list(set(goals) | set(sensitive_goals(after, limit=args.catalog_limit)))
            report = compare(before, after, goals, context, depth=args.depth,
                             timeout_ms=args.timeout_ms, max_paths=args.max_paths,
                             compute=data.get("compute", []))
            Path(args.report).write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
            if args.comment_file:
                Path(args.comment_file).write_text(_comment(report), encoding="utf-8")
            if args.history:
                run = History(args.history).save(before, after, report)
                LOG.info("history_run_saved", extra={"queries": run})
            print(f"DeltaGate {report.status}: {len(report.findings)} new reachable paths; report: {args.report}")
            return 1 if report.status == "fail" else 0
        if args.command == "fuzz":
            import boto3
            from .fuzzer import AWSOracle, fuzz
            aws = AWSOracle(boto3.client("iam")) if args.aws else None
            divergences = fuzz(args.count, args.seed, aws, args.output)
            print(f"{len(divergences)} divergences (reproducers: {args.output})")
            return 1 if divergences else 0
        if args.command == "scout-compare":
            from .scout import compare_scout
            result = compare_scout(args.report, args.scoutsuite)
            Path(args.output).write_text(json.dumps(result, indent=2) + "\n")
            print(f"DeltaGate signals with no ScoutSuite ARN overlap: {result['no_principal_overlap']}; {args.output}")
            return 0
        if args.command == "history":
            from .history import History
            print(json.dumps(History(args.database).first_seen(args.fingerprint), indent=2))
            return 0
    except (DeltaGateError, ValueError, OSError, json.JSONDecodeError) as exc:
        LOG.error("gate_inconclusive", extra={"error": str(exc)})
        return 2
    except Exception:
        LOG.exception("unhandled_gate_error")
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
