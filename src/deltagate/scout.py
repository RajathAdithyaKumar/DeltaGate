"""Optional ScoutSuite cross-check (coverage comparison, not equivalent findings)."""
from __future__ import annotations

from pathlib import Path
import json
from typing import Any

from .models import DeltaGateError


def _walk_items(value: Any):
    if isinstance(value, dict):
        for key, child in value.items():
            if key in {"items", "items_exceptions", "resources"}:
                yield from _walk_items(child)
            elif isinstance(child, (dict, list)):
                yield from _walk_items(child)
            elif isinstance(child, str) and child.startswith("arn:aws:"):
                yield child
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item.startswith("arn:aws:"):
                yield item
            else:
                yield from _walk_items(item)


def compare_scout(deltagate_path: str | Path, scout_path: str | Path) -> dict[str, Any]:
    """Find DeltaGate source/target identities absent from ScoutSuite findings.

    This is a *signal overlap* test, not a comparison of identical vulnerabilities.
    """
    try:
        report = json.loads(Path(deltagate_path).read_text())
        raw = Path(scout_path).read_text()
        if raw.lstrip().startswith("scoutsuite_results ="):
            raw = raw.split("=", 1)[1].strip().rstrip(";")
        scout = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise DeltaGateError(f"cannot read ScoutSuite/DeltaGate input: {exc}") from exc
    findings = report.get("findings")
    if not isinstance(findings, list) or not isinstance(scout, dict):
        raise DeltaGateError("invalid reports")
    scout_findings = scout.get("findings") or scout.get("services") or scout
    seen = set(_walk_items(scout_findings))
    unmatched = [f for f in findings if f.get("source") not in seen and f.get("target") not in seen]
    return {"deltagate_count": len(findings), "scoutsuite_identity_arns_found": len(seen),
            "no_principal_overlap": len(unmatched), "delta_only": unmatched,
            "disclaimer": "No ARN overlap is not proof that ScoutSuite failed to detect an equivalent issue."}
