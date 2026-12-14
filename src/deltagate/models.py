"""Versioned, JSON-serializable IAM graph model; untrusted input is validated at ingress."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import json
from pathlib import Path


class DeltaGateError(Exception):
    """Expected domain or input failure."""


class Inconclusive(DeltaGateError):
    """An unsupported/ambiguous policy construct prevents a reliable gate verdict."""


@dataclass
class Principal:
    arn: str
    kind: str = "role"
    session_of: str | None = None
    policies: list[dict[str, Any]] = field(default_factory=list)
    attached: list[str] = field(default_factory=list)
    boundary: dict[str, Any] | None = None
    boundary_arn: str | None = None
    sessions: list[dict[str, Any]] = field(default_factory=list)
    trust: dict[str, Any] | None = None
    tags: dict[str, str] = field(default_factory=dict)
    groups: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Principal:
        if not isinstance(data, dict) or not isinstance(data.get("arn"), str):
            raise DeltaGateError("principal must have a string arn")
        return cls(**{key: data[key] for key in cls.__dataclass_fields__ if key in data})


@dataclass
class Snapshot:
    schema: int = 1
    account_id: str = ""
    principals: dict[str, Principal] = field(default_factory=dict)
    managed_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    resource_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    scp_layers: list[list[dict[str, Any]]] = field(default_factory=list)
    # Optional complete per-account organization restrictions for multi-account snapshots.
    scp_by_account: dict[str, list[list[dict[str, Any]]]] = field(default_factory=dict)
    rcp_by_account: dict[str, list[list[dict[str, Any]]]] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Snapshot:
        if data.get("schema") != 1:
            raise DeltaGateError("unsupported snapshot schema (expected 1)")
        principals = {arn: Principal.from_dict(value) for arn, value in data.get("principals", {}).items()}
        for arn, principal in principals.items():
            if arn != principal.arn:
                raise DeltaGateError(f"principal key/ARN mismatch: {arn}")
        return cls(schema=1, account_id=data.get("account_id", ""), principals=principals,
                   managed_policies=data.get("managed_policies", {}),
                   groups=data.get("groups", {}),
                   resource_policies=data.get("resource_policies", {}),
                   scp_layers=data.get("scp_layers", []),
                   scp_by_account=data.get("scp_by_account", {}),
                   rcp_by_account=data.get("rcp_by_account", {}),
                   metadata=data.get("metadata", {}))

    def to_dict(self) -> dict[str, Any]:
        from dataclasses import asdict
        return asdict(self)

    @classmethod
    def load(cls, path: str | Path) -> Snapshot:
        try:
            return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
        except (OSError, ValueError, TypeError) as exc:
            raise DeltaGateError(f"cannot load snapshot {path}: {exc}") from exc

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def parse_document(value: Any, location: str = "policy") -> dict[str, Any]:
    """Parse decoded IAM documents, including URL-encoded IAM API documents."""
    from urllib.parse import unquote
    if isinstance(value, dict) and "$symbolic" in value:
        raise Inconclusive(f"{location}: entire policy document is Terraform-unknown")
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            try:
                value = json.loads(unquote(value))
            except (ValueError, TypeError) as exc:
                raise Inconclusive(f"{location}: invalid JSON policy") from exc
    if not isinstance(value, dict) or "Statement" not in value:
        raise Inconclusive(f"{location}: document lacks Statement")
    return value


def merge_snapshots(primary: Snapshot, others: list[Snapshot]) -> Snapshot:
    """Merge independently collected account inventories without losing policy scopes.

    A multi-account path requires explicit inventories for BOTH accounts. This
    function will not invent a missing SCP or RCP policy hierarchy.
    """
    from copy import deepcopy
    out = deepcopy(primary)
    for additional in others:
        if not additional.account_id or additional.account_id == out.account_id:
            raise Inconclusive("external snapshot must belong to a distinct AWS account")
        if additional.account_id in out.scp_by_account:
            raise Inconclusive(f"duplicated external account {additional.account_id}")
        for group_name in ("principals", "managed_policies", "groups", "resource_policies"):
            a = getattr(out, group_name)
            b = getattr(additional, group_name)
            if set(a) & set(b):
                raise Inconclusive(f"duplicate resource in multi-account inventory: {group_name}")
            a.update(deepcopy(b))
        if additional.metadata.get("organizations_collected"):
            out.metadata.setdefault("resource_owners", {}).update(
                additional.metadata.get("resource_owners", {}))
            out.metadata.setdefault("queue_urls", {}).update(
                additional.metadata.get("queue_urls", {}))
            out.scp_by_account[additional.account_id] = additional.scp_by_account.get(
                additional.account_id, additional.scp_layers)
            out.rcp_by_account[additional.account_id] = additional.rcp_by_account.get(
                additional.account_id, [])
        else:
            raise Inconclusive(f"missing organizations inventory for {additional.account_id}")
    return out


def validate_baseline(snapshot: Snapshot, *, max_age_hours: int = 48,
                      required_services: tuple[str, ...] = ("s3", "sqs", "sns", "secretsmanager")) -> None:
    """Reject stale or incomplete live inventories before issuing a PASS verdict."""
    from datetime import datetime, timezone
    metadata = snapshot.metadata
    if not metadata.get("organizations_collected"):
        raise Inconclusive("baseline lacks Organizations policy inventory")
    unavailable = set(required_services) - set(metadata.get("resource_services", []))
    if unavailable:
        raise Inconclusive(f"baseline missing resource policies for {sorted(unavailable)}")
    try:
        created = datetime.fromisoformat(metadata["collected_at"])
        if created.tzinfo is None:
            raise ValueError("timestamp not timezone aware")
        seconds = (datetime.now(timezone.utc) - created).total_seconds()
    except (ValueError, KeyError, TypeError) as exc:
        raise Inconclusive("baseline collection timestamp invalid/missing") from exc
    if seconds < 0 or seconds > 3600 * max_age_hours:
        raise Inconclusive(f"baseline is stale/future dated ({seconds / 3600:.2f}h)")
