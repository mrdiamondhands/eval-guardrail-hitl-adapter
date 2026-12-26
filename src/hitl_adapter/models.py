"""Normalized data models for the eval/guardrail-to-human adapter.

Three records move through the adapter:

* `AlertEvent` is the normalized form of one failure or alert from an eval or
  guardrail tool.
* `ReviewTicket` is the standardized human-review ticket built from an alert,
  with a deterministic idempotency key and a SHA-256 content hash.
* `ReceiptRecord` is one entry in a per-tenant SHA-256 hash-chained
  tamper-evident receipt chain.

Receipts are SHA-256 hash-chained tamper-evident receipts. They are not a SEC
Rule 17a-4 compliant recordkeeping archive.

The only review-depth values used anywhere in this package are the opaque
caller enum `standard`, `elevated`, and `supervisor_signoff`.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping

REVIEW_DEPTHS = ("standard", "elevated", "supervisor_signoff")
SEVERITIES = ("low", "medium", "high", "critical", "regulated")

GENESIS_PREV_HASH = "0" * 64
RECEIPT_VERSION = "hitl-adapter-receipt-v1"
TICKET_VERSION = "hitl-adapter-ticket-v1"
RECORDKEEPING_NOTE = (
    "SHA-256 hash-chained tamper-evident receipt. "
    "Not a SEC Rule 17a-4 compliant recordkeeping archive."
)

_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def canonical_json(obj: Any) -> str:
    """Canonical JSON: sorted keys, compact separators, UTF-8 kept as is.

    Matches the canonical form used by the local Hi Vibes Metered Verification
    API reference implementation, so content hashes line up.
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def content_sha256(content: Any) -> str:
    """SHA-256 of content, hashing strings directly and structures canonically."""
    if isinstance(content, str):
        return sha256_hex(content)
    return sha256_hex(canonical_json(content))


def validate_tenant_id(tenant_id: Any) -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise ValueError(
            "tenant_id must be 1 to 64 characters: letters, digits, underscore, hyphen"
        )
    return tenant_id


@dataclass
class AlertEvent:
    """One normalized eval failure or guardrail alert."""

    source_tool: str
    source_event_id: str
    severity: str
    title: str
    summary: str
    payload: Any
    occurred_at: str | None = None
    regulated: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
        if not self.source_tool or not isinstance(self.source_tool, str):
            raise ValueError("source_tool is required")
        if not self.source_event_id or not isinstance(self.source_event_id, str):
            raise ValueError("source_event_id is required")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReviewTicket:
    """A standardized human-review ticket for the Metered Verification API."""

    ticket_id: str
    idempotency_key: str
    tenant_id: str
    review_depth: str
    source_tool: str
    source_event_id: str
    severity: str
    title: str
    summary: str
    payload: Any
    content_sha256: str
    redacted: bool
    redaction_counts: dict[str, int] = field(default_factory=dict)
    occurred_at: str | None = None
    ticket_version: str = TICKET_VERSION

    def __post_init__(self) -> None:
        if self.review_depth not in REVIEW_DEPTHS:
            raise ValueError(f"review_depth must be one of {', '.join(REVIEW_DEPTHS)}")
        validate_tenant_id(self.tenant_id)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ReviewTicket":
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})


@dataclass
class ReceiptRecord:
    """One SHA-256 hash-chained tamper-evident receipt, scoped to one tenant.

    Not a SEC Rule 17a-4 compliant recordkeeping archive.
    """

    receipt_id: str
    tenant_id: str
    sequence: int
    ticket_id: str
    idempotency_key: str
    source_tool: str
    source_event_id: str
    review_depth: str
    severity: str
    content_sha256: str
    redacted: bool
    recorded_at: str
    prev_hash: str
    receipt_hash: str = ""
    receipt_version: str = RECEIPT_VERSION
    hash_algorithm: str = "sha256"
    recordkeeping_note: str = RECORDKEEPING_NOTE

    def body(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("receipt_hash", None)
        return data

    def compute_hash(self) -> str:
        return sha256_hex(canonical_json(self.body()))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_chain(
    receipts: Iterable[Mapping[str, Any]],
    tenant_id: str | None = None,
    expected_head: str | None = None,
) -> dict[str, Any]:
    """Offline verifier for one tenant's SHA-256 hash-chained receipts.

    Checks that every receipt belongs to a single tenant, that sequences start
    at 0 and increase by one, that each `prev_hash` links to the previous
    receipt (the first links to the genesis value of 64 zeros), and that each
    `receipt_hash` recomputes from the receipt body.

    Returns a dict with `valid`, `tenant_id`, `length`, `head_hash`, and
    `errors`. Receipts are not a SEC Rule 17a-4 compliant recordkeeping
    archive.
    """
    items = [dict(r) for r in receipts]
    errors: list[dict[str, Any]] = []
    tenants = {r.get("tenant_id") for r in items}
    if len(tenants) > 1:
        errors.append({"index": None, "error": "receipts span more than one tenant"})
    chain_tenant = (
        tenant_id if tenant_id is not None else (next(iter(tenants)) if tenants else None)
    )
    if tenant_id is not None:
        for i, r in enumerate(items):
            if r.get("tenant_id") != tenant_id:
                errors.append({"index": i, "error": "tenant_id mismatch"})

    prev = GENESIS_PREV_HASH
    for i, r in enumerate(items):
        if r.get("sequence") != i:
            errors.append({"index": i, "error": "sequence mismatch"})
        if r.get("prev_hash") != prev:
            errors.append({"index": i, "error": "prev_hash mismatch"})
        stored = r.get("receipt_hash")
        body = {k: v for k, v in r.items() if k != "receipt_hash"}
        try:
            recomputed = sha256_hex(canonical_json(body))
        except (TypeError, ValueError):
            recomputed = None
        if not isinstance(stored, str) or not _HEX64_RE.match(stored) or stored != recomputed:
            errors.append({"index": i, "error": "receipt_hash mismatch"})
        prev = stored if isinstance(stored, str) else ""
    head = items[-1].get("receipt_hash", GENESIS_PREV_HASH) if items else GENESIS_PREV_HASH
    if expected_head is not None and expected_head != head:
        errors.append({"index": None, "error": "head hash mismatch"})
    return {
        "valid": not errors,
        "tenant_id": chain_tenant,
        "length": len(items),
        "head_hash": head,
        "errors": errors,
    }
