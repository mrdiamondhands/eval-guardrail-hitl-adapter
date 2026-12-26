"""Routing, redaction, ticket building, and transports.

* :func:`map_review_depth` maps severity and policy to the opaque caller enum
  ``review_depth``: ``low``/``medium`` -> ``standard``, ``high`` ->
  ``elevated``, ``critical``/``regulated`` -> ``supervisor_signoff``.
* :func:`redact_pii` removes common personal and health identifiers. Payloads
  are de-identified by default.
* :class:`LocalLedgerTransport` writes tickets to a local per-tenant ledger and
  seals a SHA-256 hash-chained tamper-evident receipt for each new ticket.
* :class:`HttpWebhookTransport` posts tickets to a Metered Verification API
  endpoint with ``urllib.request`` when a live endpoint is enabled.

Receipts are not a SEC Rule 17a-4 compliant recordkeeping archive.
"""

from __future__ import annotations

import copy
import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from .models import (
    GENESIS_PREV_HASH,
    RECEIPT_VERSION,
    RECORDKEEPING_NOTE,
    REVIEW_DEPTHS,
    AlertEvent,
    ReceiptRecord,
    ReviewTicket,
    canonical_json,
    content_sha256,
    sha256_hex,
    validate_tenant_id,
    verify_chain,
)
from .parsers import normalize_severity, parse

_DEPTH_RANK = {"standard": 0, "elevated": 1, "supervisor_signoff": 2}

_SEVERITY_TO_DEPTH = {
    "low": "standard",
    "medium": "standard",
    "high": "elevated",
    "critical": "supervisor_signoff",
    "regulated": "supervisor_signoff",
}

# The local reference API accepts these reviewer tiers. supervisor_signoff maps
# to the supervisor tier; the other depths use the standard verifier tier.
_DEPTH_TO_TIER = {
    "standard": "tier2_verifier",
    "elevated": "tier2_verifier",
    "supervisor_signoff": "tier3_supervisor",
}

_REF_SAFE_RE = re.compile(r"[^A-Za-z0-9_\-:.]+")


def map_review_depth(
    severity: str,
    regulated: bool = False,
    policy: Mapping[str, Any] | None = None,
) -> str:
    """Deterministic severity/policy to ``review_depth`` mapping.

    Default mapping:
      low, medium          -> standard
      high                 -> elevated
      critical, regulated  -> supervisor_signoff

    ``regulated=True`` always raises the result to ``supervisor_signoff``.

    Optional ``policy`` keys:
      ``severity_map``: dict overriding severity -> review_depth.
      ``min_review_depth``: floor applied after mapping.
      ``source_overrides``: dict of source_tool -> minimum review_depth
        (pass ``source_tool`` via policy key ``_source_tool`` internally).
    """
    sev = normalize_severity(severity, "medium")
    policy = policy or {}
    table = dict(_SEVERITY_TO_DEPTH)
    overrides = policy.get("severity_map")
    if isinstance(overrides, Mapping):
        for k, v in overrides.items():
            if v not in REVIEW_DEPTHS:
                raise ValueError(
                    f"policy severity_map values must be one of {', '.join(REVIEW_DEPTHS)}"
                )
            table[normalize_severity(k, str(k))] = v
    depth = table.get(sev, "standard")
    if regulated or sev == "regulated":
        depth = "supervisor_signoff"
    floors = [policy.get("min_review_depth")]
    src = policy.get("_source_tool")
    src_over = policy.get("source_overrides")
    if src and isinstance(src_over, Mapping):
        floors.append(src_over.get(src))
    for floor in floors:
        if floor is None:
            continue
        if floor not in REVIEW_DEPTHS:
            raise ValueError(
                f"review depth floors must be one of {', '.join(REVIEW_DEPTHS)}"
            )
        if _DEPTH_RANK[floor] > _DEPTH_RANK[depth]:
            depth = floor
    return depth


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------

_REDACTORS: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")),
    ("ssn", re.compile(r"(?<!\d)\d{3}[\s\-]?\d{2}[\s\-]?\d{4}(?!\d)")),
    (
        "card",
        re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)"),
    ),
    (
        "phone",
        re.compile(
            r"(?<!\w)(?:\+?1[\s.\-]?)?(?:\(\d{3}\)|\d{3})[\s.\-]?\d{3}[\s.\-]?\d{4}(?!\d)"
        ),
    ),
    ("ip", re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)")),
    (
        "health_id",
        re.compile(
            r"(?i)\b(mrn|medical\s+record\s+(?:number|no\.?|id)|patient\s+id|"
            r"health\s+insurance\s+(?:id|number))\s*[:#]?\s*[A-Za-z0-9\-]+"
        ),
    ),
    (
        "dob",
        re.compile(
            r"(?i)\b(?:dob|date\s+of\s+birth)\s*[:#]?\s*\d{1,4}[\/\-.]\d{1,2}[\/\-.]\d{1,4}"
        ),
    ),
]

_SENSITIVE_KEYS = re.compile(
    r"(?i)^(e_?mail|phone|phone_?number|ssn|social_?security.*|dob|date_?of_?birth|"
    r"first_?name|last_?name|full_?name|patient_?name|patient_?id|mrn|address|"
    r"street_?address|ip|ip_?address|credit_?card|card_?number)$"
)


def redact_pii(value: Any, counts: dict[str, int] | None = None) -> tuple[Any, dict[str, int]]:
    """Return a de-identified deep copy of ``value`` and per-type counts.

    Replaces emails, SSNs, payment-card-like digit runs, phone numbers, IPv4
    addresses, health record identifiers, and dates of birth with
    ``[REDACTED_<TYPE>]``. Values under sensitive key names are replaced
    entirely. This is a best-effort pattern filter, not a guarantee that every
    identifier is removed.
    """
    if counts is None:
        counts = {}

    def bump(kind: str, n: int = 1) -> None:
        counts[kind] = counts.get(kind, 0) + n

    def walk(v: Any, key: str | None = None) -> Any:
        if key is not None and _SENSITIVE_KEYS.match(key) and v not in (None, "", [], {}):
            bump("sensitive_field")
            return "[REDACTED_FIELD]"
        if isinstance(v, str):
            out = v
            for kind, pattern in _REDACTORS:
                out, n = pattern.subn(f"[REDACTED_{kind.upper()}]", out)
                if n:
                    bump(kind, n)
            return out
        if isinstance(v, Mapping):
            return {str(k): walk(val, str(k)) for k, val in v.items()}
        if isinstance(v, (list, tuple)):
            return [walk(x) for x in v]
        return copy.deepcopy(v)

    return walk(value), counts


# --------------------------------------------------------------------------
# Ticket building
# --------------------------------------------------------------------------


def build_ticket(
    event: AlertEvent,
    tenant_id: str,
    redact: bool = True,
    redactor: Callable[[Any], Any] | None = None,
    policy: Mapping[str, Any] | None = None,
    review_depth: str | None = None,
) -> ReviewTicket:
    """Build a deterministic ReviewTicket from an AlertEvent.

    The idempotency key is derived from tenant, source tool, source event id,
    and the SHA-256 of the (redacted) payload, so re-ingesting the same alert
    for the same tenant always yields the same key.
    """
    validate_tenant_id(tenant_id)
    pol = dict(policy or {})
    pol.setdefault("_source_tool", event.source_tool)
    depth = review_depth or map_review_depth(event.severity, event.regulated, pol)
    if depth not in REVIEW_DEPTHS:
        raise ValueError(f"review_depth must be one of {', '.join(REVIEW_DEPTHS)}")

    counts: dict[str, int] = {}
    payload = copy.deepcopy(event.payload)
    summary = event.summary
    title = event.title
    if redactor is not None:
        payload = redactor(payload)
        summary = redactor(summary)
        title = redactor(title)
        redacted = True
    elif redact:
        payload, counts = redact_pii(payload)
        summary, counts = redact_pii(summary, counts)
        title, counts = redact_pii(title, counts)
        redacted = True
    else:
        redacted = False

    digest = content_sha256(payload)
    basis = {
        "tenant_id": tenant_id,
        "source_tool": event.source_tool,
        "source_event_id": event.source_event_id,
        "content_sha256": digest,
    }
    idem = "hitl-adapter:" + sha256_hex(canonical_json(basis))
    ticket_id = "rvt_" + sha256_hex(idem)[:24]
    return ReviewTicket(
        ticket_id=ticket_id,
        idempotency_key=idem,
        tenant_id=tenant_id,
        review_depth=depth,
        source_tool=event.source_tool,
        source_event_id=event.source_event_id,
        severity=event.severity,
        title=str(title),
        summary=str(summary),
        payload=payload,
        content_sha256=digest,
        redacted=redacted,
        redaction_counts=counts,
        occurred_at=event.occurred_at,
    )


def to_api_submission(ticket: ReviewTicket) -> dict[str, Any]:
    """Build the POST /v1/verifications body for the Metered Verification API.

    Uses only fields the local reference implementation accepts today:
    ``content``, ``artifact_sha256``, ``capability_tags``, ``required_tier``,
    and ``client_reference``. ``review_depth`` travels inside ``content`` so
    the opaque enum reaches the review queue without adding an unknown
    top-level field. ``artifact_sha256`` is the SHA-256 of the canonical JSON
    of ``content``, as the API checks.
    """
    content = {
        "ticket_version": ticket.ticket_version,
        "ticket_id": ticket.ticket_id,
        "tenant_id": ticket.tenant_id,
        "review_depth": ticket.review_depth,
        "source_tool": ticket.source_tool,
        "source_event_id": ticket.source_event_id,
        "severity": ticket.severity,
        "title": ticket.title,
        "summary": ticket.summary,
        "payload": ticket.payload,
        "payload_sha256": ticket.content_sha256,
        "redacted": ticket.redacted,
    }
    tag_tool = re.sub(r"[^a-z0-9_]+", "_", ticket.source_tool.lower()).strip("_") or "generic"
    if not tag_tool[0].isalpha():
        tag_tool = "src_" + tag_tool
    tags = sorted({"eval_guardrail_alert", ("source_" + tag_tool)[:49]})
    ref = _REF_SAFE_RE.sub("_", ticket.ticket_id)[:64]
    return {
        "content": content,
        "artifact_sha256": sha256_hex(canonical_json(content)),
        "capability_tags": tags,
        "required_tier": _DEPTH_TO_TIER[ticket.review_depth],
        "client_reference": ref,
    }


# --------------------------------------------------------------------------
# Transports
# --------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class LocalLedgerTransport:
    """Offline transport: per-tenant JSONL ledgers with SHA-256 hash chains.

    Each tenant gets its own files under ``ledger_dir``:
      ``<tenant_id>.tickets.jsonl``   accepted tickets
      ``<tenant_id>.receipts.jsonl``  SHA-256 hash-chained tamper-evident receipts

    Chains never cross tenants: each tenant's first receipt links to the
    genesis value and sequence numbers start at 0 per tenant. Re-submitting a
    ticket with an idempotency key already recorded for that tenant returns
    the original receipt and writes nothing new.
    """

    def __init__(self, ledger_dir: str | os.PathLike[str] = ".hitl-adapter-ledger") -> None:
        self.ledger_dir = Path(ledger_dir)

    def _paths(self, tenant_id: str) -> tuple[Path, Path]:
        validate_tenant_id(tenant_id)
        return (
            self.ledger_dir / f"{tenant_id}.tickets.jsonl",
            self.ledger_dir / f"{tenant_id}.receipts.jsonl",
        )

    @staticmethod
    def _read_jsonl(path: Path) -> list[dict[str, Any]]:
        if not path.exists():
            return []
        out = []
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def receipts(self, tenant_id: str) -> list[dict[str, Any]]:
        return self._read_jsonl(self._paths(tenant_id)[1])

    def tickets(self, tenant_id: str) -> list[dict[str, Any]]:
        return self._read_jsonl(self._paths(tenant_id)[0])

    def tenants(self) -> list[str]:
        if not self.ledger_dir.exists():
            return []
        return sorted(
            p.name[: -len(".receipts.jsonl")]
            for p in self.ledger_dir.glob("*.receipts.jsonl")
        )

    def send(self, ticket: ReviewTicket) -> dict[str, Any]:
        tpath, rpath = self._paths(ticket.tenant_id)
        receipts = self._read_jsonl(rpath)
        for r in receipts:
            if r.get("idempotency_key") == ticket.idempotency_key:
                if r.get("content_sha256") != ticket.content_sha256:
                    return {
                        "status": "idempotency_conflict",
                        "transport": "local",
                        "tenant_id": ticket.tenant_id,
                        "ticket_id": ticket.ticket_id,
                    }
                return {
                    "status": "duplicate",
                    "transport": "local",
                    "idempotent_replay": True,
                    "tenant_id": ticket.tenant_id,
                    "ticket_id": r.get("ticket_id"),
                    "receipt": r,
                }
        sequence = len(receipts)
        prev = receipts[-1]["receipt_hash"] if receipts else GENESIS_PREV_HASH
        body = ReceiptRecord(
            receipt_id="rcpt_" + sha256_hex(f"{ticket.tenant_id}:{sequence}:{ticket.idempotency_key}")[:24],
            tenant_id=ticket.tenant_id,
            sequence=sequence,
            ticket_id=ticket.ticket_id,
            idempotency_key=ticket.idempotency_key,
            source_tool=ticket.source_tool,
            source_event_id=ticket.source_event_id,
            review_depth=ticket.review_depth,
            severity=ticket.severity,
            content_sha256=ticket.content_sha256,
            redacted=ticket.redacted,
            recorded_at=_now_iso(),
            prev_hash=prev,
        ).body()
        body["receipt_version"] = RECEIPT_VERSION
        body["recordkeeping_note"] = RECORDKEEPING_NOTE
        body["receipt_hash"] = sha256_hex(canonical_json(body))
        self.ledger_dir.mkdir(parents=True, exist_ok=True)
        with tpath.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(ticket.to_dict()) + "\n")
        with rpath.open("a", encoding="utf-8") as fh:
            fh.write(canonical_json(body) + "\n")
        return {
            "status": "accepted",
            "transport": "local",
            "idempotent_replay": False,
            "tenant_id": ticket.tenant_id,
            "ticket_id": ticket.ticket_id,
            "receipt": body,
        }

    def verify(self, tenant_id: str, expected_head: str | None = None) -> dict[str, Any]:
        return verify_chain(self.receipts(tenant_id), tenant_id=tenant_id, expected_head=expected_head)


class HttpTransportError(RuntimeError):
    def __init__(self, status: int | None, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.status = status
        self.code = code
        self.message = message


class HttpWebhookTransport:
    """Pluggable HTTP transport for a Metered Verification API endpoint.

    No public production endpoint is live yet, so this client is meant for a
    local reference server or a future enabled endpoint. It sends
    ``POST {base_url}/v1/verifications`` with ``X-API-Key`` and
    ``Idempotency-Key`` headers (the local reference API accepts ``X-API-Key``
    or ``Authorization: Bearer``).

    Status handling: 200 = idempotent replay, 202 = accepted, 401 = missing or
    invalid API key, 402 = prepaid credits exhausted, 409 = idempotency key
    reused with a different request.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        timeout: float = 15.0,
        path: str = "/v1/verifications",
    ) -> None:
        if not base_url:
            raise ValueError("base_url is required")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self.path = path

    def build_request(self, ticket: ReviewTicket) -> urllib.request.Request:
        body = canonical_json(to_api_submission(ticket)).encode("utf-8")
        return urllib.request.Request(
            self.base_url + self.path,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-API-Key": self.api_key or "",
                "Idempotency-Key": ticket.idempotency_key,
            },
        )

    @staticmethod
    def _decode(raw: bytes) -> Any:
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {"raw": raw.decode("utf-8", "replace")[:500]}

    def send(self, ticket: ReviewTicket) -> dict[str, Any]:
        req = self.build_request(ticket)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status = resp.getcode()
                data = self._decode(resp.read())
        except urllib.error.HTTPError as exc:
            status = exc.code
            data = self._decode(exc.read() or b"")
        except urllib.error.URLError as exc:
            raise HttpTransportError(None, "connection_error", str(exc.reason)) from exc

        base = {
            "transport": "http",
            "http_status": status,
            "tenant_id": ticket.tenant_id,
            "ticket_id": ticket.ticket_id,
            "response": data,
        }
        if status in (200, 201, 202):
            base["status"] = "accepted"
            base["idempotent_replay"] = status == 200 or bool(
                isinstance(data, Mapping) and data.get("idempotent_replay")
            )
            return base
        if status == 401:
            raise HttpTransportError(401, "unauthorized", "API key missing, invalid, or revoked")
        if status == 402:
            raise HttpTransportError(
                402,
                "insufficient_credits",
                "prepaid verification credits are exhausted; add a credit pack before retrying",
            )
        if status == 409:
            raise HttpTransportError(
                409, "idempotency_conflict", "idempotency key reused with a different request"
            )
        raise HttpTransportError(status, "http_error", f"unexpected HTTP status {status}")


# --------------------------------------------------------------------------
# Adapter facade
# --------------------------------------------------------------------------


class Adapter:
    """Parse -> normalize -> route -> redact -> ticket -> transport."""

    def __init__(
        self,
        tenant_id: str,
        transport: Any | None = None,
        redact: bool = True,
        redactor: Callable[[Any], Any] | None = None,
        policy: Mapping[str, Any] | None = None,
    ) -> None:
        self.tenant_id = validate_tenant_id(tenant_id)
        self.transport = transport if transport is not None else LocalLedgerTransport()
        self.redact = redact
        self.redactor = redactor
        self.policy = dict(policy or {})

    def tickets_from(
        self, source: str, data: Any, review_depth: str | None = None
    ) -> list[ReviewTicket]:
        events = parse(source, data)
        return [
            build_ticket(
                e,
                self.tenant_id,
                redact=self.redact,
                redactor=self.redactor,
                policy=self.policy,
                review_depth=review_depth,
            )
            for e in events
        ]

    def ingest(
        self,
        source: str,
        data: Any,
        review_depth: str | None = None,
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        results = []
        for ticket in self.tickets_from(source, data, review_depth=review_depth):
            if dry_run:
                results.append(
                    {
                        "status": "dry_run",
                        "ticket": ticket.to_dict(),
                        "api_submission": to_api_submission(ticket),
                    }
                )
                continue
            outcome = self.transport.send(ticket)
            outcome = dict(outcome)
            outcome["ticket"] = ticket.to_dict()
            results.append(outcome)
        return results
