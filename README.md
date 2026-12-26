# hitl-adapter: eval and guardrail failures to human-review tickets

`hitl-adapter` is a small, MIT-licensed Python library and command-line tool. It reads evaluation failures and guardrail alerts from common AI eval and safety tools, turns each failure into a standardized human-review ticket, and records every accepted ticket in a per-tenant **SHA-256 hash-chained tamper-evident receipt** chain.

The tickets are shaped for the Hi Vibes Metered Verification API, where blind-exam vetted human reviewers check flagged outputs and a supervisor signs off on the most serious ones.

> **Status:** The Hi Vibes Metered Verification API is currently a local reference implementation. No public production endpoint is live yet. The adapter therefore ships with a local, offline transport that writes tickets and receipts to disk, plus a pluggable HTTP transport you can point at a live endpoint once one is enabled.

Receipts produced by this tool are SHA-256 hash-chained tamper-evident receipts. They are not a SEC Rule 17a-4 compliant recordkeeping archive.

## What it does

1. **Parse.** Reads a JSON export or webhook body from one of nine sources and keeps only the failed or flagged items.
2. **Normalize.** Converts each failure into an `AlertEvent` with a source tool, a stable source event id, a severity, a title, a summary, and a payload.
3. **Route.** Maps severity to a review depth (see below).
4. **De-identify.** Removes common personal and health identifiers from the payload by default.
5. **Ticket.** Builds a `ReviewTicket` with a deterministic idempotency key and a SHA-256 content hash.
6. **Record or send.** Writes the ticket to the local per-tenant ledger and seals a receipt, or posts it over HTTP.

## Supported sources

| `--source` | Input |
|---|---|
| `promptfoo` | Promptfoo eval JSON output (`results.results[]`, failed rows) |
| `deepeval` | DeepEval / Confident AI evaluation results (`test_results[]`, failed metrics) |
| `phoenix` | Arize Phoenix span or evaluation export (annotations, span events, ERROR status) |
| `langfuse` | Langfuse score or trace alert webhook |
| `braintrust` | Braintrust experiment rows or alert webhook |
| `patronus` | Patronus AI evaluator results (PASS/FAIL) |
| `lakera` | Lakera Guard flagged response (`flagged`, `breakdown`) |
| `guardrails` | Guardrails AI validation outcome (`validationPassed`, `validationSummaries`) |
| `generic` | Generic webhook fallback schema |

Vendor formats change between releases. Each parser accepts the common documented shape and a few close variants. If your export differs, use the `generic` schema or open an issue with a redacted sample once the project is published.

## Install

The core uses only the Python standard library (Python 3.9 or newer). `pytest` is needed only to run the tests.

```bash
pip install .
# or, without installing:
PYTHONPATH=src python3 -m hitl_adapter sources
```

## Quick start

```bash
# Create tickets and local receipts from a Promptfoo export
hitl-adapter ingest --source promptfoo --file examples/promptfoo_results.json --tenant org_alpha

# Verify that tenant's receipt chain offline
hitl-adapter verify-chain --tenant org_alpha

# Preview tickets and API request bodies without writing anything
hitl-adapter ingest --source lakera --file examples/lakera_guard_flagged.json --tenant org_alpha --dry-run
```

Runnable fixtures for all nine sources are in [`examples/`](examples/).

## Review depth

Every ticket carries one opaque `review_depth` value:

| Severity | `review_depth` |
|---|---|
| `low`, `medium` | `standard` |
| `high` | `elevated` |
| `critical`, `regulated` | `supervisor_signoff` |

An alert marked `regulated: true` always routes to `supervisor_signoff`. You can override the depth for a whole run with `--review-depth`, or pass a JSON policy file with `--policy`:

```json
{
  "severity_map": {"medium": "elevated"},
  "min_review_depth": "standard",
  "source_overrides": {"lakera": "supervisor_signoff"}
}
```

Policy floors only raise a depth. They never lower one.

## Idempotency

The idempotency key is derived from the tenant id, source tool, source event id, and the SHA-256 of the de-identified payload. Re-ingesting the same alert for the same tenant returns the original receipt and writes nothing new. The same alert for a different tenant gets a different key.

## Per-tenant receipt chains

Each tenant has its own chain, stored as `<tenant_id>.tickets.jsonl` and `<tenant_id>.receipts.jsonl` in the ledger directory (default `.hitl-adapter-ledger`). Chains never mix tenants: each tenant's first receipt links to a genesis value of 64 zeros, and sequence numbers start at 0 for each tenant.

`verify_chain()` and `hitl-adapter verify-chain` recompute every receipt hash, check every `prev_hash` link and sequence number, and confirm that all receipts belong to the named tenant. Any edited, deleted, or reordered receipt fails verification. Keep a copy of the latest head hash somewhere separate if you want to detect a rewritten tail.

## De-identification

Payloads, titles, and summaries are de-identified by default. The built-in filter replaces email addresses, phone numbers, Social Security number patterns, payment-card-like digit runs, IPv4 addresses, health record identifiers, dates of birth, and values under sensitive field names such as `patient_name`. It is a best-effort pattern filter, not a guarantee. Pass your own redaction function with the `redactor` option, or use `--no-redact` only for data you know is safe to share.

## HTTP transport

```bash
export HITL_API_KEY="your-key"
hitl-adapter ingest --source deepeval --file examples/deepeval_results.json --tenant org_alpha \
  --transport http --api-url http://127.0.0.1:8080
```

The client posts to `POST {api-url}/v1/verifications` with `X-API-Key` and `Idempotency-Key` headers, using `urllib.request`. It treats 202 as accepted and 200 as an idempotent replay. It raises a clear error for 401 (missing or invalid API key), 402 (prepaid credits exhausted), and 409 (idempotency key reused with a different request).

The request body uses the fields the local reference API accepts today: `content`, `artifact_sha256`, `capability_tags`, `required_tier`, and `client_reference`. The `review_depth` value travels inside `content`. `supervisor_signoff` maps to the supervisor reviewer tier.

## Human review pricing context

These are the flat USD prices for human review through the Metered Verification API:

| Item | Price |
|---|---|
| API Sandbox and Integration Diagnostic (recommended first step), 100% credited within 30 days toward a later one-time pack | $695 one time |
| 25-review Prepaid Credit Pack ($19.80 per review) | $495 one time |
| 100-review Prepaid Credit Pack ($14.95 per review) | $1,495 one time |

Prices are listed in plain text. There is no demo wall: you can read every price here and run the adapter locally before talking to anyone.

## Scope

> This adapter creates human-review tickets and tamper-evident receipts from automated eval and guardrail output. A ticket records that an automated check failed or flagged something. It is not a certification, and it is not a substitute for your Chief Compliance Officer or counsel. You keep final legal and compliance responsibility for your systems and outputs. The hosted Metered Verification API endpoint is not live yet.

**AI-use disclosure:** AI assists with pre-screening and drafting. Blind-exam vetted human reviewers handle verification and supervisor oversight.

## Tests

```bash
pip install pytest
python3 -m pytest -q
```

The suite covers all nine parsers, severity-to-review-depth routing, deterministic idempotency, per-tenant chain verification, tamper detection, de-identification, the HTTP transport (including 401 and 402), and CLI execution.

## License

MIT License. Copyright (c) 2026 Hi Vibes LLC. See [LICENSE](LICENSE).

---

Hi Vibes LLC, 1999 Harrison St, Suite 1800, PMB 9007, Oakland, CA 94612, hivibes@agenttavern.si
