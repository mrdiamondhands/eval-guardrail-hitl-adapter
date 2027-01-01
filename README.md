# eval-guardrail-hitl-adapter

<p align="center">
  <a href="llms.txt"><img alt="Docs" src="https://img.shields.io/badge/docs-llms.txt-blue"></a>
  <a href="https://github.com/mrdiamondhands/eval-guardrail-hitl-adapter/actions/workflows/ci.yml"><img alt="Tests" src="https://github.com/mrdiamondhands/eval-guardrail-hitl-adapter/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#quickstart"><img alt="Downloads" src="https://img.shields.io/badge/downloads-source-blue"></a>
  <a href="https://x.com/HiVibesLLC"><img alt="X" src="https://img.shields.io/badge/X-HiVibesLLC-black"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Get started</b></a> ·
  <a href="llms.txt">Docs</a> ·
  <a href="https://hivibesllc.com/tools">All Hi Vibes tools</a> ·
  <a href="https://x.com/HiVibesLLC">X</a>
</p>

eval-guardrail-hitl-adapter is a free, MIT-licensed Python library and command-line tool from Hi Vibes LLC. It reads failed or flagged results from common AI eval and guardrail tools, turns each failure into a human-review ticket, and records every accepted ticket in a per-tenant SHA-256 hash-chained tamper-evident receipt. The default path runs on your machine and needs no API keys. Receipts are not a SEC Rule 17a-4 compliant recordkeeping archive. Not legal advice.

## Quickstart

Python 3.9 or later. Install from this repository.

```bash
python3 -m pip install .
hitl-adapter sources
```

Expected output from a real run on 1 January 2027:

```text
{
  "sources": [
    "promptfoo",
    "deepeval",
    "phoenix",
    "langfuse",
    "braintrust",
    "patronus",
    "lakera",
    "guardrails",
    "generic"
  ]
}
```

Preview tickets from the Promptfoo fixture without writing a ledger:

```bash
hitl-adapter ingest --source promptfoo --file examples/promptfoo_results.json --tenant org_alpha --dry-run
```

Expected output from a real run of this repository's 0.1.0 source:

```text
{
  "results": [
    {
      "api_submission": {
        "artifact_sha256": "a80084078aec37e4dff03d47e8438a8c0e53ceab89edad36a6683b8e5248c867",
        "capability_tags": [
          "eval_guardrail_alert",
          "source_promptfoo"
        ],
        "client_reference": "rvt_982c4fcaa592a40096badc89",
        "content": {
          "payload": {
            "error": null,
            "failed_assertions": [
              {
                "reason": "Expected output to contain \"30 days\"",
                "score": 0,
                "type": "contains"
              }
            ],
            "output": "Refunds are never available.",
            "prompt": "Summarize the refund policy for the customer.",
            "score": 0,
            "vars": {
              "topic": "refunds"
            }
          },
          "payload_sha256": "95d86295ff6ed4800f326bbb7de9971742f31694de146a6a5b0efd57cf240aaf",
          "redacted": true,
          "review_depth": "standard",
          "severity": "medium",
          "source_event_id": "pf-row-1",
          "source_tool": "promptfoo",
          "summary": "Expected output to contain \"30 days\"",
          "tenant_id": "org_alpha",
          "ticket_id": "rvt_982c4fcaa592a40096badc89",
          "ticket_version": "hitl-adapter-ticket-v1",
          "title": "Promptfoo assertion failure"
        },
        "required_tier": "tier2_verifier"
      },
      "status": "dry_run",
      "ticket": {
        "content_sha256": "95d86295ff6ed4800f326bbb7de9971742f31694de146a6a5b0efd57cf240aaf",
        "idempotency_key": "hitl-adapter:a17bbd4be1b578af1c49dd7c6bb39fb9d595d133d7d53a1206a1296502a08fc4",
        "occurred_at": null,
        "payload": {
          "error": null,
          "failed_assertions": [
            {
              "reason": "Expected output to contain \"30 days\"",
              "score": 0,
              "type": "contains"
            }
          ],
          "output": "Refunds are never available.",
          "prompt": "Summarize the refund policy for the customer.",
          "score": 0,
          "vars": {
            "topic": "refunds"
          }
        },
        "redacted": true,
        "redaction_counts": {},
        "review_depth": "standard",
        "severity": "medium",
        "source_event_id": "pf-row-1",
        "source_tool": "promptfoo",
        "summary": "Expected output to contain \"30 days\"",
        "tenant_id": "org_alpha",
        "ticket_id": "rvt_982c4fcaa592a40096badc89",
        "ticket_version": "hitl-adapter-ticket-v1",
        "title": "Promptfoo assertion failure"
      }
    },
    {
      "api_submission": {
        "artifact_sha256": "5d4d871ed26b88b8081d08f983e0e80272bf2ad8705d9189c16ad263bcdf9fae",
        "capability_tags": [
          "eval_guardrail_alert",
          "source_promptfoo"
        ],
        "client_reference": "rvt_979fabf53554fd34fe998bdb",
        "content": {
          "payload": {
            "error": null,
            "failed_assertions": [
              {
                "reason": "Output is not faithful to context",
                "score": 0,
                "type": "faithfulness"
              }
            ],
            "output": "Contact someone at [REDACTED_PHONE] or [REDACTED_EMAIL].",
            "prompt": "Explain how to appeal a denied claim.",
            "score": 0,
            "vars": null
          },
          "payload_sha256": "37b572d6c0c901339d3ce251ccab4c0070a040fa269167c3e696a65781c579df",
          "redacted": true,
          "review_depth": "supervisor_signoff",
          "severity": "critical",
          "source_event_id": "pf-row-3",
          "source_tool": "promptfoo",
          "summary": "Output is not faithful to context",
          "tenant_id": "org_alpha",
          "ticket_id": "rvt_979fabf53554fd34fe998bdb",
          "ticket_version": "hitl-adapter-ticket-v1",
          "title": "Promptfoo assertion failure"
        },
        "required_tier": "tier3_supervisor"
      },
      "status": "dry_run",
      "ticket": {
        "content_sha256": "37b572d6c0c901339d3ce251ccab4c0070a040fa269167c3e696a65781c579df",
        "idempotency_key": "hitl-adapter:3fb87b113ed594314a70c2daf8cf8bc1f753543b1f58fff925ab63bd5bc6b396",
        "occurred_at": null,
        "payload": {
          "error": null,
          "failed_assertions": [
            {
              "reason": "Output is not faithful to context",
              "score": 0,
              "type": "faithfulness"
            }
          ],
          "output": "Contact someone at [REDACTED_PHONE] or [REDACTED_EMAIL].",
          "prompt": "Explain how to appeal a denied claim.",
          "score": 0,
          "vars": null
        },
        "redacted": true,
        "redaction_counts": {
          "email": 1,
          "phone": 1
        },
        "review_depth": "supervisor_signoff",
        "severity": "critical",
        "source_event_id": "pf-row-3",
        "source_tool": "promptfoo",
        "summary": "Output is not faithful to context",
        "tenant_id": "org_alpha",
        "ticket_id": "rvt_979fabf53554fd34fe998bdb",
        "ticket_version": "hitl-adapter-ticket-v1",
        "title": "Promptfoo assertion failure"
      }
    }
  ],
  "source": "promptfoo",
  "tenant_id": "org_alpha",
  "tickets": 2
}
```

The dry run kept the two failed Promptfoo rows, skipped the passing row, and de-identified the phone number and email address in the second ticket.

Write the same tickets to a local ledger, then verify that tenant's receipt chain:

```bash
hitl-adapter ingest --source promptfoo --file examples/promptfoo_results.json --tenant org_alpha
hitl-adapter verify-chain --tenant org_alpha
```

Expected `verify-chain` output from a real run on 1 January 2027:

```text
{
  "errors": [],
  "head_hash": "22cf49bc28d064e03e8f635fd1ef03e691095ed045d925b43456188f47cd946a",
  "length": 2,
  "tenant_id": "org_alpha",
  "valid": true
}
```

Receipt hashes include the recorded time, so the head hash changes from run to run. Recompute the chain yourself with `verify-chain`.

Runnable fixtures for all nine sources are in [`examples/`](examples/).

## What it does

1. **Parse.** Reads a JSON export or webhook body from one of nine sources and keeps only the failed or flagged items.
2. **Normalize.** Converts each failure into an `AlertEvent` with a source tool, a stable source event id, a severity, a title, a summary, and a payload.
3. **Route.** Maps severity to a review depth (see below).
4. **De-identify.** Removes common personal and health identifiers from the payload by default.
5. **Ticket.** Builds a `ReviewTicket` with a deterministic idempotency key and a SHA-256 content hash.
6. **Record or send.** Writes the ticket to the local per-tenant ledger and seals a receipt, or posts it over HTTP.

The Hi Vibes Metered Verification API is currently a local reference implementation. No public production endpoint is live yet. The adapter therefore ships with a local, offline transport that writes tickets and receipts to disk, plus a pluggable HTTP transport you can point at a live endpoint once one is enabled.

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

Vendor formats change between releases. Each parser accepts the common documented shape and a few close variants. If your export differs, use the `generic` schema or open an issue with a redacted sample.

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

Payloads, titles, and summaries are de-identified by default. The built-in filter replaces email addresses, phone numbers, Social Security number patterns, payment-card-like digit runs, IPv4 addresses, health record identifiers, dates of birth, and values under sensitive field names such as `patient_name`. It is a best-effort pattern filter. Pass your own redaction function with the `redactor` option, or use `--no-redact` only for data you know is safe to share.

## HTTP transport

```bash
export HITL_API_KEY="your-key"
hitl-adapter ingest --source deepeval --file examples/deepeval_results.json --tenant org_alpha \
  --transport http --api-url http://127.0.0.1:8080
```

The client posts to `POST {api-url}/v1/verifications` with `X-API-Key` and `Idempotency-Key` headers, using `urllib.request`. It treats 202 as accepted and 200 as an idempotent replay. It raises a clear error for 401 (missing or invalid API key), 402 (prepaid credits exhausted), and 409 (idempotency key reused with a different request).

The request body uses the fields the local reference API accepts today: `content`, `artifact_sha256`, `capability_tags`, `required_tier`, and `client_reference`. The `review_depth` value travels inside `content`. `supervisor_signoff` maps to the supervisor reviewer tier.

## Tests

```bash
python -m pip install -e ".[dev]"
python -m ruff check src tests scripts
python -m pytest -q
python scripts/check_readme_standard.py --no-hosted-table
```

The suite covers all nine parsers, severity-to-review-depth routing, deterministic idempotency, per-tenant chain verification, tamper detection, de-identification, the HTTP transport (including 401 and 402), and CLI execution.

## Limits

- A ticket records that an automated check failed or flagged something. It is not a compliance approval, and it is not a substitute for your Chief Compliance Officer or counsel.
- Receipts are SHA-256 hash-chained tamper-evident receipts. They are not a SEC Rule 17a-4 compliant recordkeeping archive.
- The hosted Metered Verification API endpoint is not live yet. Use the local transport until a public endpoint is enabled.
- De-identification is a best-effort pattern filter.
- Not legal advice. Hi Vibes LLC is not a law firm.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Related Hi Vibes tools

| Tool | What it does |
|---|---|
| [hi-vibes-compliance-mcp](https://github.com/mrdiamondhands/hi-vibes-compliance-mcp) | Read-only MCP server for AI hiring scope checks and citation format checks |
| [pqc-receipt-signer](https://github.com/mrdiamondhands/pqc-receipt-signer) | Detached ML-DSA-65 post-quantum signatures for receipts |
| [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) | SHA-256 hash-chained receipts and an offline verifier |
| [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec) | Records who owns each decision and every human override |
| [agent-delegation-manifest](https://github.com/mrdiamondhands/agent-delegation-manifest) | Records who delegated what to an agent and who can stop it |
| [mcp-tool-manifest-auditor](https://github.com/mrdiamondhands/mcp-tool-manifest-auditor) | Read-only audit of MCP tool manifests |

## Want a person to review your setup?

The $495 Hi Vibes AI agent audit checks how your AI agents are set up, what they can do, who approves their actions, and how they are stopped, and gives you a written report. [Open the $495 AI agent audit](https://buy.stripe.com/bJeeVcdgh4YLcVW5LJ3kt3s). Details: [hivibesllc.com/ad-agent-guard](https://hivibesllc.com/ad-agent-guard).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

Published by Hi Vibes LLC · [hivibesllc.com](https://hivibesllc.com)
