"""Command-line interface for hitl-adapter.

Examples::

    hitl-adapter ingest --source promptfoo --file results.json --tenant org_alpha
    hitl-adapter verify-chain --tenant org_alpha

Receipts are SHA-256 hash-chained tamper-evident receipts. They are not a SEC
Rule 17a-4 compliant recordkeeping archive.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .models import REVIEW_DEPTHS, verify_chain
from .parsers import SOURCES, ParseError
from .router import (
    Adapter,
    HttpTransportError,
    HttpWebhookTransport,
    LocalLedgerTransport,
)


def _load_json(path: str) -> Any:
    if path == "-":
        return json.loads(sys.stdin.read())
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _dump(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hitl-adapter",
        description=(
            "Turn eval failures and guardrail alerts into human-review tickets "
            "with per-tenant SHA-256 hash-chained tamper-evident receipts."
        ),
    )
    p.add_argument("--version", action="version", version=f"hitl-adapter {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    ing = sub.add_parser("ingest", help="parse a source file and create review tickets")
    ing.add_argument("--source", required=True, choices=list(SOURCES), help="source format")
    ing.add_argument("--file", required=True, help="JSON file path, or - for stdin")
    ing.add_argument("--tenant", required=True, help="tenant id that owns the receipt chain")
    ing.add_argument(
        "--ledger-dir",
        default=".hitl-adapter-ledger",
        help="directory for local per-tenant ledgers (default: .hitl-adapter-ledger)",
    )
    ing.add_argument(
        "--review-depth",
        choices=list(REVIEW_DEPTHS),
        help="override the severity-based review depth for every ticket",
    )
    ing.add_argument(
        "--policy",
        help="optional JSON policy file (severity_map, min_review_depth, source_overrides)",
    )
    ing.add_argument(
        "--no-redact",
        action="store_true",
        help="keep payloads as received (default: de-identify common personal identifiers)",
    )
    ing.add_argument(
        "--dry-run",
        action="store_true",
        help="print tickets and API submissions without writing receipts",
    )
    ing.add_argument(
        "--transport", choices=["local", "http"], default="local", help="where to send tickets"
    )
    ing.add_argument("--api-url", help="base URL of a Metered Verification API endpoint (http transport)")
    ing.add_argument(
        "--api-key-env",
        default="HITL_API_KEY",
        help="environment variable holding the API key (default: HITL_API_KEY)",
    )

    ver = sub.add_parser("verify-chain", help="verify one tenant's local receipt chain offline")
    ver.add_argument("--tenant", help="tenant id to verify")
    ver.add_argument("--file", help="receipt JSONL file to verify instead of a ledger tenant")
    ver.add_argument(
        "--ledger-dir",
        default=".hitl-adapter-ledger",
        help="directory for local per-tenant ledgers (default: .hitl-adapter-ledger)",
    )
    ver.add_argument("--expected-head", help="optional receipt_hash the chain head must match")

    sub.add_parser("sources", help="list supported source formats")
    return p


def _cmd_ingest(args: argparse.Namespace) -> int:
    try:
        data = _load_json(args.file)
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": f"cannot read input: {exc}"}), file=sys.stderr)
        return 2
    policy = None
    if args.policy:
        try:
            policy = _load_json(args.policy)
        except (OSError, json.JSONDecodeError) as exc:
            print(json.dumps({"error": f"cannot read policy: {exc}"}), file=sys.stderr)
            return 2

    if args.transport == "http":
        if not args.api_url:
            print(json.dumps({"error": "--api-url is required for --transport http"}), file=sys.stderr)
            return 2
        import os

        transport: Any = HttpWebhookTransport(args.api_url, os.environ.get(args.api_key_env, ""))
    else:
        transport = LocalLedgerTransport(args.ledger_dir)

    try:
        adapter = Adapter(
            args.tenant,
            transport=transport,
            redact=not args.no_redact,
            policy=policy,
        )
        results = adapter.ingest(
            args.source, data, review_depth=args.review_depth, dry_run=args.dry_run
        )
    except ParseError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    except ValueError as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    except HttpTransportError as exc:
        print(
            json.dumps({"error": exc.code, "http_status": exc.status, "message": exc.message}),
            file=sys.stderr,
        )
        return 3

    _dump(
        {
            "source": args.source,
            "tenant_id": args.tenant,
            "tickets": len(results),
            "results": results,
        }
    )
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.file:
        path = Path(args.file)
        if not path.exists():
            print(json.dumps({"error": f"file not found: {path}"}), file=sys.stderr)
            return 2
        receipts = []
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    receipts.append(json.loads(line))
        result = verify_chain(receipts, tenant_id=args.tenant, expected_head=args.expected_head)
    elif args.tenant:
        result = LocalLedgerTransport(args.ledger_dir).verify(
            args.tenant, expected_head=args.expected_head
        )
    else:
        print(json.dumps({"error": "provide --tenant or --file"}), file=sys.stderr)
        return 2
    _dump(result)
    return 0 if result["valid"] else 1


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "ingest":
        return _cmd_ingest(args)
    if args.command == "verify-chain":
        return _cmd_verify(args)
    if args.command == "sources":
        _dump({"sources": list(SOURCES)})
        return 0
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
