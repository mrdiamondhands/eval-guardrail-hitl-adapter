"""hitl-adapter: turn eval failures and guardrail alerts into human-review tickets.

Receipts written by this package are SHA-256 hash-chained tamper-evident
receipts. They are not a SEC Rule 17a-4 compliant recordkeeping archive.
"""

from .models import (
    REVIEW_DEPTHS,
    SEVERITIES,
    AlertEvent,
    ReceiptRecord,
    ReviewTicket,
    canonical_json,
    sha256_hex,
    verify_chain,
)
from .parsers import SOURCES, ParseError, parse
from .router import (
    Adapter,
    HttpTransportError,
    HttpWebhookTransport,
    LocalLedgerTransport,
    map_review_depth,
    redact_pii,
    to_api_submission,
)

__version__ = "0.1.0"

__all__ = [
    "REVIEW_DEPTHS",
    "SEVERITIES",
    "SOURCES",
    "Adapter",
    "AlertEvent",
    "HttpTransportError",
    "HttpWebhookTransport",
    "LocalLedgerTransport",
    "ParseError",
    "ReceiptRecord",
    "ReviewTicket",
    "canonical_json",
    "map_review_depth",
    "parse",
    "redact_pii",
    "sha256_hex",
    "to_api_submission",
    "verify_chain",
]
