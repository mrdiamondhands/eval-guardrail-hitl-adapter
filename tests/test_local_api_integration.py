"""Optional compatibility check against the local Metered Verification API reference.

Skipped when the local reference implementation is not present on this machine.
"""

import sys
from pathlib import Path

import pytest

from conftest import FIXTURES
from hitl_adapter.router import Adapter, to_api_submission

REF = Path("/workspace/hitl-marketplace-ops")
if not (REF / "src" / "verification_api.py").exists():
    pytest.skip("local reference API not present", allow_module_level=True)

sys.path.insert(0, str(REF))
verification_api = pytest.importorskip("src.verification_api")


def _api_with_key():
    api = verification_api.VerificationAPI(admin_token="admin_token_for_tests")
    issued = api.issue_key("org_alpha_one", "test")
    key = issued.get("api_key") or issued.get("plaintext") or issued.get("key")
    assert key, f"could not find plaintext key in {sorted(issued)}"
    return api, key


def test_submission_validates_against_reference_api():
    api, _ = _api_with_key()
    for source, data in FIXTURES.items():
        for ticket in Adapter("org_alpha_one").tickets_from(source, data):
            normalized = api._validate_submission(to_api_submission(ticket))
            assert normalized["artifact_sha256"]


def test_http_router_accepts_adapter_submission_and_replays():
    api, key = _api_with_key()
    api.grant_credits(
        "org_alpha_one",
        "prepaid_25",
        {"rail": "stripe_card", "amount_usd": "495", "currency": "USD"},
    )
    ticket = Adapter("org_alpha_one").tickets_from("lakera", FIXTURES["lakera"])[0]
    body = to_api_submission(ticket)
    headers = {"X-API-Key": key, "Idempotency-Key": ticket.idempotency_key}
    status, record = api.handle_request("POST", "/v1/verifications", headers, body)
    assert status == 202, record
    status2, record2 = api.handle_request("POST", "/v1/verifications", headers, body)
    assert status2 == 200, record2
    assert record2["verification_id"] == record["verification_id"]


def test_http_router_401_without_key():
    api, _ = _api_with_key()
    ticket = Adapter("org_alpha_one").tickets_from("lakera", FIXTURES["lakera"])[0]
    status, _ = api.handle_request("POST", "/v1/verifications", {}, to_api_submission(ticket))
    assert status == 401


def test_http_router_402_without_credits():
    api, key = _api_with_key()
    ticket = Adapter("org_alpha_one").tickets_from("lakera", FIXTURES["lakera"])[0]
    status, _ = api.handle_request(
        "POST", "/v1/verifications", {"X-API-Key": key}, to_api_submission(ticket)
    )
    assert status == 402
