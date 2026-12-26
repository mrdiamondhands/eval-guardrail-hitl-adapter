import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import FIXTURES
from hitl_adapter.models import REVIEW_DEPTHS, canonical_json, sha256_hex, verify_chain
from hitl_adapter.parsers import SOURCES, parse
from hitl_adapter.router import (
    Adapter,
    HttpTransportError,
    HttpWebhookTransport,
    LocalLedgerTransport,
    build_ticket,
    map_review_depth,
    redact_pii,
    to_api_submission,
)


# --- routing ---------------------------------------------------------------


@pytest.mark.parametrize(
    "severity,expected",
    [
        ("low", "standard"),
        ("medium", "standard"),
        ("high", "elevated"),
        ("critical", "supervisor_signoff"),
        ("regulated", "supervisor_signoff"),
        ("warning", "standard"),
        ("fatal", "supervisor_signoff"),
    ],
)
def test_severity_to_review_depth(severity, expected):
    assert map_review_depth(severity) == expected


def test_regulated_flag_forces_supervisor():
    assert map_review_depth("low", regulated=True) == "supervisor_signoff"


def test_policy_overrides_and_floors():
    assert map_review_depth("low", policy={"severity_map": {"low": "elevated"}}) == "elevated"
    assert map_review_depth("low", policy={"min_review_depth": "elevated"}) == "elevated"
    pol = {"source_overrides": {"lakera": "supervisor_signoff"}, "_source_tool": "lakera"}
    assert map_review_depth("medium", policy=pol) == "supervisor_signoff"
    # floors never lower a depth
    assert map_review_depth("critical", policy={"min_review_depth": "standard"}) == "supervisor_signoff"
    with pytest.raises(ValueError):
        map_review_depth("low", policy={"min_review_depth": "maximum"})


def test_all_tickets_use_opaque_enum_only():
    for source in SOURCES:
        for t in Adapter("tenant_a").tickets_from(source, FIXTURES[source]):
            assert t.review_depth in REVIEW_DEPTHS


# --- idempotency -----------------------------------------------------------


def test_idempotency_key_is_deterministic_and_tenant_scoped():
    ev = parse("promptfoo", FIXTURES["promptfoo"])[0]
    a = build_ticket(ev, "tenant_a")
    b = build_ticket(ev, "tenant_a")
    c = build_ticket(ev, "tenant_b")
    assert a.idempotency_key == b.idempotency_key
    assert a.ticket_id == b.ticket_id
    assert a.content_sha256 == b.content_sha256
    assert a.idempotency_key != c.idempotency_key
    import re

    assert re.match(r"^[A-Za-z0-9_\-:.]{1,128}$", a.idempotency_key)


def test_changed_payload_changes_key():
    data = json.loads(json.dumps(FIXTURES["generic"]))
    t1 = Adapter("tenant_a").tickets_from("generic", data)[0]
    data["payload"]["x"] = 2
    t2 = Adapter("tenant_a").tickets_from("generic", data)[0]
    assert t1.idempotency_key != t2.idempotency_key


def test_local_duplicate_returns_original_receipt(tmp_path):
    ledger = LocalLedgerTransport(tmp_path)
    ad = Adapter("tenant_a", transport=ledger)
    first = ad.ingest("lakera", FIXTURES["lakera"])
    second = ad.ingest("lakera", FIXTURES["lakera"])
    assert first[0]["status"] == "accepted"
    assert second[0]["status"] == "duplicate"
    assert second[0]["receipt"] == first[0]["receipt"]
    assert len(ledger.receipts("tenant_a")) == 1


# --- per-tenant chains -----------------------------------------------------


def test_chains_are_scoped_per_tenant(tmp_path):
    ledger = LocalLedgerTransport(tmp_path)
    Adapter("tenant_a", transport=ledger).ingest("promptfoo", FIXTURES["promptfoo"])
    Adapter("tenant_b", transport=ledger).ingest("deepeval", FIXTURES["deepeval"])
    Adapter("tenant_a", transport=ledger).ingest("lakera", FIXTURES["lakera"])
    a = ledger.receipts("tenant_a")
    b = ledger.receipts("tenant_b")
    assert [r["sequence"] for r in a] == [0, 1]
    assert [r["sequence"] for r in b] == [0]
    assert b[0]["prev_hash"] == "0" * 64
    assert a[1]["prev_hash"] == a[0]["receipt_hash"]
    assert {r["tenant_id"] for r in a} == {"tenant_a"}
    assert ledger.verify("tenant_a")["valid"]
    assert ledger.verify("tenant_b")["valid"]
    assert sorted(ledger.tenants()) == ["tenant_a", "tenant_b"]
    assert (tmp_path / "tenant_a.receipts.jsonl").exists()
    assert (tmp_path / "tenant_b.receipts.jsonl").exists()


def test_mixed_tenant_receipts_fail_verification(tmp_path):
    ledger = LocalLedgerTransport(tmp_path)
    Adapter("tenant_a", transport=ledger).ingest("lakera", FIXTURES["lakera"])
    Adapter("tenant_b", transport=ledger).ingest("lakera", FIXTURES["lakera"])
    mixed = ledger.receipts("tenant_a") + ledger.receipts("tenant_b")
    result = verify_chain(mixed)
    assert not result["valid"]
    assert any("tenant" in e["error"] for e in result["errors"])
    assert not verify_chain(ledger.receipts("tenant_a"), tenant_id="tenant_b")["valid"]


def test_receipt_fields_and_note(tmp_path):
    ledger = LocalLedgerTransport(tmp_path)
    r = Adapter("tenant_a", transport=ledger).ingest("lakera", FIXTURES["lakera"])[0]["receipt"]
    assert r["hash_algorithm"] == "sha256"
    assert r["review_depth"] == "elevated"
    assert "not a sec rule 17a-4 compliant recordkeeping archive" in r["recordkeeping_note"].lower()
    body = {k: v for k, v in r.items() if k != "receipt_hash"}
    assert sha256_hex(canonical_json(body)) == r["receipt_hash"]


def test_expected_head_check(tmp_path):
    ledger = LocalLedgerTransport(tmp_path)
    Adapter("tenant_a", transport=ledger).ingest("lakera", FIXTURES["lakera"])
    head = ledger.receipts("tenant_a")[-1]["receipt_hash"]
    assert ledger.verify("tenant_a", expected_head=head)["valid"]
    assert not ledger.verify("tenant_a", expected_head="f" * 64)["valid"]


# --- tamper detection ------------------------------------------------------


def _three(tmp_path):
    ledger = LocalLedgerTransport(tmp_path)
    ad = Adapter("tenant_a", transport=ledger)
    ad.ingest("promptfoo", load_promptfoo_two())
    ad.ingest("lakera", FIXTURES["lakera"])
    return ledger.receipts("tenant_a")


def load_promptfoo_two():
    data = json.loads(json.dumps(FIXTURES["promptfoo"]))
    data["results"]["results"].append(
        {"id": "pf-3", "success": False, "gradingResult": {"pass": False, "reason": "x"}}
    )
    return data


def test_tamper_modified_field(tmp_path):
    rs = _three(tmp_path)
    assert len(rs) == 3 and verify_chain(rs, tenant_id="tenant_a")["valid"]
    rs[1]["review_depth"] = "supervisor_signoff"
    result = verify_chain(rs, tenant_id="tenant_a")
    assert not result["valid"]
    assert {"index": 1, "error": "receipt_hash mismatch"} in result["errors"]


def test_tamper_deleted_receipt(tmp_path):
    rs = _three(tmp_path)
    del rs[1]
    assert not verify_chain(rs, tenant_id="tenant_a")["valid"]


def test_tamper_reordered_receipts(tmp_path):
    rs = _three(tmp_path)
    rs[0], rs[1] = rs[1], rs[0]
    assert not verify_chain(rs, tenant_id="tenant_a")["valid"]


def test_tamper_rehashed_but_relinked_wrong(tmp_path):
    rs = _three(tmp_path)
    rs[1]["severity"] = "low"
    body = {k: v for k, v in rs[1].items() if k != "receipt_hash"}
    rs[1]["receipt_hash"] = sha256_hex(canonical_json(body))
    result = verify_chain(rs, tenant_id="tenant_a")
    assert not result["valid"]
    assert any(e["error"] == "prev_hash mismatch" for e in result["errors"])


def test_empty_chain_is_valid():
    assert verify_chain([])["valid"]


# --- redaction -------------------------------------------------------------


def test_redaction_patterns():
    value = {
        "text": "Email jane.doe@example.com, call (415) 555-0142, ssn 123-45-6789, ip 10.0.0.7, card 4111 1111 1111 1111, MRN: 12345678, DOB: 01/02/1980",
        "patient_name": "Jane Doe",
        "nested": ["reach bob@example.org"],
        "count": 3,
    }
    out, counts = redact_pii(value)
    blob = json.dumps(out)
    for secret in ["jane.doe@example.com", "555-0142", "123-45-6789", "10.0.0.7", "4111", "12345678", "01/02/1980", "Jane Doe", "bob@example.org"]:
        assert secret not in blob, secret
    assert out["patient_name"] == "[REDACTED_FIELD]"
    assert out["count"] == 3
    assert counts["email"] == 2


def test_tickets_are_deidentified_by_default_and_optional_off():
    data = {"event_id": "p", "summary": "contact me at person@example.com", "payload": {"email": "x@example.com"}}
    t = Adapter("tenant_a").tickets_from("generic", data)[0]
    assert t.redacted is True
    assert "person@example.com" not in t.summary
    assert t.payload["email"] == "[REDACTED_FIELD]"
    raw = Adapter("tenant_a", redact=False).tickets_from("generic", data)[0]
    assert raw.redacted is False
    assert "person@example.com" in raw.summary


def test_custom_redactor_hook():
    def hook(v):
        if isinstance(v, str):
            return v.replace("secret", "[X]")
        if isinstance(v, dict):
            return {k: hook(x) for k, x in v.items()}
        return v

    data = {"event_id": "c", "payload": {"note": "secret"}}
    t = Adapter("tenant_a", redactor=hook).tickets_from("generic", data)[0]
    assert t.payload["note"] == "[X]" and t.redacted


# --- API submission contract ----------------------------------------------


def test_api_submission_matches_local_reference_contract():
    t = Adapter("tenant_a").tickets_from("lakera", FIXTURES["lakera"])[0]
    body = to_api_submission(t)
    allowed = {"content", "artifact_sha256", "capability_tags", "required_tier", "client_reference"}
    assert set(body) <= allowed
    assert body["artifact_sha256"] == sha256_hex(canonical_json(body["content"]))
    assert body["content"]["review_depth"] == "elevated"
    assert body["required_tier"] == "tier2_verifier"
    import re

    for tag in body["capability_tags"]:
        assert re.match(r"^[a-z][a-z0-9_]{1,48}$", tag)
    assert re.match(r"^[A-Za-z0-9_\-:.]{1,64}$", body["client_reference"])
    sup = Adapter("tenant_a").tickets_from("generic", {"event_id": "z", "severity": "critical"})[0]
    assert to_api_submission(sup)["required_tier"] == "tier3_supervisor"


# --- HTTP transport --------------------------------------------------------


class _Handler(BaseHTTPRequestHandler):
    status_to_send = 202
    seen = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        type(self).seen.append({"path": self.path, "headers": dict(self.headers), "body": body})
        status = type(self).status_to_send
        payload = json.dumps({"verification_id": "ver_req_demo", "status": "queued"} if status < 300 else {"error": {"code": "x"}}).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    _Handler.seen = []
    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _ticket():
    return Adapter("tenant_a").tickets_from("lakera", FIXTURES["lakera"])[0]


def test_http_transport_sends_headers_and_accepts(server):
    _Handler.status_to_send = 202
    url = f"http://127.0.0.1:{server.server_port}"
    t = _ticket()
    out = HttpWebhookTransport(url, "test-key-value").send(t)
    assert out["status"] == "accepted" and out["http_status"] == 202
    seen = _Handler.seen[0]
    assert seen["path"] == "/v1/verifications"
    headers = {k.lower(): v for k, v in seen["headers"].items()}
    assert headers["x-api-key"] == "test-key-value"
    assert headers["idempotency-key"] == t.idempotency_key
    assert seen["headers"]["Idempotency-Key"] == t.idempotency_key
    assert seen["body"]["content"]["review_depth"] == "elevated"


def test_http_transport_replay_200(server):
    _Handler.status_to_send = 200
    out = HttpWebhookTransport(f"http://127.0.0.1:{server.server_port}", "k").send(_ticket())
    assert out["idempotent_replay"] is True


@pytest.mark.parametrize("status,code", [(401, "unauthorized"), (402, "insufficient_credits"), (409, "idempotency_conflict"), (500, "http_error")])
def test_http_transport_errors(server, status, code):
    _Handler.status_to_send = status
    with pytest.raises(HttpTransportError) as exc:
        HttpWebhookTransport(f"http://127.0.0.1:{server.server_port}", "k").send(_ticket())
    assert exc.value.status == status
    assert exc.value.code == code


def test_http_transport_connection_error():
    with pytest.raises(HttpTransportError) as exc:
        HttpWebhookTransport("http://127.0.0.1:9", "k", timeout=2).send(_ticket())
    assert exc.value.code in {"connection_error", "http_error"}
