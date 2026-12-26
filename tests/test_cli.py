import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def run(*args, env_extra=None, stdin=None):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    env.update(env_extra or {})
    return subprocess.run(
        [sys.executable, "-m", "hitl_adapter", *args],
        cwd=ROOT,
        env=env,
        input=stdin,
        capture_output=True,
        text=True,
    )


def test_cli_sources():
    r = run("sources")
    assert r.returncode == 0
    assert len(json.loads(r.stdout)["sources"]) == 9


def test_cli_ingest_and_verify(tmp_path):
    ledger = str(tmp_path / "ledger")
    r = run("ingest", "--source", "promptfoo", "--file", str(EXAMPLES / "promptfoo_results.json"),
            "--tenant", "org_alpha", "--ledger-dir", ledger)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["tickets"] == 2
    assert [x["status"] for x in out["results"]] == ["accepted", "accepted"]

    again = run("ingest", "--source", "promptfoo", "--file", str(EXAMPLES / "promptfoo_results.json"),
                "--tenant", "org_alpha", "--ledger-dir", ledger)
    assert [x["status"] for x in json.loads(again.stdout)["results"]] == ["duplicate", "duplicate"]

    v = run("verify-chain", "--tenant", "org_alpha", "--ledger-dir", ledger)
    assert v.returncode == 0, v.stdout + v.stderr
    assert json.loads(v.stdout)["valid"] is True
    assert json.loads(v.stdout)["length"] == 2


def test_cli_verify_detects_tamper(tmp_path):
    ledger = tmp_path / "ledger"
    run("ingest", "--source", "lakera", "--file", str(EXAMPLES / "lakera_guard_flagged.json"),
        "--tenant", "org_alpha", "--ledger-dir", str(ledger))
    path = ledger / "org_alpha.receipts.jsonl"
    rec = json.loads(path.read_text().strip())
    rec["severity"] = "low"
    path.write_text(json.dumps(rec) + "\n")
    v = run("verify-chain", "--file", str(path), "--tenant", "org_alpha")
    assert v.returncode == 1
    assert json.loads(v.stdout)["valid"] is False


def test_cli_stdin_dry_run_and_depth_override(tmp_path):
    data = (EXAMPLES / "generic_webhook.json").read_text()
    r = run("ingest", "--source", "generic", "--file", "-", "--tenant", "org_alpha",
            "--dry-run", "--review-depth", "supervisor_signoff", stdin=data)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["tickets"] == 2
    assert all(x["ticket"]["review_depth"] == "supervisor_signoff" for x in out["results"])
    assert not (ROOT / ".hitl-adapter-ledger").exists()


def test_cli_bad_source_and_bad_tenant(tmp_path):
    r = run("ingest", "--source", "nope", "--file", str(EXAMPLES / "generic_webhook.json"), "--tenant", "t")
    assert r.returncode != 0
    r = run("ingest", "--source", "generic", "--file", str(EXAMPLES / "generic_webhook.json"),
            "--tenant", "../escape", "--ledger-dir", str(tmp_path))
    assert r.returncode == 2


def test_cli_verify_requires_target():
    assert run("verify-chain").returncode == 2


class _H(BaseHTTPRequestHandler):
    status = 402

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        body = b'{"error":{"code":"x"}}'
        self.send_response(type(self).status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def test_cli_http_transport_402_and_401():
    srv = HTTPServer(("127.0.0.1", 0), _H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}"
        for status in (402, 401):
            _H.status = status
            r = run("ingest", "--source", "lakera", "--file", str(EXAMPLES / "lakera_guard_flagged.json"),
                    "--tenant", "org_alpha", "--transport", "http", "--api-url", url,
                    env_extra={"HITL_API_KEY": "k"})
            assert r.returncode == 3
            assert json.loads(r.stderr)["http_status"] == status
    finally:
        srv.shutdown()
        srv.server_close()
