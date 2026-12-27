"""FastAPI backend tests via TestClient covering real Z3 endpoints and upload security."""

from __future__ import annotations

import io
from pathlib import Path

from blastproof.api.app import app
from blastproof.api.security import MAX_UPLOAD_BYTES
from fastapi.testclient import TestClient

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"
client = TestClient(app)


def test_health_and_scenarios_real_discovery() -> None:
    h = client.get("/api/health")
    assert h.status_code == 200
    body = h.json()
    assert body["status"] == "ok"
    assert body["z3_version"]
    assert body["scenario_count"] >= 4

    s = client.get("/api/scenarios")
    assert s.status_code == 200
    ids = {sc["id"] for sc in s.json()["scenarios"]}
    assert "enterprise-terraform" in ids
    assert "enterprise-k8s" in ids
    assert "pmtud_black_hole.pcap" in s.json()["diagnose_pcaps"]


def test_audit_and_diff_real_fixture_endpoints() -> None:
    a = client.post("/api/audit", data={"scenario_id": "enterprise-terraform"})
    assert a.status_code == 200
    ad = a.json()
    assert ad["summary"]["shadowed"] >= 2
    assert ad["summary"]["unshadow_traps"] >= 1
    assert ad["rule_meta"]["aws-nacl-acl-prod-app"]

    d = client.post("/api/diff", data={"scenario_id": "enterprise-terraform"})
    assert d.status_code == 200
    dd = d.json()
    assert dd["summary"]["invariants_passed"] is False
    assert dd["summary"]["highest_risk"] == "UNSHADOWS_DANGEROUS_RULE"
    assert dd["graph"]["nodes"]
    assert dd["graph"]["edges"]
    # Regression check: no spurious modified SG rules in API correlation response either.
    pay_corr = next(c for c in dd["correlations"] if c["scope"] == "aws-sg-sg-payments")
    assert all(x["change_kind"] != "modified" for x in pay_corr["assessments"])


def test_diagnose_and_fix_offline_endpoints() -> None:
    p = client.post("/api/diagnose", data={"pcap_name": "tls13_encrypted.pcap"})
    assert p.status_code == 200
    cats = {f["category"] for f in p.json()["findings"]}
    assert "tls_13_encrypted_cert_notice" in cats

    mitm = client.post(
        "/api/diagnose",
        data={"pcap_name": "tls12_interception.pcap", "use_demo_ca": "true"},
    )
    assert mitm.status_code == 200
    assert any(f["category"] == "tls_cert_untrusted" for f in mitm.json()["findings"])

    f = client.post("/api/fix", data={"scenario_id": "enterprise-terraform", "no_ai": "true"})
    assert f.status_code == 200
    assert f.json()["final_status"] == "OFFLINE_NO_AI"


def test_upload_real_file_and_reject_malformed_oversized_and_traversal() -> None:
    # Real upload works
    ipt_bytes = (FIXTURES / "enterprise_before/iptables.rules").read_bytes()
    ok = client.post(
        "/api/audit",
        files={"policy": ("iptables.rules", io.BytesIO(ipt_bytes), "text/plain")},
    )
    assert ok.status_code == 200
    assert ok.json()["summary"]["groups"] == 3

    # Malformed JSON upload rejected cleanly (400)
    bad = client.post(
        "/api/audit",
        files={"policy": ("broken.json", io.BytesIO(b"{not json!"), "application/json")},
    )
    assert bad.status_code == 400
    assert "Malformed JSON" in bad.json()["detail"]

    # Path traversal rejected (400)
    trav1 = client.post("/api/audit", data={"scenario_id": "../../etc/passwd"})
    assert trav1.status_code == 400
    trav2 = client.post("/api/diagnose", data={"pcap_name": "../traffic/enterprise.pcap"})
    assert trav2.status_code == 400
    trav3 = client.post("/api/diagnose", data={"pcap_name": "..\\traffic\\enterprise.pcap"})
    assert trav3.status_code == 400

    # Oversized upload (>25 MB) rejected with HTTP 413
    too_big = b"x" * (MAX_UPLOAD_BYTES + 1024)
    big = client.post(
        "/api/audit",
        files={"policy": ("huge.rules", io.BytesIO(too_big), "text/plain")},
    )
    assert big.status_code == 413


def test_cors_never_wildcard_with_credentials() -> None:
    resp = client.options(
        "/api/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert resp.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert resp.headers.get("access-control-allow-credentials") != "true"
