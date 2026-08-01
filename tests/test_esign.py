import json

import urirun

from urirun_connector_esign import (
    auth_status, cancel_envelope, connector_manifest, create_envelope,
    envelope_evidence, envelope_status, urirun_bindings,
)
import urirun_connector_esign.core as core


ROUTES={
    "esign://provider/auth/query/status","esign://provider/envelope/command/create",
    "esign://provider/envelope/query/status","esign://provider/envelope/command/cancel",
    "esign://provider/envelope/query/evidence","esign://provider/doctor/query/report",
}


def test_bindings_and_manifest_cover_routes():
    document=urirun_bindings()
    assert set(document["bindings"])==ROUTES
    registry=urirun.compile_registry(json.loads(json.dumps(document)))
    assert ROUTES <= {route["uri"] for route in urirun.list_routes(registry)}
    assert set(connector_manifest()["routes"])==ROUTES


def test_create_defaults_to_dry_run_without_leasing_credentials(monkeypatch):
    monkeypatch.setattr(core,"_vault_lease",lambda *args: (_ for _ in ()).throw(AssertionError("must not lease")))
    result=create_envelope(document_url="https://documents.example.test/1.pdf",signer_email="candidate@example.test")
    assert result["ok"] and result["dry_run"] and result["signer_count"]==1
    assert "candidate@example.test" not in json.dumps(result)


def test_create_requires_both_mutation_gates(monkeypatch):
    monkeypatch.delenv("AUTONOMY_MUTATIONS_ENABLED",raising=False)
    monkeypatch.delenv("ESIGN_APPLY",raising=False)
    result=create_envelope(document_url="https://documents.example.test/1.pdf",signer_email="candidate@example.test",apply=True)
    assert not result["ok"] and result["error"]=="esign_apply_gate_closed"


def test_vault_service_token_resolves_only_a_reference(monkeypatch):
    monkeypatch.setenv("URIRUN_VAULT_TOKEN", "vault-service-token")
    monkeypatch.setenv("URIRUN_VAULT_TOKEN_REF", "getv://URIRUN_VAULT_TOKEN")
    assert core._vault_service_token() == "vault-service-token"
    monkeypatch.setenv("URIRUN_VAULT_TOKEN_REF", "literal-token")
    try:
        core._vault_service_token()
    except RuntimeError as error:
        assert str(error) == "esign_vault_token_ref_invalid"
    else:
        raise AssertionError("literal token reference must be rejected")


def test_live_operations_are_structured_idempotent_and_redacted(monkeypatch):
    calls=[]
    def fake(method,path,**kwargs):
        calls.append((method,path,kwargs))
        if path=="/v1/me": return 200,{"account_id":"acct","provider":"test"}
        if path=="/v1/envelopes": return 201,{"id":"env-1","status":"sent"}
        if path.endswith("/evidence"): return 200,{"certificate":"ok","api_token":"never"}
        if path.endswith("/cancel"): return 202,{"status":"canceled"}
        return 200,{"status":"signed","completed_at":"2026-07-19T12:00:00Z"}
    monkeypatch.setattr(core,"_authorized",fake)
    monkeypatch.setenv("AUTONOMY_MUTATIONS_ENABLED","1")
    monkeypatch.setenv("ESIGN_APPLY","1")
    assert auth_status()["authenticated"]
    created=create_envelope(document_url="https://documents.example.test/1.pdf",signer_email="candidate@example.test",idempotency_key="run-1",apply=True)
    assert created["envelope_id"]=="env-1" and calls[1][2]["idempotency_key"]=="run-1"
    assert envelope_status("env-1")["status"]=="signed"
    evidence=envelope_evidence("env-1")
    assert evidence["evidence"]["api_token"]=="[REDACTED]" and len(evidence["evidence_sha256"])==64
    assert cancel_envelope("env-1",apply=True)["canceled"]


def test_rejects_non_https_document_and_unsafe_ids():
    assert not create_envelope(document_url="http://documents.example.test/1.pdf",signer_email="candidate@example.test")["ok"]
    assert not envelope_status("../other")["ok"]
