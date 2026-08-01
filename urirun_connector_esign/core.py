"""Provider-gateway electronic signature connector with safe mutation gates."""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import urirun

from . import _urirun_compat

CONNECTOR_ID = "esign"
conn = _urirun_compat.connector(CONNECTOR_ID, scheme="esign", target="provider")
_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,160}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SENSITIVE = re.compile(r"password|secret|token|authorization|credential|private.?key", re.I)
_VAULT_TOKEN_REF = "getv://URIRUN_VAULT_TOKEN"


def _vault_service_token() -> str:
    reference = os.environ.get("URIRUN_VAULT_TOKEN_REF", _VAULT_TOKEN_REF).strip()
    if not reference.startswith(("getv://", "secret://", "{getv:", "{secret:")):
        raise RuntimeError("esign_vault_token_ref_invalid")
    try:
        return urirun.resolve_secret(
            reference,
            secret_allow=os.environ.get("URIRUN_SECRET_ALLOW", _VAULT_TOKEN_REF),
        )
    except KeyError:
        return ""
    except PermissionError as error:
        raise RuntimeError("esign_vault_token_ref_denied") from error


def _base_url(value: str = "") -> str:
    raw = value or os.environ.get("ESIGN_BASE_URL", "")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}):
        raise RuntimeError("esign_https_required")
    if not parsed.netloc or parsed.username or parsed.password:
        raise RuntimeError("esign_base_url_invalid")
    return f"{parsed.scheme}://{parsed.netloc}"


def _request_json(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, body: Any = None) -> tuple[int, Any]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(url, method=method, data=data, headers={
        "accept": "application/json",
        **({"content-type": "application/json"} if data is not None else {}),
        **(headers or {}),
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as error:
        raw = error.read().decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            payload = {"error": "invalid_provider_response"}
        return error.code, payload
    except (urllib.error.URLError, TimeoutError) as error:
        raise RuntimeError("esign_transport_failed") from error


def _vault_lease(entry_id: str, origin: str, field: str, vault_url: str = "") -> str:
    url = (vault_url or os.environ.get("URIRUN_VAULT_URL", "")).rstrip("/")
    service_token = _vault_service_token()
    if not url or not service_token:
        raise RuntimeError("esign_vault_not_configured")
    status, data = _request_json(
        f"{url}/internal/vault/{urllib.parse.quote(entry_id, safe='')}/lease",
        method="POST",
        headers={"authorization": f"Bearer {service_token}"},
        body={"origin": origin, "field": field},
    )
    secret = str(data.get("secret") or "")
    if status != 200 or not secret:
        raise RuntimeError("esign_vault_lease_failed")
    return secret


def _authorized(method: str, path: str, *, base_url: str, body: Any = None, idempotency_key: str = "", runtime_vault_entry_id: str = "esign-runtime", vault_url: str = "") -> tuple[int, Any]:
    if not path.startswith("/v1/") or ".." in path or "?" in path:
        raise RuntimeError("esign_api_path_invalid")
    origin = _base_url(base_url)
    token = _vault_lease(runtime_vault_entry_id, origin, "api_token", vault_url)
    try:
        headers = {"authorization": f"Bearer {token}"}
        if idempotency_key:
            headers["idempotency-key"] = idempotency_key
        return _request_json(f"{origin}{path}", method=method, headers=headers, body=body)
    finally:
        token = ""


def _redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: "[REDACTED]" if _SENSITIVE.search(str(key)) else _redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    return value


def _id(value: str) -> str:
    if not _SAFE_ID.fullmatch(value or ""):
        raise RuntimeError("esign_envelope_id_invalid")
    return urllib.parse.quote(value, safe=".:-")


def _apply_open(apply: bool) -> bool:
    return bool(apply) and os.environ.get("AUTONOMY_MUTATIONS_ENABLED") == "1" and os.environ.get("ESIGN_APPLY") == "1"


@conn.handler("auth/query/status", isolated=True, meta={"label": "Verify e-sign provider gateway authentication"})
def auth_status(base_url: str = "", runtime_vault_entry_id: str = "esign-runtime", vault_url: str = "") -> dict[str, Any]:
    try:
        status, data = _authorized("GET", "/v1/me", base_url=base_url, runtime_vault_entry_id=runtime_vault_entry_id, vault_url=vault_url)
    except RuntimeError as error:
        return urirun.fail(str(error))
    if status != 200:
        return urirun.fail(f"esign_auth_failed:{status}")
    return urirun.ok(authenticated=True, provider_account=str(data.get("account_id") or ""), provider=str(data.get("provider") or "gateway"))


@conn.handler("envelope/command/create", isolated=True, meta={"label": "Create and send an idempotent signature envelope"})
def create_envelope(document_url: str = "", signer_email: str = "", signer_name: str = "", title: str = "", callback_url: str = "", idempotency_key: str = "", apply: bool = False, base_url: str = "", runtime_vault_entry_id: str = "esign-runtime", vault_url: str = "") -> dict[str, Any]:
    document = urllib.parse.urlparse(document_url)
    if document.scheme != "https" or not document.netloc or document.username or document.password:
        return urirun.fail("esign_document_https_url_required")
    if not _EMAIL.fullmatch((signer_email or "").strip()):
        return urirun.fail("esign_signer_email_invalid")
    if callback_url:
        callback = urllib.parse.urlparse(callback_url)
        if callback.scheme != "https" or not callback.netloc:
            return urirun.fail("esign_callback_https_url_required")
    key = idempotency_key or hashlib.sha256(f"{document_url}\0{signer_email}\0{title}".encode()).hexdigest()
    plan = {"document_url": document_url, "signers": [{"email": signer_email, "name": signer_name[:160]}], "title": title[:200], **({"callback_url": callback_url} if callback_url else {})}
    if not apply:
        return urirun.ok(dry_run=True, apply_required=True, idempotency_key=key, signer_count=1, document_origin=f"{document.scheme}://{document.netloc}")
    if not _apply_open(apply):
        return urirun.fail("esign_apply_gate_closed", dry_run=True)
    try:
        status, data = _authorized("POST", "/v1/envelopes", base_url=base_url, body=plan, idempotency_key=key, runtime_vault_entry_id=runtime_vault_entry_id, vault_url=vault_url)
    except RuntimeError as error:
        return urirun.fail(str(error))
    if status not in {200, 201} or not data.get("id"):
        return urirun.fail(f"esign_envelope_create_failed:{status}")
    return urirun.ok(envelope_id=str(data["id"]), status=str(data.get("status") or "created"), idempotency_key=key, signer_count=1, dry_run=False)


@conn.handler("envelope/query/status", isolated=True, meta={"label": "Query signature envelope status"})
def envelope_status(envelope_id: str = "", base_url: str = "", runtime_vault_entry_id: str = "esign-runtime", vault_url: str = "") -> dict[str, Any]:
    try:
        status, data = _authorized("GET", f"/v1/envelopes/{_id(envelope_id)}", base_url=base_url, runtime_vault_entry_id=runtime_vault_entry_id, vault_url=vault_url)
    except RuntimeError as error:
        return urirun.fail(str(error))
    if status != 200:
        return urirun.fail(f"esign_envelope_status_failed:{status}")
    return urirun.ok(envelope_id=envelope_id, status=str(data.get("status") or "unknown"), completed_at=data.get("completed_at"), declined=bool(data.get("declined", False)))


@conn.handler("envelope/command/cancel", isolated=True, meta={"label": "Cancel a signature envelope"})
def cancel_envelope(envelope_id: str = "", reason: str = "", apply: bool = False, base_url: str = "", runtime_vault_entry_id: str = "esign-runtime", vault_url: str = "") -> dict[str, Any]:
    try:
        safe_id = _id(envelope_id)
    except RuntimeError as error:
        return urirun.fail(str(error))
    if not apply:
        return urirun.ok(envelope_id=envelope_id, dry_run=True, canceled=False)
    if not _apply_open(apply):
        return urirun.fail("esign_apply_gate_closed", dry_run=True)
    try:
        status, data = _authorized("POST", f"/v1/envelopes/{safe_id}/cancel", base_url=base_url, body={"reason": reason[:500]}, runtime_vault_entry_id=runtime_vault_entry_id, vault_url=vault_url)
    except RuntimeError as error:
        return urirun.fail(str(error))
    if status not in {200, 202, 204}:
        return urirun.fail(f"esign_envelope_cancel_failed:{status}")
    return urirun.ok(envelope_id=envelope_id, canceled=True, status=str(data.get("status") or "canceled"), dry_run=False)


@conn.handler("envelope/query/evidence", isolated=True, meta={"label": "Collect redacted provider evidence for an envelope"})
def envelope_evidence(envelope_id: str = "", base_url: str = "", runtime_vault_entry_id: str = "esign-runtime", vault_url: str = "") -> dict[str, Any]:
    try:
        status, data = _authorized("GET", f"/v1/envelopes/{_id(envelope_id)}/evidence", base_url=base_url, runtime_vault_entry_id=runtime_vault_entry_id, vault_url=vault_url)
    except RuntimeError as error:
        return urirun.fail(str(error))
    if status != 200:
        return urirun.fail(f"esign_envelope_evidence_failed:{status}")
    safe = _redact(data)
    digest = hashlib.sha256(json.dumps(safe, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return urirun.ok(envelope_id=envelope_id, evidence=safe, evidence_sha256=digest)


@conn.handler("esign://provider/doctor/query/report", isolated=True, meta={"label": "E-sign connector readiness report"})
def doctor() -> dict[str, Any]:
    return urirun.ok(connector=CONNECTOR_ID, version="0.1.0", status="ready", mutations_gated=True)


def urirun_bindings() -> dict[str, Any]:
    return conn.bindings()


def connector_manifest() -> dict[str, Any]:
    return conn.manifest(_urirun_compat.load_manifest(__package__))


def main(argv: list[str] | None = None) -> int:
    return conn.cli(argv, manifest_prose=_urirun_compat.load_manifest(__package__))
