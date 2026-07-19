# urirun-connector-esign

Provider-neutral electronic-signature connector for Subactor/urirun. It targets
an HTTPS gateway exposing `/v1/me` and `/v1/envelopes` so a concrete provider
adapter can stay behind that gateway without leaking provider semantics into
company workflows.

Routes cover authentication, dry-run/create, status, cancellation and evidence.
Mutations require `apply=true`, `AUTONOMY_MUTATIONS_ENABLED=1` and
`ESIGN_APPLY=1`. The API token is leased from vault entry `esign-runtime`
(`api_token`, origin equal to `ESIGN_BASE_URL`). Document and callback URLs must
use HTTPS; create requests are idempotent.

This connector transports an already approved document. It does not decide
whether a signature is legally sufficient in a jurisdiction and does not create
authority; those decisions belong to legal policy and AQL.

```bash
python -m pytest -q
```
