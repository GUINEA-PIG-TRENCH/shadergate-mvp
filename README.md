# ShaderGate (`GPT-TSL-GATE-SDK`) — 48-Hour MVP

**Entity:** Guinea Pig Trench LLC (PA Entity #13674084)  
**SKU:** `GPT-TSL-GATE-SDK`  
**Pricing (server-defined tiers):** `standard_monthly` ($149.00/month), `maximum_monthly` ($499.00/month), or `annual_seat` ($1,499.00/year) per commercial seat. Clients choose a tier; amounts and redirect URLs are derived server-side from fixed Stripe Price IDs. Client-supplied `amount_cents`, `unit_amount`, `success_url`, and `cancel_url` return `400`.

## Structure

- `src/shaders/hardened_pbr_tsl.js` — Three.js WebGPU/TSL PBR node graph with deterministic fallback uniforms; manifest target profile `webgpu-tsl-v1`.
- `src/validators/opencode_v112_check.mjs` — **static lexical preflight** for OpenCode v1.1.2 (comments stripped; not an AST parser).
- `api/webhooks/stripe-license.mjs` — `POST /api/webhooks/stripe-license`: multi-v1 Stripe signature, 300s timestamp tolerance, event allowlist, Price-ID-derived entitlements, Ed25519 JWT minting, revocation on `customer.subscription.deleted` and `charge.refunded`.
- `api/verify/shader-preflight.mjs` — `POST /api/verify/shader-preflight`: JWT `alg`/`iss`/exp/SKU/revocation checks, server-side static spec (client `spec` rejected with 400), static lexical validator, full 64-hex SHA-256 bundle digest, and `SHADERGATE_RELEASE_BASE_URL`.
- `api/checkout/create-session.mjs` — `POST /api/checkout`: tier -> fixed Stripe Price ID via env, server-built success/cancel URLs from `SHADERGATE_APP_ORIGIN`.
- `api/keystore.mjs` — Ed25519 key loading with partial-config/mismatch fail-closed and derived-public verification.
- `api/server.mjs` — fail-closed webhook secret/state, 1 MiB body limit (413), `/healthz` persistence mode.
- `tests/security_closure.test.mjs` — negative-control suite for the closures below.

## Quick Start

```bash
# Local tests (test-only price defaults require the explicit test-secrets switch)
npm test

# Local server (PowerShell; test mode only)
$env:SHADERGATE_ALLOW_TEST_SECRETS = "1"
$env:STRIPE_WEBHOOK_SECRET = "whsec_dev"
$env:SHADERGATE_STATE_PATH = ".shadergate/state.json"
$env:SHADERGATE_APP_ORIGIN = "http://127.0.0.1:3000"
$env:SHADERGATE_RELEASE_BASE_URL = "http://127.0.0.1:3000"
npm start
```

Production must set `STRIPE_SECRET_KEY` (for webhook Price-ID resolution when the event does not embed line items), `STRIPE_WEBHOOK_SECRET`, `SHADERGATE_STATE_PATH`, `SHADERGATE_APP_ORIGIN`, `SHADERGATE_RELEASE_BASE_URL`, and the three Price ID variables (`SHADERGATE_PRICE_ID_STANDARD_MONTHLY`, `..._MAXIMUM_MONTHLY`, `SHADERGATE_PRICE_ID_ANNUAL_SEAT`). Do not set `SHADERGATE_ALLOW_TEST_SECRETS` in production.

## Security Closure

- **Fail closed:** missing `STRIPE_WEBHOOK_SECRET` throws at startup unless `SHADERGATE_ALLOW_TEST_SECRETS=*** production without `SHADERGATE_STATE_PATH` throws; partial keystore config or a private/public mismatch throws; unknown price IDs fail closed; client `spec`, `amount_cents`, `unit_amount`, `success_url`, and `cancel_url` return 400.
- **Webhook:** accepts any matching `v1` signature, enforces a 300-second timestamp window, requires a non-empty `event.id`, mints only on `checkout.session.completed`, revokes on `customer.subscription.deleted` and `charge.refunded`, and returns 200 ignored for other signed event types without minting.
- **Preflight:** requires JWT header `alg: EdDSA`, `typ: JWT`, expected `iss`, `exp`, SKU, and revocation; strips comments before lexical checks; locks the profile to `webgpu-tsl-v1` with `requireDeterministicFallback: true`; emits a full 64-hex SHA-256 digest; uses `SHADERGATE_RELEASE_BASE_URL` and fails closed in production if unset.
- **Body limit:** 1 MiB max; overflow returns 413.
- **Persistence:** `/healthz` reports `statePersistence` as `persisted` or `in-memory` without exposing the state path.

## Status

- Security and payment closure implemented. `npm test`: **21/21 passing**, including comment-only preflight, client `spec`/amount/redirect rejection, multi-v1/stale timestamp/non-allowlisted event/revocation controls, 1 MiB 413, partial keystore/mismatch failures, JWT alg/iss rejection, and missing-webhook-secret fail-closed.
- This is a local MVP. Production still requires secret management, persistent state backups, monitoring, and a separate deployment review.

## License

All rights reserved by Guinea Pig Trench LLC. The commercial SKU and hosted service are licensed separately; contact for terms.