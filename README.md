# ShaderGate (`GPT-TSL-GATE-SDK`) — 48-Hour MVP

**Entity:** Guinea Pig Trench LLC (PA Entity #13674084)  
**SKU:** `GPT-TSL-GATE-SDK`  
**Pricing Tiers (integer cents):** `14900`–`49900` cents/month (`$149.00`–`$499.00/mo`) or `149900` cents/year (`$1,499.00/yr`) per commercial seat.

## Structure
- `src/shaders/hardened_pbr_tsl.js` — Three.js WebGPU/TSL PBR node graph with deterministic fallback uniforms.
- `src/validators/opencode_v112_check.mjs` — OpenCode v1.1.2 AST/module validator blocking deprecated WebGPU/GLSL bindings.
- `api/webhooks/stripe-license.mjs` — `POST /api/webhooks/stripe-license` (Stripe HMAC verification, Ed25519 JWT minting, client onboarding checklist).
- `api/verify/shader-preflight.mjs` — `POST /api/verify/shader-preflight` (JWT verification, prompt-interpolated spec check, OpenCode v1.1.2 gate).
- `api/server.mjs` — Zero-dependency HTTP server (`npm start`).
- `tests/negative/invalid_opencode_and_tampered_webhook.test.mjs` — Fail-closed negative-control verification gate (`npm test`).

## Quick Start
```bash
npm test
npm start
```

## Status
- Milestone 4 implemented: Stripe checkout metadata validation, persistent Ed25519 signing keys, replay deduplication, revocation, and the client onboarding checklist.
- `npm test`: 13/13 passing, including negative controls for missing/tampered metadata, tampered webhooks, and deprecated OpenCode bindings.
- This is a local MVP, not production-hardened. Use Stripe test mode until the webhook and keystore path is reviewed.

## Security
- No secrets are committed. `.env`, `*.pem`, `*.key`, `*.p12`, and `*.pfx` are ignored.
- The Stripe webhook requires a valid signature and validates SKU/price metadata before minting a JWT.
- Ed25519 keys come from `SHADERGATE_PRIVATE_KEY_PEM` / `SHADERGATE_PUBLIC_KEY_PEM`, or are generated under `.shadergate/keys/` with `0600` private-key permissions.
- Keep private keys out of CI, artifacts, and public logs. Revocation is part of milestone 4; rotate any key that has ever been exposed.

## License
All rights reserved by Guinea Pig Trench LLC. The commercial SKU and hosted service are licensed separately; contact for terms.
