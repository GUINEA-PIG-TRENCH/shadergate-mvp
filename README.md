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
