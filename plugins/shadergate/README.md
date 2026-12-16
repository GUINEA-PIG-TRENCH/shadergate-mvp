# ShaderGate (OpenCode v1.1.2) Plugin

Client-side WebGPU/TSL and raw shader verification bundle for Google Antigravity (`GPT-TSL-GATE-SDK`).

## Included Components

- `plugin.json` — Antigravity plugin manifest.
- `hooks.json` — Deterministic lifecycle hooks (`PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`) enforcing OpenCode v1.1.2 checks only on shader/TSL files modified during the active turn.
- `rules/AGENTS.md` — Always-on shader authoring rules active while the plugin is enabled.
- `skills/shadergate-opencode-v112/SKILL.md` — Progressive-disclosure validation and remediation playbook.
- `lib/opencode_v112_check.mjs` — Zero-dependency client-side OpenCode v1.1.2 validator.
- `lib/stop_hook.mjs` — Fail-closed lifecycle hook runner and manual CLI validator.

## Client-Only Packaging Boundary

This distributable bundle contains strictly client-side validation logic, rules, skill instructions, and lifecycle hooks. Server billing, webhook handlers, entitlement token minting, and signing credentials are intentionally excluded.

## Manual Validation

Validate one or more shader files directly from any working directory:

```bash
node "<path-to-plugin>/lib/stop_hook.mjs" validate src/shaders/hardened_pbr_tsl.js
```

Exit code `0` indicates all checked files passed; exit code `1` indicates one or more violations were detected.
