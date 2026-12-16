---
name: shadergate-opencode-v112
description: >-
  Validates WebGPU/TSL and raw shader files against OpenCode v1.1.2 rules,
  interprets ShaderGate Stop hook JSON diagnostics, and guides remediation of
  deprecated WebGPU/GLSL bindings and missing manifest exports.
---

# ShaderGate OpenCode v1.1.2 Validation & Remediation

Use this skill when authoring, auditing, or fixing WebGPU/TSL shader modules or raw shader sources (`.wgsl`, `.glsl`, `.vert`, `.frag`, `.comp`, `.tsl`), or when the ShaderGate `Stop` hook blocks a turn with structured JSON diagnostics.

## 1. Run Manual Validation

Invoke the bundled validator CLI from any workspace directory using the resolved path to this plugin's `lib/stop_hook.mjs`:

```bash
node "<plugin_root>/lib/stop_hook.mjs" validate <file1> [file2 ...]
```

- Exit code `0`: all checked files passed (`"status": "passed"`).
- Exit code `1`: one or more files failed (`"status": "blocked"`), with structured diagnostics on `stdout`.
- Exit code `2`: invalid CLI usage.

## 2. Interpret `Stop` Hook Diagnostics

When a shader edit violates OpenCode v1.1.2 rules, the `Stop` hook returns `{"decision": "continue", "reason": "<JSON>"}`. Parse the `reason` string to inspect:

- `gate`: `"shadergate-opencode-v1.1.2"`
- `status`: `"blocked"` or `"error"`
- `checkedCount` / `failedCount` / `truncated`: counts and truncation indicator (capped at 10 files / 10 errors per file)
- `violations[]`: list of `{ file, mode, opencodeVersion, errors }`:
  - `mode: "opencode-v1.1.2"` — full OpenCode TSL module validation
  - `mode: "raw-shader-bindings"` — raw shader deprecated-binding validation (plus version check if `@opencode-module` is declared)

## 3. Remediation Playbook

| Error Pattern | Fix |
|---|---|
| `OpenCode module version mismatch` | Add or update `// @opencode-module 1.1.2` (or JSDoc `* @opencode-module 1.1.2`) near the top of the module. |
| `Missing required OpenCode export: SHADER_MANIFEST` | Export a frozen `SHADER_MANIFEST` object (`export const SHADER_MANIFEST = Object.freeze({ ... })`). |
| `Missing required OpenCode export: createHardenedPbrMaterial` | Export `createHardenedPbrMaterial(tsl, overrides = {})` (`export function` or `export async function`). |
| `Missing deterministic fallbackUniforms definition` | Include a `fallbackUniforms` object in `SHADER_MANIFEST` and apply finite-number fallbacks in `createHardenedPbrMaterial`. |
| `Deprecated WebGPU/GLSL binding detected (legacy_wgsl_stage_attr)` | Replace `@stage(vertex|fragment|compute)` with `@vertex`, `@fragment`, or `@compute`. |
| `Deprecated WebGPU/GLSL binding detected (legacy_glsl_texture2d)` | Replace `texture2D(...)` with WGSL `textureSample(...)` or TSL texture nodes. |
| `Deprecated WebGPU/GLSL binding detected (legacy_glsl_fragcolor)` | Replace `gl_FragColor` with explicit fragment output return structs or TSL color outputs. |
| `Deprecated WebGPU/GLSL binding detected (legacy_glsl_attribute / legacy_glsl_varying)` | Replace `attribute` / `varying` declarations with `@location(n)` struct fields or TSL node bindings. |
| `Deprecated WebGPU/GLSL binding detected (deprecated_binding_marker)` | Remove legacy `deprecated_binding` placeholders after migrating bindings. |
| `FILE_TOO_LARGE` | Split shaders exceeding the 512 KB validation limit into modular shader files. |

## 4. Re-Verify Before Completing

After applying fixes, re-run manual validation on the edited files (or allow the `Stop` hook to re-verify on turn completion). Note that `Stop` enforces a one-continuation loop guard via `continuationActive`, so always verify locally after a blocked turn.
