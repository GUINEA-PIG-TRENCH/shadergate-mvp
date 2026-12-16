# ShaderGate OpenCode v1.1.2 Authoring Rules

When creating or modifying WebGPU/TSL shader modules or raw shader files, enforce these client-side invariants:

1. **OpenCode Module Header:** Every OpenCode TSL shader module (`.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.tsl` under `shaders/` or declaring `@opencode-module`) must include the exact header directive `@opencode-module 1.1.2`.
2. **Required Exports:** Every OpenCode TSL shader module must export both `SHADER_MANIFEST` (`export const` or `export function`) and `createHardenedPbrMaterial` (`export function` or `export async function`).
3. **Deterministic Fallback Uniforms:** Define `fallbackUniforms` inside every OpenCode TSL shader module so materials render deterministically even when caller overrides are omitted or non-finite.
4. **Banned Legacy WebGPU/GLSL Bindings:** Never emit deprecated bindings in TSL modules or raw shader files (`.wgsl`, `.glsl`, `.vert`, `.frag`, `.comp`):
   - `@stage(vertex|fragment|compute)` (use `@vertex`, `@fragment`, `@compute`)
   - `texture2D(...)` (use modern WGSL `textureSample` or WebGPU/TSL texture nodes)
   - `gl_FragColor` (use explicit fragment output structs or TSL node outputs)
   - Top-level `attribute` or `varying` qualifiers (use WGSL `@location` structs or TSL node inputs)
   - Any `deprecated_binding` marker
5. **Client/Server Isolation:** Keep client shader bundles self-contained with zero network calls and zero references to server billing, webhook handlers, or signing credentials.
6. **Fail-Closed Turn Gate:** When the ShaderGate `Stop` hook blocks turn completion with structured JSON diagnostics, resolve every listed violation before ending the turn.
