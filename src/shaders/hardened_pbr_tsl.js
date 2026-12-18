/**
 * @opencode-module 1.1.2
 * @sku GPT-TSL-GATE-SDK
 * Hardened Three.js WebGPU/TSL PBR material node graph with deterministic uniform fallbacks.
 */

export const SHADER_MANIFEST = Object.freeze({
  opencodeVersion: '1.1.2',
  moduleId: 'hardened_pbr_tsl',
  targetApi: 'webgpu-tsl-v1',
  fallbackUniforms: {
    uBaseColor: [0.82, 0.84, 0.88, 1.0],
    uRoughness: 0.38,
    uMetalness: 0.15,
    uAoIntensity: 1.0,
    uNormalScale: 1.0,
  },
  requiredExports: ['createHardenedPbrMaterial', 'SHADER_MANIFEST'],
});

/**
 * Builds a deterministic TSL PBR material node graph.
 * Accepts optional Three.js TSL primitives (`MeshStandardNodeMaterial`, `uniform`, `vec4`, `float`, `clamp`, `mix`)
 * so the module runs both in browser WebGPU runtimes and headless verification harnesses.
 */
export function createHardenedPbrMaterial(tsl, overrides = {}) {
  if (!tsl || typeof tsl.uniform !== 'function') {
    throw new Error('TSL runtime primitives are required');
  }

  const defaults = SHADER_MANIFEST.fallbackUniforms;
  const baseColor = overrides.uBaseColor ?? defaults.uBaseColor;
  const roughness = Number.isFinite(overrides.uRoughness) ? overrides.uRoughness : defaults.uRoughness;
  const metalness = Number.isFinite(overrides.uMetalness) ? overrides.uMetalness : defaults.uMetalness;
  const aoIntensity = Number.isFinite(overrides.uAoIntensity) ? overrides.uAoIntensity : defaults.uAoIntensity;

  const uColorNode = tsl.uniform(tsl.vec4(...baseColor));
  const uRoughnessNode = tsl.clamp(tsl.uniform(tsl.float(roughness)), 0.04, 1.0);
  const uMetalnessNode = tsl.clamp(tsl.uniform(tsl.float(metalness)), 0.0, 1.0);
  const uAoNode = tsl.clamp(tsl.uniform(tsl.float(aoIntensity)), 0.0, 1.0);

  return {
    type: 'MeshStandardNodeMaterial',
    opencodeVersion: SHADER_MANIFEST.opencodeVersion,
    colorNode: uColorNode,
    roughnessNode: uRoughnessNode,
    metalnessNode: uMetalnessNode,
    aoNode: uAoNode,
    deterministicFallback: true,
  };
}
