/**
 * OpenCode v1.1.2 Module Validator
 * Enforces valid WebGPU/TSL module exports, deterministic fallback uniforms,
 * and blocks deprecated WebGPU/GLSL bindings.
 */

export const SUPPORTED_OPENCODE_VERSION = '1.1.2';

const DEPRECATED_BINDING_PATTERNS = [
  { id: 'legacy_wgsl_stage_attr', regex: /@stage\s*\(\s*(vertex|fragment|compute)\s*\)/ },
  { id: 'legacy_glsl_texture2d', regex: /\btexture2D\s*\(/ },
  { id: 'legacy_glsl_fragcolor', regex: /\bgl_FragColor\b/ },
  { id: 'legacy_glsl_attribute', regex: /^\s*attribute\s+/m },
  { id: 'legacy_glsl_varying', regex: /^\s*varying\s+/m },
  { id: 'deprecated_binding_marker', regex: /\bdeprecated_binding\b/i },
];

const REQUIRED_EXPORTS = ['SHADER_MANIFEST', 'createHardenedPbrMaterial'];

/**
 * @param {string} sourceCode
 * @param {{ requireVersion?: string }} [options]
 * @returns {{ valid: boolean, opencodeVersion: string | null, errors: string[] }}
 */
export function validateOpenCodeV112(sourceCode, options = {}) {
  const expectedVersion = options.requireVersion ?? SUPPORTED_OPENCODE_VERSION;
  const errors = [];

  if (typeof sourceCode !== 'string' || sourceCode.trim().length === 0) {
    return {
      valid: false,
      opencodeVersion: null,
      errors: ['Shader source must be a non-empty string'],
    };
  }

  const versionMatch = sourceCode.match(/@opencode-module\s+([0-9]+\.[0-9]+\.[0-9]+)/);
  const detectedVersion = versionMatch ? versionMatch[1] : null;
  if (detectedVersion !== expectedVersion) {
    errors.push(
      `OpenCode module version mismatch: expected ${expectedVersion}, got ${detectedVersion ?? 'none'}`
    );
  }

  for (const pattern of DEPRECATED_BINDING_PATTERNS) {
    if (pattern.regex.test(sourceCode)) {
      errors.push(`Deprecated WebGPU/GLSL binding detected (${pattern.id})`);
    }
  }

  for (const exportName of REQUIRED_EXPORTS) {
    const exportRegex = new RegExp(`\\bexport\\s+(?:const|function|async\\s+function)\\s+${exportName}\\b`);
    if (!exportRegex.test(sourceCode)) {
      errors.push(`Missing required OpenCode export: ${exportName}`);
    }
  }

  if (!sourceCode.includes('fallbackUniforms')) {
    errors.push('Missing deterministic fallbackUniforms definition');
  }

  return {
    valid: errors.length === 0,
    opencodeVersion: detectedVersion,
    errors,
  };
}
