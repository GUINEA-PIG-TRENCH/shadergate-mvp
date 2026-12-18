/**
 * Static lexical preflight for OpenCode v1.1.2 shader modules.
 *
 * This is deliberately NOT an AST parser. It strips comments and checks the
 * remaining source for the module version, required exports, fallback
 * uniforms, and deprecated bindings. It is a fast static gate, not a proof
 * of runtime semantics.
 */

export function stripJsComments(source) {
  if (typeof source !== 'string') return '';
  let out = '';
  let i = 0;
  let quote = null;

  while (i < source.length) {
    const ch = source[i];
    const next = source[i + 1];

    if (quote) {
      out += ch;
      if (ch === '\\') {
        if (i + 1 < source.length) {
          out += source[i + 1];
          i += 2;
          continue;
        }
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      i += 1;
      continue;
    }

    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      i += 2;
      while (i < source.length && source[i] !== '\n') i += 1;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < source.length && !(source[i] === '*' && source[i + 1] === '/')) i += 1;
      i = Math.min(source.length, i + 2);
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

export const SUPPORTED_OPENCODE_VERSION = '1.1.2';

const WGSL_VERSION_CONST = /const\s+OPENCODE_VERSION\s*:\s*u32\s*=\s*(\d+)\s*u?\s*;/;

function wgslNumberToVersion(value) {
  const major = Math.floor(value / 10000);
  const rest = value % 10000;
  const minor = Math.floor(rest / 100);
  const patch = rest % 100;
  return `${major}.${minor}.${patch}`;
}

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
 * @param {{ requireVersion?: string, kind?: 'js' | 'wgsl' }} [options]
 * @returns {{ valid: boolean, opencodeVersion: string | null, errors: string[] }}
 *
 * kind 'js' (default) expects opencodeVersion = "1.1.2" plus JS exports and
 * fallbackUniforms. kind 'wgsl' expects the WGSL constant
 * `const OPENCODE_VERSION: u32 = 10102u;` and skips JS-only export checks.
 */
export function validateOpenCodeV112(sourceCode, options = {}) {
  const expectedVersion = options.requireVersion ?? SUPPORTED_OPENCODE_VERSION;
  const kind = options.kind ?? 'js';
  const errors = [];

  if (typeof sourceCode !== 'string' || sourceCode.trim().length === 0) {
    return {
      valid: false,
      opencodeVersion: null,
      errors: ['Shader source must be a non-empty string'],
    };
  }

  const cleaned = stripJsComments(sourceCode);

  let detectedVersion = null;
  if (kind === 'wgsl') {
    const versionMatch = cleaned.match(WGSL_VERSION_CONST);
    if (versionMatch) detectedVersion = wgslNumberToVersion(Number(versionMatch[1]));
  } else {
    const versionMatch = cleaned.match(/opencodeVersion\s*[:=]\s*['"]([0-9]+\.[0-9]+\.[0-9]+)['"]/);
    detectedVersion = versionMatch ? versionMatch[1] : null;
  }
  if (detectedVersion !== expectedVersion) {
    errors.push(
      `OpenCode module version mismatch: expected ${expectedVersion}, got ${detectedVersion ?? 'none'}`,
    );
  }

  for (const pattern of DEPRECATED_BINDING_PATTERNS) {
    if (pattern.regex.test(cleaned)) {
      errors.push(`Deprecated WebGPU/GLSL binding detected (${pattern.id})`);
    }
  }

  if (kind !== 'wgsl') {
    for (const exportName of REQUIRED_EXPORTS) {
      const exportRegex = new RegExp(`\\bexport\\s+(?:const|function|async\\s+function)\\s+${exportName}\\b`);
      if (!exportRegex.test(cleaned)) {
        errors.push(`Missing required OpenCode export: ${exportName}`);
      }
    }

    if (!cleaned.includes('fallbackUniforms')) {
      errors.push('Missing deterministic fallbackUniforms definition');
    }
  }

  return {
    valid: errors.length === 0,
    opencodeVersion: detectedVersion,
    errors,
  };
}