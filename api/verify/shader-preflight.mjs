import crypto from 'node:crypto';
import { validateOpenCodeV112 } from '../../src/validators/opencode_v112_check.mjs';
import { SKU_ID } from '../webhooks/stripe-license.mjs';

function base64UrlDecode(segment) {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((segment.length + 3) % 4);
  return Buffer.from(padded, 'base64');
}

/**
 * Verifies an Ed25519 entitlement JWT.
 */
export function verifyEntitlementJwt(token, publicKeyPem) {
  if (typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_JWT' };

  const [headerB64, payloadB64, sigB64] = parts;
  const signingInput = `${headerB64}.${payloadB64}`;

  let verified = false;
  try {
    verified = crypto.verify(
      null,
      Buffer.from(signingInput, 'utf8'),
      publicKeyPem,
      base64UrlDecode(sigB64)
    );
  } catch {
    return { valid: false, reason: 'SIGNATURE_CHECK_ERROR' };
  }

  if (!verified) {
    return { valid: false, reason: 'INVALID_JWT_SIGNATURE' };
  }

  let claims;
  try {
    claims = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_JWT_PAYLOAD' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp <= nowSec) {
    return { valid: false, reason: 'EXPIRED_JWT' };
  }

  if (claims.sku !== SKU_ID) {
    return { valid: false, reason: 'SKU_MISMATCH' };
  }

  return { valid: true, claims };
}

/**
 * Prompt-interpolated spec check: ensures the target profile and required constraints
 * are explicitly satisfied before releasing a signed shader bundle.
 */
export function runPromptInterpolatedSpecCheck(shaderSource, spec = {}) {
  const requiredProfile = spec.targetProfile ?? 'webgpu-tsl';
  const errors = [];

  if (!shaderSource.includes(requiredProfile)) {
    errors.push(`Shader manifest missing targetProfile: ${requiredProfile}`);
  }
  if (spec.requireDeterministicFallback !== false && !shaderSource.includes('deterministicFallback: true')) {
    errors.push('Shader must declare deterministicFallback: true');
  }

  return {
    passed: errors.length === 0,
    errors,
  };
}

/**
 * Handles POST /api/verify/shader-preflight
 */
export function handleShaderPreflight({ authHeader, body, publicKeyPem, store = null }) {
  const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
  const jwtResult = verifyEntitlementJwt(token, publicKeyPem);

  if (!jwtResult.valid) {
    return {
      status: 401,
      body: {
        released: false,
        bundleUrl: null,
        error: jwtResult.reason,
      },
    };
  }

  if (store && store.isRevoked(jwtResult.claims.sub)) {
    return {
      status: 403,
      body: {
        released: false,
        bundleUrl: null,
        error: 'ENTITLEMENT_REVOKED',
      },
    };
  }

  const shaderSource = body?.shaderSource ?? '';
  const opencodeResult = validateOpenCodeV112(shaderSource);
  const specResult = runPromptInterpolatedSpecCheck(shaderSource, body?.spec);

  if (!opencodeResult.valid || !specResult.passed) {
    return {
      status: 422,
      body: {
        released: false,
        bundleUrl: null,
        error: 'PREFLIGHT_VALIDATION_FAILED',
        opencodeErrors: opencodeResult.errors,
        specErrors: specResult.errors,
      },
    };
  }

  const bundleDigest = crypto.createHash('sha256').update(shaderSource, 'utf8').digest('hex').slice(0, 16);

  return {
    status: 200,
    body: {
      released: true,
      sku: SKU_ID,
      customer_id: jwtResult.claims.sub,
      opencodeVersion: opencodeResult.opencodeVersion,
      bundleUrl: `https://releases.guineapigtrench.local/bundles/${SKU_ID}/${bundleDigest}.tar.gz`,
    },
  };
}
