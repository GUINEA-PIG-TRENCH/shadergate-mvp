import crypto from 'node:crypto';
import {
  validateOpenCodeV112,
  stripJsComments,
} from '../../src/validators/opencode_v112_check.mjs';
import { SKU_ID, TOKEN_ISS } from '../config.mjs';

function base64UrlDecode(segment) {
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((segment.length + 3) % 4);
  return Buffer.from(padded, 'base64');
}

const SERVER_SPEC = Object.freeze({
  targetProfile: 'webgpu-tsl-v1',
  requireDeterministicFallback: true,
});

/**
 * Verifies an Ed25519 entitlement JWT. Requires the EdDSA header, expected
 * issuer, expiry, SKU, and (when a store is supplied) revocation status.
 */
export function verifyEntitlementJwt(token, publicKeyPem) {
  if (typeof token !== 'string') return { valid: false, reason: 'MISSING_TOKEN' };
  const parts = token.split('.');
  if (parts.length !== 3) return { valid: false, reason: 'MALFORMED_JWT' };

  const [headerB64, payloadB64, sigB64] = parts;
  const signingInput = `${headerB64}.${payloadB64}`;

  let header;
  try {
    header = JSON.parse(base64UrlDecode(headerB64).toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_JWT_HEADER' };
  }

  if (header?.alg !== 'EdDSA') return { valid: false, reason: 'UNSUPPORTED_JWT_ALG' };
  if (header?.typ !== 'JWT') return { valid: false, reason: 'INVALID_JWT_TYP' };

  let verified = false;
  try {
    verified = crypto.verify(
      null,
      Buffer.from(signingInput, 'utf8'),
      publicKeyPem,
      base64UrlDecode(sigB64),
    );
  } catch {
    return { valid: false, reason: 'SIGNATURE_CHECK_ERROR' };
  }

  if (!verified) return { valid: false, reason: 'INVALID_JWT_SIGNATURE' };

  let claims;
  try {
    claims = JSON.parse(base64UrlDecode(payloadB64).toString('utf8'));
  } catch {
    return { valid: false, reason: 'INVALID_JWT_PAYLOAD' };
  }

  if (claims?.iss !== TOKEN_ISS) return { valid: false, reason: 'ISSUER_MISMATCH' };

  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.exp !== 'number' || claims.exp <= nowSec) {
    return { valid: false, reason: 'EXPIRED_JWT' };
  }

  if (claims.sku !== SKU_ID) return { valid: false, reason: 'SKU_MISMATCH' };

  return { valid: true, claims };
}

/**
 * Server-side static spec check. Comments are stripped before matching so
 * comment-only payloads cannot satisfy the profile/fallback requirements.
 */
export function runStaticSpecCheck(shaderSource, spec = SERVER_SPEC) {
  const cleaned = stripJsComments(shaderSource);
  const errors = [];

  if (!cleaned.includes(spec.targetProfile)) {
    errors.push(`Shader manifest missing targetProfile: ${spec.targetProfile}`);
  }
  if (spec.requireDeterministicFallback && !cleaned.includes('deterministicFallback: true')) {
    errors.push('Shader must declare deterministicFallback: true');
  }

  return {
    passed: errors.length === 0,
    errors,
  };
}

/**
 * Handles POST /api/verify/shader-preflight.
 * Client `spec` overrides are rejected; the profile is locked server-side.
 */
export function handleShaderPreflight({ authHeader, body, publicKeyPem, store = null }) {
  if (body && typeof body === 'object' && Object.prototype.hasOwnProperty.call(body, 'spec')) {
    return {
      status: 400,
      body: {
        released: false,
        bundleUrl: null,
        error: 'CLIENT_SPEC_NOT_ALLOWED',
      },
    };
  }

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
  const specResult = runStaticSpecCheck(shaderSource, SERVER_SPEC);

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

  const bundleSha256 = crypto.createHash('sha256').update(shaderSource, 'utf8').digest('hex');
  const releaseBaseUrl =
    process.env.SHADERGATE_RELEASE_BASE_URL ??
    (process.env.NODE_ENV === 'production' ? null : 'http://localhost:3000');

  if (!releaseBaseUrl) {
    return {
      status: 503,
      body: {
        released: false,
        bundleUrl: null,
        error: 'RELEASE_BASE_URL_NOT_CONFIGURED',
      },
    };
  }

  const bundleUrl = `${releaseBaseUrl.replace(/\/+$/, '')}/bundles/${SKU_ID}/${bundleSha256}.tar.gz`;

  return {
    status: 200,
    body: {
      released: true,
      sku: SKU_ID,
      customer_id: jwtResult.claims.sub,
      tier: jwtResult.claims.tier ?? null,
      opencodeVersion: opencodeResult.opencodeVersion,
      bundleSha256,
      bundleUrl,
    },
  };
}