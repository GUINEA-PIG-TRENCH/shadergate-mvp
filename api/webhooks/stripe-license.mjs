import crypto from 'node:crypto';

export const SKU_ID = 'GPT-TSL-GATE-SDK';
export const MIN_MONTHLY_CENTS = 14900;
export const MAX_MONTHLY_CENTS = 49900;
export const ANNUAL_SEAT_CENTS = 149900;

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

/**
 * Verifies Stripe-style `t=<unix_ts>,v1=<hex_hmac>` signature using constant-time comparison.
 */
export function verifyStripeSignature(rawBody, signatureHeader, webhookSecret) {
  if (!rawBody || !signatureHeader || !webhookSecret) {
    return false;
  }

  const parts = Object.fromEntries(
    signatureHeader.split(',').map((kv) => {
      const [k, v] = kv.trim().split('=');
      return [k, v];
    })
  );

  if (!parts.t || !parts.v1) {
    return false;
  }

  const signedPayload = `${parts.t}.${rawBody}`;
  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(signedPayload, 'utf8')
    .digest('hex');

  const actualBuf = Buffer.from(parts.v1, 'utf8');
  const expectedBuf = Buffer.from(expectedHex, 'utf8');

  if (actualBuf.length !== expectedBuf.length) {
    return false;
  }

  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

/**
 * Mints an Ed25519-signed entitlement JWT.
 */
export function mintEntitlementJwt(claims, privateKeyPem) {
  const header = base64UrlEncode(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' }));
  const payload = base64UrlEncode(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privateKeyPem);
  return `${signingInput}.${base64UrlEncode(signature)}`;
}

/**
 * Validates integer-cents pricing for GPT-TSL-GATE-SDK.
 */
export function isValidSkuAmountCents(amountCents, billingInterval) {
  if (!Number.isInteger(amountCents)) return false;
  if (billingInterval === 'year') {
    return amountCents === ANNUAL_SEAT_CENTS;
  }
  if (billingInterval === 'month') {
    return amountCents >= MIN_MONTHLY_CENTS && amountCents <= MAX_MONTHLY_CENTS;
  }
  return false;
}

/**
 * Handles POST /api/webhooks/stripe-license
 */
export function handleStripeLicenseWebhook({ rawBody, signatureHeader, webhookSecret, privateKeyPem, store = null }) {
  if (!verifyStripeSignature(rawBody, signatureHeader, webhookSecret)) {
    return {
      status: 401,
      body: {
        error: 'INVALID_WEBHOOK_SIGNATURE',
        mintedJwt: null,
        onboardingChecklist: null,
      },
    };
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return {
      status: 400,
      body: {
        error: 'MALFORMED_WEBHOOK_JSON',
        mintedJwt: null,
        onboardingChecklist: null,
      },
    };
  }

  if (store && event?.id && store.hasProcessedEvent(event.id)) {
    return {
      status: 200,
      body: {
        ok: true,
        duplicate: true,
        event_id: event.id,
        mintedJwt: null,
        onboardingChecklist: null,
      },
    };
  }

  const data = event?.data?.object ?? {};

  if (event?.type === 'customer.subscription.deleted') {
    const customerId = data.customer_id ?? data.customer ?? null;
    if (!customerId) {
      return {
        status: 422,
        body: {
          error: 'MISSING_CUSTOMER_ID',
          mintedJwt: null,
          onboardingChecklist: null,
        },
      };
    }
    if (store) {
      store.revokeEntitlement(customerId, 'customer.subscription.deleted');
      if (event?.id) store.markEventProcessed(event.id, event.type);
    }
    return {
      status: 200,
      body: {
        ok: true,
        revoked: true,
        customer_id: customerId,
        mintedJwt: null,
        onboardingChecklist: null,
      },
    };
  }

  const metadata = data.metadata ?? {};
  const amountCentsRaw = metadata.amount_cents;
  const amountCents =
    typeof amountCentsRaw === 'string' && /^\d+$/.test(amountCentsRaw)
      ? Number(amountCentsRaw)
      : Number.NaN;
  const billingInterval = metadata.billing_interval;

  if (
    metadata.sku !== SKU_ID ||
    !Number.isSafeInteger(amountCents) ||
    !isValidSkuAmountCents(amountCents, billingInterval)
  ) {
    return {
      status: 422,
      body: {
        error: 'INVALID_SKU_OR_PRICING_TIER',
        mintedJwt: null,
        onboardingChecklist: null,
      },
    };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const ttlSec = billingInterval === 'year' ? 365 * 86400 : 30 * 86400;

  const claims = {
    iss: 'guinea-pig-trench-llc:pa-13674084',
    sub: data.customer ?? data.customer_id ?? 'cus_unknown',
    sku: SKU_ID,
    amount_cents: amountCents,
    opencode_version: '1.1.2',
    iat: nowSec,
    exp: nowSec + ttlSec,
  };

  const mintedJwt = mintEntitlementJwt(claims, privateKeyPem);
  if (store) {
    store.activateEntitlement(claims.sub, {
      sku: SKU_ID,
      amount_cents: amountCents,
      billing_interval: billingInterval,
      exp: claims.exp,
    });
    if (event?.id) store.markEventProcessed(event.id, event.type ?? 'checkout.session.completed');
  }

  const onboardingChecklist = {
    customer_id: claims.sub,
    sku: SKU_ID,
    steps: [
      { id: 'verify_ed25519_public_key', status: 'pending' },
      { id: 'run_opencode_v112_preflight', status: 'pending' },
      { id: 'bind_deterministic_fallback_uniforms', status: 'pending' },
    ],
  };

  return {
    status: 200,
    body: {
      ok: true,
      mintedJwt,
      onboardingChecklist,
    },
  };
}
