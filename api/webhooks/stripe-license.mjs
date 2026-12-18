import crypto from 'node:crypto';
import { planForPriceId } from '../pricing.mjs';
import { SKU_ID, TOKEN_ISS } from '../config.mjs';

export { SKU_ID, TOKEN_ISS };

const MAX_SKEW_SEC = 300;

function base64UrlEncode(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, 'utf8');
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

/**
 * Parses a Stripe-Signature header into one timestamp and all v1 signatures.
 * Stripe may send multiple v1 values during secret rotation.
 */
export function parseStripeSignatureHeader(signatureHeader) {
  if (typeof signatureHeader !== 'string') return null;
  const parts = signatureHeader
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean)
    .map((kv) => {
      const idx = kv.indexOf('=');
      if (idx <= 0) return null;
      return [kv.slice(0, idx), kv.slice(idx + 1)];
    })
    .filter(Boolean);

  const timestamps = parts.filter(([key]) => key === 't').map(([, value]) => value);
  const signatures = parts.filter(([key]) => key === 'v1').map(([, value]) => value);

  if (timestamps.length !== 1 || signatures.length === 0) return null;
  const timestamp = Number(timestamps[0]);
  if (!Number.isSafeInteger(timestamp)) return null;
  if (signatures.some((sig) => sig.length === 0)) return null;

  return { t: timestamp, signatures };
}

export function verifyStripeSignatureDetail(rawBody, signatureHeader, webhookSecret) {
  const parsed = parseStripeSignatureHeader(signatureHeader);
  if (!parsed) return { valid: false, reason: 'MALFORMED_SIGNATURE_HEADER' };
  if (!rawBody || !webhookSecret) return { valid: false, reason: 'MISSING_WEBHOOK_SECRET' };

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - parsed.t) > MAX_SKEW_SEC) {
    return { valid: false, reason: 'STAMP_OUT_OF_TOLERANCE' };
  }

  const expectedHex = crypto
    .createHmac('sha256', webhookSecret)
    .update(`${parsed.t}.${rawBody}`, 'utf8')
    .digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'utf8');

  for (const signature of parsed.signatures) {
    const actualBuf = Buffer.from(signature, 'utf8');
    if (actualBuf.length !== expectedBuf.length) continue;
    if (crypto.timingSafeEqual(actualBuf, expectedBuf)) return { valid: true };
  }

  return { valid: false, reason: 'INVALID_WEBHOOK_SIGNATURE' };
}

export function verifyStripeSignature(rawBody, signatureHeader, webhookSecret) {
  return verifyStripeSignatureDetail(rawBody, signatureHeader, webhookSecret).valid;
}

export function mintEntitlementJwt(claims, privateKeyPem) {
  const header = base64UrlEncode(JSON.stringify({ alg: 'EdDSA', typ: 'JWT' }));
  const payload = base64UrlEncode(JSON.stringify(claims));
  const signingInput = `${header}.${payload}`;
  const signature = crypto.sign(null, Buffer.from(signingInput, 'utf8'), privateKeyPem);
  return `${signingInput}.${base64UrlEncode(signature)}`;
}

function assertPlanMetadata(data, plan) {
  const meta = data?.metadata ?? {};
  if (meta.tier && meta.tier !== plan.tier_id) return false;
  if (meta.billing_interval && meta.billing_interval !== plan.interval) return false;
  if (meta.price_id && meta.price_id !== plan.price_id) return false;
  if (meta.amount_cents != null && String(Number(meta.amount_cents)) !== String(plan.amount_cents)) {
    return false;
  }
  return true;
}

async function resolvePlan(data, { priceMap, stripeSecretKey, fetchImpl, allowTestSecrets }) {
  const embeddedPriceId = data?.line_items?.data?.[0]?.price?.id;
  if (embeddedPriceId) {
    const plan = planForPriceId(embeddedPriceId, priceMap);
    if (!plan) return { error: 'UNKNOWN_PRICE_ID' };
    if (!assertPlanMetadata(data, plan)) return { error: 'METADATA_PRICE_MISMATCH' };
    return { plan };
  }

  if (stripeSecretKey && fetchImpl && data?.id) {
    try {
      const url = `https://api.stripe.com/v1/checkout/sessions/${encodeURIComponent(data.id)}?expand=line_items`;
      const resp = await fetchImpl(url, {
        headers: { Authorization: `Bearer ${stripeSecretKey}` },
      });
      if (resp.ok) {
        const session = await resp.json();
        const priceId = session?.line_items?.data?.[0]?.price?.id;
        const plan = priceId ? planForPriceId(priceId, priceMap) : null;
        if (!plan) return { error: 'UNKNOWN_PRICE_ID' };
        if (!assertPlanMetadata(session, plan)) return { error: 'METADATA_PRICE_MISMATCH' };
        return { plan };
      }
    } catch {
      // Fall through to test-only metadata handling.
    }
  }

  if (allowTestSecrets) {
    const metaPriceId = data?.metadata?.price_id;
    const plan = metaPriceId ? planForPriceId(metaPriceId, priceMap) : null;
    if (plan) {
      if (!assertPlanMetadata(data, plan)) return { error: 'METADATA_PRICE_MISMATCH' };
      return { plan };
    }
    if (metaPriceId) return { error: 'UNKNOWN_PRICE_ID' };
  }

  return { error: 'MISSING_PRICE_ID' };
}

function customerIdFrom(data) {
  const customer = data?.customer;
  if (typeof customer === 'string') return customer;
  if (customer && typeof customer === 'object' && customer.id) return customer.id;
  return data?.customer_id ?? null;
}

/**
 * Handles POST /api/webhooks/stripe-license.
 * Mints only on checkout.session.completed; revokes on subscription deletion/refund.
 */
export async function handleStripeLicenseWebhook({
  rawBody,
  signatureHeader,
  webhookSecret,
  privateKeyPem,
  store = null,
  priceMap,
  stripeSecretKey = '',
  fetchImpl = globalThis.fetch,
  allowTestSecrets = process.env.SHADERGATE_ALLOW_TEST_SECRETS === '1',
}) {
  const signature = verifyStripeSignatureDetail(rawBody, signatureHeader, webhookSecret);
  if (!signature.valid) {
    return {
      status: 401,
      body: { error: signature.reason, mintedJwt: null, onboardingChecklist: null },
    };
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return {
      status: 400,
      body: { error: 'MALFORMED_WEBHOOK_JSON', mintedJwt: null, onboardingChecklist: null },
    };
  }

  if (!event?.id) {
    return {
      status: 400,
      body: { error: 'MISSING_EVENT_ID', mintedJwt: null, onboardingChecklist: null },
    };
  }

  if (store?.hasProcessedEvent(event.id)) {
    return {
      status: 200,
      body: { ok: true, duplicate: true, event_id: event.id, mintedJwt: null, onboardingChecklist: null },
    };
  }

  const data = event?.data?.object ?? {};
  const type = event.type;

  if (type === 'checkout.session.completed') {
    const resolved = await resolvePlan(data, {
      priceMap,
      stripeSecretKey,
      fetchImpl,
      allowTestSecrets,
    });
    if (resolved.error) {
      return {
        status: 422,
        body: { error: resolved.error, mintedJwt: null, onboardingChecklist: null },
      };
    }

    const plan = resolved.plan;
    const customerId = customerIdFrom(data);
    if (!customerId) {
      return {
        status: 422,
        body: { error: 'MISSING_CUSTOMER_ID', mintedJwt: null, onboardingChecklist: null },
      };
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const ttlSec = plan.interval === 'year' ? 365 * 86400 : 30 * 86400;
    const claims = {
      iss: TOKEN_ISS,
      sub: customerId,
      sku: SKU_ID,
      tier: plan.tier_id,
      price_id: plan.price_id,
      amount_cents: plan.amount_cents,
      billing_interval: plan.interval,
      opencode_version: '1.1.2',
      iat: nowSec,
      exp: nowSec + ttlSec,
    };

    const mintedJwt = mintEntitlementJwt(claims, privateKeyPem);
    if (store) {
      store.activateEntitlement(customerId, {
        sku: SKU_ID,
        tier: plan.tier_id,
        price_id: plan.price_id,
        amount_cents: plan.amount_cents,
        billing_interval: plan.interval,
        exp: claims.exp,
      });
      store.markEventProcessed(event.id, type);
    }

    return {
      status: 200,
      body: {
        ok: true,
        mintedJwt,
        onboardingChecklist: {
          customer_id: customerId,
          sku: SKU_ID,
          tier: plan.tier_id,
          price_id: plan.price_id,
          steps: [
            { id: 'verify_ed25519_public_key', status: 'pending' },
            { id: 'run_opencode_v112_preflight', status: 'pending' },
            { id: 'bind_deterministic_fallback_uniforms', status: 'pending' },
          ],
        },
      },
    };
  }

  if (type === 'customer.subscription.deleted' || type === 'charge.refunded') {
    const customerId = customerIdFrom(data);
    if (!customerId) {
      return {
        status: 422,
        body: { error: 'MISSING_CUSTOMER_ID', mintedJwt: null, onboardingChecklist: null },
      };
    }
    if (store) {
      store.revokeEntitlement(customerId, type);
      store.markEventProcessed(event.id, type);
    }
    return {
      status: 200,
      body: {
        ok: true,
        revoked: true,
        event_id: event.id,
        customer_id: customerId,
        mintedJwt: null,
        onboardingChecklist: null,
      },
    };
  }

  // Signed but not allowlisted: acknowledge without minting or revoking.
  if (store) store.markEventProcessed(event.id, type);
  return {
    status: 200,
    body: {
      ok: true,
      ignored: true,
      event_id: event.id,
      type,
      mintedJwt: null,
      onboardingChecklist: null,
    },
  };
}