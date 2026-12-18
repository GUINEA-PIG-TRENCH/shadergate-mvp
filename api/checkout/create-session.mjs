import { SKU_ID } from '../config.mjs';
import { PLANS, TIER_IDS, planForTierInMap } from '../pricing.mjs';

const FORBIDDEN_FIELDS = ['amount_cents', 'unit_amount', 'success_url', 'cancel_url'];

function hasOwn(obj, key) {
  return obj !== null && typeof obj === 'object' && Object.prototype.hasOwnProperty.call(obj, key);
}

function jsonError(status, error, extra = {}) {
  return { status, body: { ok: false, error, checkoutUrl: null, sessionId: null, ...extra } };
}

/**
 * Handles POST /api/checkout.
 * The client selects a server-defined tier; amounts and redirect URLs are
 * derived server-side and can never be supplied by the request body.
 */
export async function handleCreateCheckout({
  body,
  priceMap,
  stripeSecretKey,
  fetchImpl = globalThis.fetch,
}) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return jsonError(400, 'INVALID_REQUEST_BODY');
  }

  const forbidden = FORBIDDEN_FIELDS.filter((field) => hasOwn(body, field));
  if (forbidden.length > 0) {
    return jsonError(400, 'CLIENT_FIELD_NOT_ALLOWED', { fields: forbidden });
  }

  const sku = body.sku ?? SKU_ID;
  if (sku !== SKU_ID) {
    return jsonError(422, 'INVALID_SKU_OR_PRICING_TIER', {
      allowed: { sku: SKU_ID, tiers: TIER_IDS },
    });
  }

  const tier = body.tier;
  if (!PLANS[tier]) {
    return jsonError(422, 'INVALID_TIER', { allowed: { sku: SKU_ID, tiers: TIER_IDS } });
  }

  const plan = planForTierInMap(tier, priceMap);
  if (!plan) {
    return jsonError(503, 'STRIPE_PRICING_NOT_CONFIGURED', {
      allowed: { sku: SKU_ID, tiers: TIER_IDS },
    });
  }

  if (hasOwn(body, 'billing_interval') && body.billing_interval !== plan.interval) {
    return jsonError(400, 'BILLING_INTERVAL_MISMATCH', {
      expected: plan.interval,
      allowed: { sku: SKU_ID, tiers: TIER_IDS },
    });
  }

  if (!stripeSecretKey) {
    return jsonError(503, 'STRIPE_NOT_CONFIGURED');
  }

  const appOrigin = process.env.SHADERGATE_APP_ORIGIN;
  if (!appOrigin) {
    return jsonError(503, 'APP_ORIGIN_NOT_CONFIGURED');
  }

  const base = appOrigin.replace(/\/+$/, '');
  const successUrl = `${base}/shadergate/success?session_id={CHECKOUT_SESSION_ID}`;
  const cancelUrl = `${base}/shadergate/cancel`;

  const customerEmail = typeof body.customer_email === 'string' ? body.customer_email.trim() : '';

  const params = new URLSearchParams();
  params.set('mode', 'subscription');
  params.set('success_url', successUrl);
  params.set('cancel_url', cancelUrl);
  params.set('line_items[0][quantity]', '1');
  params.set('line_items[0][price]', plan.price_id);
  params.set('metadata[sku]', SKU_ID);
  params.set('metadata[tier]', plan.tier_id);
  params.set('metadata[price_id]', plan.price_id);
  params.set('metadata[billing_interval]', plan.interval);
  params.set('metadata[amount_cents]', String(plan.amount_cents));
  if (customerEmail) params.set('customer_email', customerEmail);

  let resp;
  try {
    resp = await fetchImpl('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${stripeSecretKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });
  } catch (err) {
    return {
      status: 502,
      body: {
        ok: false,
        error: 'STRIPE_UPSTREAM_UNREACHABLE',
        detail: err.message,
        checkoutUrl: null,
        sessionId: null,
      },
    };
  }

  let data = {};
  try {
    data = await resp.json();
  } catch {
    data = {};
  }

  if (!resp.ok || !data.id || !data.url) {
    return {
      status: 502,
      body: {
        ok: false,
        error: 'STRIPE_SESSION_CREATE_FAILED',
        upstreamStatus: resp.status,
        detail: data?.error?.message ?? 'Invalid Stripe response',
        checkoutUrl: null,
        sessionId: null,
      },
    };
  }

  return {
    status: 200,
    body: {
      ok: true,
      sessionId: data.id,
      checkoutUrl: data.url,
      sku: SKU_ID,
      tier: plan.tier_id,
      price_id: plan.price_id,
      amount_cents: plan.amount_cents,
      billing_interval: plan.interval,
    },
  };
}