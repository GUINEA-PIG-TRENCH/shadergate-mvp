import {
  ANNUAL_SEAT_CENTS,
  MAX_MONTHLY_CENTS,
  MIN_MONTHLY_CENTS,
  SKU_ID,
  isValidSkuAmountCents,
} from '../webhooks/stripe-license.mjs';

/**
 * Handles POST /api/checkout
 * Creates a Stripe Checkout Session via native fetch (zero external SDK deps).
 */
export async function handleCreateCheckout({
  body,
  stripeSecretKey,
  successUrl,
  cancelUrl,
  fetchImpl = globalThis.fetch,
}) {
  const sku = body?.sku ?? SKU_ID;
  const billingInterval = body?.billing_interval ?? 'month';
  const amountCents = body?.amount_cents ?? (billingInterval === 'year' ? ANNUAL_SEAT_CENTS : MIN_MONTHLY_CENTS);
  const customerEmail = typeof body?.customer_email === 'string' ? body.customer_email.trim() : '';

  if (sku !== SKU_ID || !isValidSkuAmountCents(amountCents, billingInterval)) {
    return {
      status: 422,
      body: {
        ok: false,
        error: 'INVALID_SKU_OR_PRICING_TIER',
        allowed: {
          sku: SKU_ID,
          month_cents_range: [MIN_MONTHLY_CENTS, MAX_MONTHLY_CENTS],
          year_cents: ANNUAL_SEAT_CENTS,
        },
        checkoutUrl: null,
        sessionId: null,
      },
    };
  }

  if (!stripeSecretKey) {
    return {
      status: 503,
      body: {
        ok: false,
        error: 'STRIPE_NOT_CONFIGURED',
        checkoutUrl: null,
        sessionId: null,
      },
    };
  }

  const resolvedSuccess = body?.success_url ?? successUrl ?? 'https://guineapigtrench.com/shadergate/success?session_id={CHECKOUT_SESSION_ID}';
  const resolvedCancel = body?.cancel_url ?? cancelUrl ?? 'https://guineapigtrench.com/shadergate/cancel';

  const params = new URLSearchParams();
  params.set('mode', 'subscription');
  params.set('success_url', resolvedSuccess);
  params.set('cancel_url', resolvedCancel);
  params.set('line_items[0][quantity]', '1');
  params.set('line_items[0][price_data][currency]', 'usd');
  params.set('line_items[0][price_data][unit_amount]', String(amountCents));
  params.set('line_items[0][price_data][recurring][interval]', billingInterval);
  params.set('line_items[0][price_data][product_data][name]', `ShaderGate (${SKU_ID})`);
  params.set('metadata[sku]', SKU_ID);
  params.set('metadata[amount_cents]', String(amountCents));
  params.set('metadata[billing_interval]', billingInterval);
  if (customerEmail) {
    params.set('customer_email', customerEmail);
  }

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
      amount_cents: amountCents,
      billing_interval: billingInterval,
    },
  };
}
