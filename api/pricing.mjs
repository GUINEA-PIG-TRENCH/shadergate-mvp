import { SKU_ID } from './config.mjs';

export const TIER_IDS = Object.freeze([
  'standard_monthly',
  'maximum_monthly',
  'annual_seat',
]);

// Server-defined tiers. The client may choose a tier, never an amount.
// Price IDs come from env; test defaults exist only when explicitly allowed.
export const PLANS = Object.freeze({
  standard_monthly: Object.freeze({
    tier_id: 'standard_monthly',
    tier: 'standard',
    interval: 'month',
    amount_cents: 14900,
    price_env: 'SHADERGATE_PRICE_ID_STANDARD_MONTHLY',
  }),
  maximum_monthly: Object.freeze({
    tier_id: 'maximum_monthly',
    tier: 'maximum',
    interval: 'month',
    amount_cents: 49900,
    price_env: 'SHADERGATE_PRICE_ID_MAXIMUM_MONTHLY',
  }),
  annual_seat: Object.freeze({
    tier_id: 'annual_seat',
    tier: 'annual',
    interval: 'year',
    amount_cents: 149900,
    price_env: 'SHADERGATE_PRICE_ID_ANNUAL_SEAT',
  }),
});

export function allowTestSecrets() {
  return process.env.SHADERGATE_ALLOW_TEST_SECRETS === '1';
}

export function resolvePlanForTier(tierId) {
  const plan = PLANS[tierId];
  if (!plan) return null;
  const priceId =
    process.env[plan.price_env] ?? (allowTestSecrets() ? `price_test_${tierId}` : null);
  if (!priceId) return null;
  return Object.freeze({ ...plan, price_id: priceId });
}

export function buildPriceMap() {
  const map = new Map();
  for (const tierId of Object.keys(PLANS)) {
    const plan = resolvePlanForTier(tierId);
    if (plan) map.set(plan.price_id, plan);
  }
  return map;
}

export function planForPriceId(priceId, priceMap) {
  if (typeof priceId !== 'string' || !(priceMap instanceof Map)) return null;
  return priceMap.get(priceId) ?? null;
}

export function planForTierInMap(tierId, priceMap) {
  for (const plan of priceMap?.values?.() ?? []) {
    if (plan.tier_id === tierId) return plan;
  }
  return null;
}

export function describePricing() {
  return Object.values(PLANS).map((plan) => ({
    tier: plan.tier_id,
    interval: plan.interval,
    amount_cents: plan.amount_cents,
    price_env: plan.price_env,
  }));
}