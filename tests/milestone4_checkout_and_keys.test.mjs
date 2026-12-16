import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createShaderGateServer } from '../api/server.mjs';
import { SKU_ID } from '../api/webhooks/stripe-license.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALID_SHADER_PATH = path.resolve(__dirname, '../src/shaders/hardened_pbr_tsl.js');
const WEBHOOK_SECRET = 'whsec_m4_test_secret';

function signStripePayload(rawBody, secret) {
  const ts = Math.floor(Date.now() / 1000);
  const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`, 'utf8').digest('hex');
  return `t=${ts},v1=${sig}`;
}

async function listenServer(opts) {
  const server = createShaderGateServer(opts);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return { server, baseUrl: `http://127.0.0.1:${addr.port}` };
}

test('Milestone 4: Persistent Ed25519 keys survive server restart + replay/revocation fail closed', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shadergate_m4_'));
  const keyDir = path.join(tmpDir, 'keys');
  const statePath = path.join(tmpDir, 'state.json');
  const validShader = await fs.readFile(VALID_SHADER_PATH, 'utf8');

  try {
    // 1. First server instance creates persistent keys on disk and mints JWT
    const s1 = await listenServer({ webhookSecret: WEBHOOK_SECRET, keyDir, statePath });
    let mintedJwt;
    try {
      const health = await (await fetch(`${s1.baseUrl}/healthz`)).json();
      assert.equal(health.ok, true);
      assert.equal(health.keyOrigin, 'disk-created');

      const evtBody = JSON.stringify({
        id: 'evt_m4_001',
        type: 'checkout.session.completed',
        data: {
          object: {
            customer_id: 'cus_m4_persist',
            sku: SKU_ID,
            amount_cents: 14900,
            billing_interval: 'month',
          },
        },
      });
      const sig = signStripePayload(evtBody, WEBHOOK_SECRET);
      const r1 = await fetch(`${s1.baseUrl}/api/webhooks/stripe-license`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'stripe-signature': sig },
        body: evtBody,
      });
      const j1 = await r1.json();
      assert.equal(r1.status, 200);
      assert.ok(j1.mintedJwt);
      mintedJwt = j1.mintedJwt;

      // Replay of same event.id must be deduplicated (zero duplicate JWTs)
      const replay = await fetch(`${s1.baseUrl}/api/webhooks/stripe-license`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'stripe-signature': sig },
        body: evtBody,
      });
      const replayJson = await replay.json();
      assert.equal(replay.status, 200);
      assert.equal(replayJson.duplicate, true);
      assert.equal(replayJson.mintedJwt, null);
    } finally {
      s1.server.close();
    }

    // 2. Second server instance reloads keys & state from disk — old JWT still verifies!
    const s2 = await listenServer({ webhookSecret: WEBHOOK_SECRET, keyDir, statePath });
    try {
      const health2 = await (await fetch(`${s2.baseUrl}/healthz`)).json();
      assert.equal(health2.keyOrigin, 'disk');

      const preflightOk = await fetch(`${s2.baseUrl}/api/verify/shader-preflight`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${mintedJwt}` },
        body: JSON.stringify({ shaderSource: validShader }),
      });
      const preflightOkJson = await preflightOk.json();
      assert.equal(preflightOk.status, 200);
      assert.equal(preflightOkJson.released, true);

      // 3. Subscription cancellation revokes entitlement fail-closed
      const revokeBody = JSON.stringify({
        id: 'evt_m4_revoke_001',
        type: 'customer.subscription.deleted',
        data: { object: { customer_id: 'cus_m4_persist' } },
      });
      const revokeSig = signStripePayload(revokeBody, WEBHOOK_SECRET);
      const revRes = await fetch(`${s2.baseUrl}/api/webhooks/stripe-license`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'stripe-signature': revokeSig },
        body: revokeBody,
      });
      const revJson = await revRes.json();
      assert.equal(revRes.status, 200);
      assert.equal(revJson.revoked, true);

      const preflightBlocked = await fetch(`${s2.baseUrl}/api/verify/shader-preflight`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${mintedJwt}` },
        body: JSON.stringify({ shaderSource: validShader }),
      });
      const preflightBlockedJson = await preflightBlocked.json();
      assert.equal(preflightBlocked.status, 403);
      assert.equal(preflightBlockedJson.released, false);
      assert.equal(preflightBlockedJson.error, 'ENTITLEMENT_REVOKED');
    } finally {
      s2.server.close();
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Milestone 4: POST /api/checkout validates pricing tiers and creates Stripe Checkout Session', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'shadergate_co_'));
  const keyDir = path.join(tmpDir, 'keys');

  let capturedUrl = null;
  let capturedBody = null;
  const mockFetch = async (url, init) => {
    capturedUrl = url;
    capturedBody = init.body;
    return {
      ok: true,
      status: 200,
      async json() {
        return { id: 'cs_test_m4_123', url: 'https://checkout.stripe.com/c/pay/cs_test_m4_123' };
      },
    };
  };

  const s = await listenServer({
    webhookSecret: WEBHOOK_SECRET,
    stripeSecretKey: 'stripe_unit_test_dummy_token',
    keyDir,
    fetchImpl: mockFetch,
  });

  try {
    // 1. Negative control: invalid pricing tier rejected fail-closed (422)
    const badRes = await fetch(`${s.baseUrl}/api/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sku: SKU_ID, billing_interval: 'month', amount_cents: 99 }),
    });
    const badJson = await badRes.json();
    assert.equal(badRes.status, 422);
    assert.equal(badJson.ok, false);
    assert.equal(badJson.error, 'INVALID_SKU_OR_PRICING_TIER');

    // 2. Positive control: valid annual tier creates Stripe session
    const okRes = await fetch(`${s.baseUrl}/api/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sku: SKU_ID,
        billing_interval: 'year',
        amount_cents: 149900,
        customer_email: 'buyer@studio.example',
      }),
    });
    const okJson = await okRes.json();
    assert.equal(okRes.status, 200);
    assert.equal(okJson.ok, true);
    assert.equal(okJson.sessionId, 'cs_test_m4_123');
    assert.equal(okJson.checkoutUrl, 'https://checkout.stripe.com/c/pay/cs_test_m4_123');
    assert.equal(capturedUrl, 'https://api.stripe.com/v1/checkout/sessions');
    const parsedParams = new URLSearchParams(capturedBody);
    assert.equal(parsedParams.get('line_items[0][price_data][unit_amount]'), '149900');
    assert.equal(parsedParams.get('line_items[0][price_data][recurring][interval]'), 'year');
  } finally {
    s.server.close();
  }

  // 3. Negative control: missing STRIPE_SECRET_KEY fails closed with 503
  const sNoKey = await listenServer({ webhookSecret: WEBHOOK_SECRET, stripeSecretKey: '', keyDir });
  try {
    const res = await fetch(`${sNoKey.baseUrl}/api/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sku: SKU_ID, billing_interval: 'month', amount_cents: 14900 }),
    });
    const json = await res.json();
    assert.equal(res.status, 503);
    assert.equal(json.error, 'STRIPE_NOT_CONFIGURED');
  } finally {
    sNoKey.server.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
