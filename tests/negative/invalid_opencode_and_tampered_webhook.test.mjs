import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createShaderGateServer } from '../../api/server.mjs';
import { SKU_ID } from '../../api/webhooks/stripe-license.mjs';

process.env.SHADERGATE_ALLOW_TEST_SECRETS = '1';
process.env.SHADERGATE_APP_ORIGIN = 'http://127.0.0.1:3000';
process.env.SHADERGATE_RELEASE_BASE_URL = 'http://127.0.0.1:3000';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALID_SHADER_PATH = path.resolve(__dirname, '../../src/shaders/hardened_pbr_tsl.js');
const WEBHOOK_SECRET = 'whsec_negative_control_gate';

function signStripePayload(rawBody, secret) {
  const ts = Math.floor(Date.now() / 1000);
  const sig = crypto.createHmac('sha256', secret).update(`${ts}.${rawBody}`, 'utf8').digest('hex');
  return `t=${ts},v1=${sig}`;
}

async function startTestServer() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  const server = createShaderGateServer({
    webhookSecret: WEBHOOK_SECRET,
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  return {
    server,
    baseUrl: `http://127.0.0.1:${addr.port}`,
  };
}

test('Fail-Closed Gate: rejects 1-byte-mutated Stripe webhook and deprecated WebGPU binding', async () => {
  const { server, baseUrl } = await startTestServer();

  try {
    const webhookPayload = JSON.stringify({
      id: 'evt_test_001',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_test_001',
          object: 'checkout.session',
          customer: 'cus_studio_alpha',
          mode: 'subscription',
          payment_status: 'paid',
          line_items: {
            data: [{ price: { id: 'price_test_standard_monthly' } }],
          },
          metadata: {
            sku: SKU_ID,
            tier: 'standard_monthly',
            price_id: 'price_test_standard_monthly',
            amount_cents: '14900',
            billing_interval: 'month',
          },
        },
      },
    });

    // 1. Negative Control A: 1-byte-mutated Stripe HMAC signature must fail closed (HTTP 401, zero JWTs)
    const validSig = signStripePayload(webhookPayload, WEBHOOK_SECRET);
    const lastChar = validSig.slice(-1);
    const mutatedSig = validSig.slice(0, -1) + (lastChar === '0' ? '1' : '0');

    const badWebhookRes = await fetch(`${baseUrl}/api/webhooks/stripe-license`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'stripe-signature': mutatedSig,
      },
      body: webhookPayload,
    });
    const badWebhookJson = await badWebhookRes.json();

    assert.equal(badWebhookRes.status, 401);
    assert.equal(badWebhookJson.mintedJwt, null);
    assert.equal(badWebhookJson.onboardingChecklist, null);

    // 2. Mint valid entitlement JWT via authentic webhook for preflight negative control
    const goodWebhookRes = await fetch(`${baseUrl}/api/webhooks/stripe-license`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'stripe-signature': validSig,
      },
      body: webhookPayload,
    });
    const goodWebhookJson = await goodWebhookRes.json();
    assert.equal(goodWebhookRes.status, 200);
    assert.ok(goodWebhookJson.mintedJwt, 'Expected valid Ed25519 JWT');

    // 3. Negative Control B: TSL shader with deprecated WebGPU binding must fail closed (HTTP 422, no bundle)
    const validShader = await fs.readFile(VALID_SHADER_PATH, 'utf8');
    const invalidShader = validShader.replace(
      'return {',
      '@stage(fragment) texture2D(uMap, vUv)\n  return {'
    );

    const badPreflightRes = await fetch(`${baseUrl}/api/verify/shader-preflight`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${goodWebhookJson.mintedJwt}`,
      },
      body: JSON.stringify({ shaderSource: invalidShader }),
    });
    const badPreflightJson = await badPreflightRes.json();

    assert.equal(badPreflightRes.status, 422);
    assert.equal(badPreflightJson.released, false);
    assert.equal(badPreflightJson.bundleUrl, null);
    assert.ok(
      badPreflightJson.opencodeErrors.some((e) => e.includes('Deprecated WebGPU/GLSL binding')),
      'Expected OpenCode v1.1.2 validator to flag deprecated binding'
    );

    // 4. Positive Control: hardened_pbr_tsl.js passes preflight and releases bundle URL
    const goodPreflightRes = await fetch(`${baseUrl}/api/verify/shader-preflight`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${goodWebhookJson.mintedJwt}`,
      },
      body: JSON.stringify({ shaderSource: validShader }),
    });
    const goodPreflightJson = await goodPreflightRes.json();

    assert.equal(goodPreflightRes.status, 200);
    assert.equal(goodPreflightJson.released, true);
    assert.ok(goodPreflightJson.bundleUrl.includes(SKU_ID));
  } finally {
    server.close();
  }
});
