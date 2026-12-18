import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createShaderGateServer } from '../api/server.mjs';
import { loadOrCreateEd25519Keypair } from '../api/keystore.mjs';
import { verifyEntitlementJwt } from '../api/verify/shader-preflight.mjs';
import { mintEntitlementJwt, TOKEN_ISS, SKU_ID } from '../api/webhooks/stripe-license.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALID_SHADER_PATH = path.resolve(__dirname, '../src/shaders/hardened_pbr_tsl.js');
const WEBHOOK_SECRET = 'whsec_security_closure_test';
const APP_ORIGIN = 'http://127.0.0.1:3000';

process.env.SHADERGATE_ALLOW_TEST_SECRETS = '1';
process.env.SHADERGATE_APP_ORIGIN = APP_ORIGIN;
process.env.SHADERGATE_RELEASE_BASE_URL = APP_ORIGIN;
delete process.env.NODE_ENV;

function makeKeys() {
  return crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
}

function signStripe(rawBody, { t = Math.floor(Date.now() / 1000), secrets = [WEBHOOK_SECRET] } = {}) {
  const signatures = secrets.map((secret) =>
    crypto.createHmac('sha256', secret).update(`${t}.${rawBody}`, 'utf8').digest('hex'),
  );
  return `t=${t},` + signatures.map((sig) => `v1=${sig}`).join(',');
}

function mint(privateKey, sub, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return mintEntitlementJwt(
    {
      iss: TOKEN_ISS,
      sub,
      sku: SKU_ID,
      tier: 'standard_monthly',
      price_id: 'price_test_standard_monthly',
      amount_cents: 14900,
      billing_interval: 'month',
      iat: now,
      exp: now + 3600,
      ...overrides,
    },
    privateKey,
  );
}

async function startServer({ fetchImpl = globalThis.fetch } = {}) {
  const { privateKey, publicKey } = makeKeys();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sg_closure_'));
  const server = createShaderGateServer({
    webhookSecret: WEBHOOK_SECRET,
    stripeSecretKey: 'sk_test_security_closure_dummy',
    privateKeyPem: privateKey,
    publicKeyPem: publicKey,
    keyDir: path.join(tmpDir, 'keys'),
    statePath: path.join(tmpDir, 'state.json'),
    fetchImpl,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    server,
    baseUrl: `http://127.0.0.1:${server.address().port}`,
    privateKey,
    publicKey,
    close: async () => {
      server.close();
      await fs.rm(tmpDir, { recursive: true, force: true });
    },
  };
}

async function post(baseUrl, path, body, headers = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  return { res, json: await res.json() };
}

test('Security closure: comment-only shader payload fails static preflight', async () => {
  const s = await startServer();
  try {
    const jwt = mint(s.privateKey, 'cus_comment_only');
    const { res, json } = await post(
      s.baseUrl,
      '/api/verify/shader-preflight',
      { shaderSource: '// webgpu-tsl-v1\n// deterministicFallback: true' },
      { Authorization: `Bearer ${jwt}` },
    );
    assert.equal(res.status, 422);
    assert.equal(json.released, false);
    assert.ok(json.specErrors.length > 0);
  } finally {
    await s.close();
  }
});

test('Security closure: client body.spec override returns 400', async () => {
  const s = await startServer();
  try {
    const jwt = mint(s.privateKey, 'cus_spec_override');
    const validShader = await fs.readFile(VALID_SHADER_PATH, 'utf8');
    const { res, json } = await post(
      s.baseUrl,
      '/api/verify/shader-preflight',
      {
        shaderSource: validShader,
        spec: { targetProfile: 'anything', requireDeterministicFallback: false },
      },
      { Authorization: `Bearer ${jwt}` },
    );
    assert.equal(res.status, 400);
    assert.equal(json.error, 'CLIENT_SPEC_NOT_ALLOWED');
  } finally {
    await s.close();
  }
});

test('Security closure: client amount/unit_amount/success_url/cancel_url return 400', async () => {
  const s = await startServer({
    fetchImpl: async () => {
      throw new Error('Stripe must not be called for rejected fields');
    },
  });
  try {
    const payloads = [
      { sku: SKU_ID, tier: 'standard_monthly', amount_cents: 14900 },
      { sku: SKU_ID, tier: 'standard_monthly', unit_amount: 14900 },
      { sku: SKU_ID, tier: 'standard_monthly', success_url: 'https://evil.example/pay' },
      { sku: SKU_ID, tier: 'standard_monthly', cancel_url: 'https://evil.example/cancel' },
    ];
    for (const payload of payloads) {
      const { res, json } = await post(s.baseUrl, '/api/checkout', payload);
      assert.equal(res.status, 400);
      assert.equal(json.error, 'CLIENT_FIELD_NOT_ALLOWED');
      assert.ok(json.fields.length > 0);
    }
  } finally {
    await s.close();
  }
});

test('Security closure: multi-v1 passes, stale timestamp fails, non-allowlisted event ignores, refund revokes', async () => {
  const s = await startServer();
  try {
    const validShader = await fs.readFile(VALID_SHADER_PATH, 'utf8');
    const checkoutBody = JSON.stringify({
      id: 'evt_multi_001',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_multi_001',
          object: 'checkout.session',
          customer: 'cus_multi',
          mode: 'subscription',
          payment_status: 'paid',
          line_items: { data: [{ price: { id: 'price_test_standard_monthly' } }] },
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

    // Valid first v1, invalid second v1 must still pass.
    const multiSig = signStripe(checkoutBody, {
      secrets: [WEBHOOK_SECRET, 'attacker_wrong_secret'],
    });
    const minted = await post(
      s.baseUrl,
      '/api/webhooks/stripe-license',
      checkoutBody,
      { 'stripe-signature': multiSig },
    );
    assert.equal(minted.res.status, 200);
    assert.ok(minted.json.mintedJwt);
    const jwt = minted.json.mintedJwt;

    // Stale timestamp (>300s) must fail closed before any dedupe/mint.
    const staleSig = signStripe(checkoutBody, { t: Math.floor(Date.now() / 1000) - 301 });
    const stale = await post(
      s.baseUrl,
      '/api/webhooks/stripe-license',
      checkoutBody,
      { 'stripe-signature': staleSig },
    );
    assert.equal(stale.res.status, 401);
    assert.equal(stale.json.error, 'STAMP_OUT_OF_TOLERANCE');

    // Signed but non-allowlisted event: acknowledge, do not mint.
    const ignoredBody = JSON.stringify({
      id: 'evt_ignored_001',
      type: 'customer.updated',
      data: { object: { id: 'cus_ignored', metadata: {} } },
    });
    const ignored = await post(
      s.baseUrl,
      '/api/webhooks/stripe-license',
      ignoredBody,
      { 'stripe-signature': signStripe(ignoredBody) },
    );
    assert.equal(ignored.res.status, 200);
    assert.equal(ignored.json.ignored, true);
    assert.equal(ignored.json.mintedJwt, null);

    // Refund revokes the entitlement.
    const refundBody = JSON.stringify({
      id: 'evt_refund_001',
      type: 'charge.refunded',
      data: { object: { customer: 'cus_multi' } },
    });
    const refund = await post(
      s.baseUrl,
      '/api/webhooks/stripe-license',
      refundBody,
      { 'stripe-signature': signStripe(refundBody) },
    );
    assert.equal(refund.res.status, 200);
    assert.equal(refund.json.revoked, true);

    const preflight = await post(
      s.baseUrl,
      '/api/verify/shader-preflight',
      { shaderSource: validShader },
      { Authorization: `Bearer ${jwt}` },
    );
    assert.equal(preflight.res.status, 403);
    assert.equal(preflight.json.error, 'ENTITLEMENT_REVOKED');
  } finally {
    await s.close();
  }
});

test('Security closure: request body over 1 MiB returns 413', async () => {
  const s = await startServer();
  try {
    const oversized = JSON.stringify({
      tier: 'standard_monthly',
      padding: 'x'.repeat(1024 * 1024),
    });
    const res = await fetch(`${s.baseUrl}/api/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: oversized,
    });
    assert.equal(res.status, 413);
    const json = await res.json();
    assert.equal(json.error, 'REQUEST_BODY_TOO_LARGE');
    assert.equal(json.limit_bytes, 1024 * 1024);
  } finally {
    await s.close();
  }
});

test('Security closure: partial keystore config and mismatched pairs throw', async () => {
  const { privateKey, publicKey } = makeKeys();
  const other = makeKeys();

  assert.throws(() => loadOrCreateEd25519Keypair({ privateKeyPem: privateKey }), /PARTIAL_KEY_CONFIG/);
  assert.throws(() => loadOrCreateEd25519Keypair({ publicKeyPem: publicKey }), /PARTIAL_KEY_CONFIG/);
  assert.throws(
    () => loadOrCreateEd25519Keypair({ privateKeyPem: privateKey, publicKeyPem: other.publicKey }),
    /PUBLIC_KEY_MISMATCH/,
  );

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sg_partial_key_'));
  try {
    await fs.writeFile(path.join(tmpDir, 'ed25519_private.pem'), privateKey);
    assert.throws(() => loadOrCreateEd25519Keypair({ keyDir: tmpDir }), /PARTIAL_DISK_KEY_CONFIG/);
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }

  const oldPrivate = process.env.SHADERGATE_PRIVATE_KEY_PEM;
  const oldPublic = process.env.SHADERGATE_PUBLIC_KEY_PEM;
  try {
    process.env.SHADERGATE_PRIVATE_KEY_PEM = privateKey;
    delete process.env.SHADERGATE_PUBLIC_KEY_PEM;
    assert.throws(
      () =>
        createShaderGateServer({
          webhookSecret: WEBHOOK_SECRET,
          statePath: path.join(os.tmpdir(), 'sg_partial_env_state.json'),
        }),
      /PARTIAL_KEY_CONFIG/,
    );
  } finally {
    if (oldPrivate === undefined) delete process.env.SHADERGATE_PRIVATE_KEY_PEM;
    else process.env.SHADERGATE_PRIVATE_KEY_PEM = oldPrivate;
    if (oldPublic === undefined) delete process.env.SHADERGATE_PUBLIC_KEY_PEM;
    else process.env.SHADERGATE_PUBLIC_KEY_PEM = oldPublic;
  }
});

test('Security closure: JWT with wrong alg or iss fails verification', async () => {
  const { privateKey, publicKey } = makeKeys();
  const now = Math.floor(Date.now() / 1000);
  const b64u = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

  const header = b64u({ alg: 'HS256', typ: 'JWT' });
  const payload = b64u({ iss: TOKEN_ISS, sub: 'cus_bad_alg', sku: SKU_ID, exp: now + 3600 });
  const signature = crypto.sign(null, Buffer.from(`${header}.${payload}`), privateKey);
  const badAlgToken = `${header}.${payload}.${b64u(signature)}`;
  assert.equal(verifyEntitlementJwt(badAlgToken, publicKey).reason, 'UNSUPPORTED_JWT_ALG');

  const wrongIssuer = mintEntitlementJwt(
    { iss: 'some-other-issuer', sub: 'cus_bad_iss', sku: SKU_ID, exp: now + 3600 },
    privateKey,
  );
  assert.equal(verifyEntitlementJwt(wrongIssuer, publicKey).reason, 'ISSUER_MISMATCH');
});

test('Security closure: missing webhook secret throws unless SHADERGATE_ALLOW_TEST_SECRETS=1', async () => {
  const { privateKey, publicKey } = makeKeys();
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'sg_secret_'));
  const oldSecret = process.env.STRIPE_WEBHOOK_SECRET;
  const oldAllow = process.env.SHADERGATE_ALLOW_TEST_SECRETS;
  const oldNodeEnv = process.env.NODE_ENV;

  try {
    delete process.env.STRIPE_WEBHOOK_SECRET;
    delete process.env.SHADERGATE_ALLOW_TEST_SECRETS;
    delete process.env.NODE_ENV;

    assert.throws(
      () =>
        createShaderGateServer({
          privateKeyPem: privateKey,
          publicKeyPem: publicKey,
          keyDir: path.join(tmpDir, 'keys'),
          statePath: path.join(tmpDir, 'state.json'),
        }),
      /STRIPE_WEBHOOK_SECRET is required/,
    );

    process.env.SHADERGATE_ALLOW_TEST_SECRETS = '1';
    const server = createShaderGateServer({
      privateKeyPem: privateKey,
      publicKeyPem: publicKey,
      keyDir: path.join(tmpDir, 'keys_allowed'),
      statePath: path.join(tmpDir, 'state_allowed.json'),
    });
    assert.ok(server);
    server.close();
  } finally {
    if (oldSecret === undefined) delete process.env.STRIPE_WEBHOOK_SECRET;
    else process.env.STRIPE_WEBHOOK_SECRET = oldSecret;
    if (oldAllow === undefined) delete process.env.SHADERGATE_ALLOW_TEST_SECRETS;
    else process.env.SHADERGATE_ALLOW_TEST_SECRETS = oldAllow;
    if (oldNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = oldNodeEnv;
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});