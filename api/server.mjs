import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { handleCreateCheckout } from './checkout/create-session.mjs';
import { loadOrCreateEd25519Keypair } from './keystore.mjs';
import { createEntitlementStore } from './store.mjs';
import { handleShaderPreflight } from './verify/shader-preflight.mjs';
import { SKU_ID, handleStripeLicenseWebhook } from './webhooks/stripe-license.mjs';
import { buildPriceMap, TIER_IDS } from './pricing.mjs';

const MAX_BODY_BYTES = 1024 * 1024;

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;

    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        settled = true;
        req.pause();
        const err = new Error('REQUEST_BODY_TOO_LARGE');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });

    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

function sendJson(res, status, body) {
  if (res.headersSent) return;
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function parseJsonSafe(rawBody) {
  try {
    return rawBody ? JSON.parse(rawBody) : {};
  } catch {
    return {};
  }
}

export function createShaderGateServer({
  webhookSecret,
  stripeSecretKey,
  privateKeyPem,
  publicKeyPem,
  keyDir,
  statePath = null,
  fetchImpl = globalThis.fetch,
} = {}) {
  const allowTestSecrets = process.env.SHADERGATE_ALLOW_TEST_SECRETS === '1';
  const resolvedWebhookSecret = webhookSecret ?? process.env.STRIPE_WEBHOOK_SECRET ?? null;

  if (!resolvedWebhookSecret && !allowTestSecrets) {
    throw new Error('STRIPE_WEBHOOK_SECRET is required (set SHADERGATE_ALLOW_TEST_SECRETS=*** for tests)');
  }
  const secret = resolvedWebhookSecret ?? 'whsec_test_shadergate_mvp';

  const persistentStatePath = statePath ?? process.env.SHADERGATE_STATE_PATH ?? null;
  if (process.env.NODE_ENV === 'production' && !persistentStatePath) {
    throw new Error('SHADERGATE_STATE_PATH is required in production');
  }

  const keys = loadOrCreateEd25519Keypair({ privateKeyPem, publicKeyPem, keyDir });
  const store = createEntitlementStore({ statePath: persistentStatePath });
  const priceMap = buildPriceMap();

  return http.createServer(async (req, res) => {
    let rawBody;
    try {
      rawBody = await readBody(req);
    } catch (err) {
      if (err.statusCode === 413) {
        sendJson(res, 413, {
          error: 'REQUEST_BODY_TOO_LARGE',
          limit_bytes: MAX_BODY_BYTES,
        });
        return;
      }
      sendJson(res, 400, { error: 'REQUEST_BODY_ERROR' });
      return;
    }

    try {
      let result;

      if (req.method === 'GET' && req.url === '/healthz') {
        result = {
          status: 200,
          body: {
            ok: true,
            service: 'shadergate-mvp',
            sku: SKU_ID,
            keyOrigin: keys.keyOrigin,
            checkoutConfigured: Boolean(stripeSecretKey),
            pricingConfigured: priceMap.size > 0,
            tiers: TIER_IDS,
            statePersistence: persistentStatePath ? 'persisted' : 'in-memory',
            testSecrets: allowTestSecrets,
          },
        };
      } else if (req.method === 'POST' && req.url === '/api/checkout') {
        result = await handleCreateCheckout({
          body: parseJsonSafe(rawBody),
          priceMap,
          stripeSecretKey,
          fetchImpl,
        });
      } else if (req.method === 'POST' && req.url === '/api/webhooks/stripe-license') {
        result = await handleStripeLicenseWebhook({
          rawBody,
          signatureHeader: req.headers['stripe-signature'],
          webhookSecret: secret,
          privateKeyPem: keys.privateKeyPem,
          store,
          priceMap,
          stripeSecretKey,
          fetchImpl,
          allowTestSecrets,
        });
      } else if (req.method === 'POST' && req.url === '/api/verify/shader-preflight') {
        result = handleShaderPreflight({
          authHeader: req.headers['authorization'],
          body: parseJsonSafe(rawBody),
          publicKeyPem: keys.publicKeyPem,
          store,
        });
      } else {
        result = { status: 404, body: { error: 'NOT_FOUND' } };
      }

      sendJson(res, result.status, result.body);
    } catch {
      sendJson(res, 500, { error: 'INTERNAL_ERROR' });
    }
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 8787);
  const server = createShaderGateServer();
  server.listen(port, () => {
    console.log(`ShaderGate MVP listening on http://127.0.0.1:${port}`);
  });
}