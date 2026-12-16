import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { handleCreateCheckout } from './checkout/create-session.mjs';
import { loadOrCreateEd25519Keypair } from './keystore.mjs';
import { createEntitlementStore } from './store.mjs';
import { handleShaderPreflight } from './verify/shader-preflight.mjs';
import { SKU_ID, handleStripeLicenseWebhook } from './webhooks/stripe-license.mjs';

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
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
  successUrl,
  cancelUrl,
  privateKeyPem,
  publicKeyPem,
  keyDir,
  statePath = null,
  fetchImpl = globalThis.fetch,
} = {}) {
  const keys = loadOrCreateEd25519Keypair({ privateKeyPem, publicKeyPem, keyDir });
  const store = createEntitlementStore({ statePath: statePath ?? process.env.SHADERGATE_STATE_PATH ?? null });

  const resolvedWebhookSecret = webhookSecret ?? process.env.STRIPE_WEBHOOK_SECRET ?? null;
  if (!resolvedWebhookSecret && process.env.NODE_ENV === 'production') {
    throw new Error('STRIPE_WEBHOOK_SECRET is required when NODE_ENV=production');
  }
  const secret = resolvedWebhookSecret ?? 'whsec_test_shadergate_mvp';
  const stripeKey = stripeSecretKey ?? process.env.STRIPE_SECRET_KEY ?? '';

  return http.createServer(async (req, res) => {
    const rawBody = await readBody(req);
    let result;

    if (req.method === 'GET' && req.url === '/healthz') {
      result = {
        status: 200,
        body: {
          ok: true,
          service: 'shadergate-mvp',
          sku: SKU_ID,
          keyOrigin: keys.keyOrigin,
          checkoutConfigured: Boolean(stripeKey),
        },
      };
    } else if (req.method === 'POST' && req.url === '/api/checkout') {
      result = await handleCreateCheckout({
        body: parseJsonSafe(rawBody),
        stripeSecretKey: stripeKey,
        successUrl: successUrl ?? process.env.SHADERGATE_SUCCESS_URL,
        cancelUrl: cancelUrl ?? process.env.SHADERGATE_CANCEL_URL,
        fetchImpl,
      });
    } else if (req.method === 'POST' && req.url === '/api/webhooks/stripe-license') {
      result = handleStripeLicenseWebhook({
        rawBody,
        signatureHeader: req.headers['stripe-signature'],
        webhookSecret: secret,
        privateKeyPem: keys.privateKeyPem,
        store,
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

    res.writeHead(result.status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(result.body));
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const port = Number(process.env.PORT ?? 8787);
  const server = createShaderGateServer();
  server.listen(port, () => {
    console.log(`ShaderGate MVP listening on http://127.0.0.1:${port}`);
  });
}
