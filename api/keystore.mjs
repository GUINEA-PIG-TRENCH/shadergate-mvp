import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

function normalizePem(raw) {
  return String(raw).replace(/\\n/g, '\n').trim() + '\n';
}

/**
 * Loads persistent Ed25519 signing keys from explicit args, environment variables,
 * or disk (generating and persisting once on first run).
 */
export function loadOrCreateEd25519Keypair({ privateKeyPem, publicKeyPem, keyDir } = {}) {
  if (privateKeyPem && publicKeyPem) {
    return {
      privateKeyPem: normalizePem(privateKeyPem),
      publicKeyPem: normalizePem(publicKeyPem),
      keyOrigin: 'explicit',
    };
  }

  if (process.env.SHADERGATE_PRIVATE_KEY_PEM && process.env.SHADERGATE_PUBLIC_KEY_PEM) {
    return {
      privateKeyPem: normalizePem(process.env.SHADERGATE_PRIVATE_KEY_PEM),
      publicKeyPem: normalizePem(process.env.SHADERGATE_PUBLIC_KEY_PEM),
      keyOrigin: 'env',
    };
  }

  const resolvedDir = keyDir ?? process.env.SHADERGATE_KEY_DIR ?? path.resolve(process.cwd(), '.shadergate', 'keys');
  const privPath = path.join(resolvedDir, 'ed25519_private.pem');
  const pubPath = path.join(resolvedDir, 'ed25519_public.pem');

  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    return {
      privateKeyPem: fs.readFileSync(privPath, 'utf8'),
      publicKeyPem: fs.readFileSync(pubPath, 'utf8'),
      keyOrigin: 'disk',
      keyDir: resolvedDir,
    };
  }

  const generated = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });

  fs.mkdirSync(resolvedDir, { recursive: true });
  fs.writeFileSync(privPath, generated.privateKey, { encoding: 'utf8', mode: 0o600 });
  fs.writeFileSync(pubPath, generated.publicKey, { encoding: 'utf8', mode: 0o644 });

  return {
    privateKeyPem: generated.privateKey,
    publicKeyPem: generated.publicKey,
    keyOrigin: 'disk-created',
    keyDir: resolvedDir,
  };
}
