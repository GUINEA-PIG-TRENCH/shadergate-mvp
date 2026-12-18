import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

function normalizePem(raw) {
  return String(raw).replace(/\\n/g, '\n').trim() + '\n';
}

function assertKeyPair(privateKeyPem, publicKeyPem, label) {
  let derived;
  try {
    derived = crypto.createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
  } catch {
    throw new Error(`INVALID_${label}_PRIVATE_KEY`);
  }
  if (derived.trim() !== String(publicKeyPem).trim()) {
    throw new Error(`${label}_PUBLIC_KEY_MISMATCH`);
  }
}

/**
 * Loads persistent Ed25519 signing keys from explicit args, environment,
 * or disk (generating and persisting once on first run).
 *
 * Partial configuration and mismatched pairs fail closed; they never trigger
 * an implicit key rotation.
 */
export function loadOrCreateEd25519Keypair({ privateKeyPem, publicKeyPem, keyDir } = {}) {
  if (privateKeyPem || publicKeyPem) {
    if (!privateKeyPem || !publicKeyPem) throw new Error('PARTIAL_KEY_CONFIG');
    assertKeyPair(privateKeyPem, publicKeyPem, 'EXPLICIT');
    return {
      privateKeyPem: normalizePem(privateKeyPem),
      publicKeyPem: normalizePem(publicKeyPem),
      keyOrigin: 'explicit',
    };
  }

  const envPrivate = process.env.SHADERGATE_PRIVATE_KEY_PEM;
  const envPublic = process.env.SHADERGATE_PUBLIC_KEY_PEM;
  if (envPrivate || envPublic) {
    if (!envPrivate || !envPublic) throw new Error('PARTIAL_KEY_CONFIG');
    assertKeyPair(envPrivate, envPublic, 'ENV');
    return {
      privateKeyPem: normalizePem(envPrivate),
      publicKeyPem: normalizePem(envPublic),
      keyOrigin: 'env',
    };
  }

  const resolvedDir = keyDir ?? process.env.SHADERGATE_KEY_DIR ?? path.resolve(process.cwd(), '.shadergate', 'keys');
  const privPath = path.join(resolvedDir, 'ed25519_private.pem');
  const pubPath = path.join(resolvedDir, 'ed25519_public.pem');

  const privExists = fs.existsSync(privPath);
  const pubExists = fs.existsSync(pubPath);
  if (privExists !== pubExists) throw new Error('PARTIAL_DISK_KEY_CONFIG');

  if (privExists && pubExists) {
    const priv = fs.readFileSync(privPath, 'utf8');
    const pub = fs.readFileSync(pubPath, 'utf8');
    assertKeyPair(priv, pub, 'DISK');
    return {
      privateKeyPem: priv,
      publicKeyPem: pub,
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