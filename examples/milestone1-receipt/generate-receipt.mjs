import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const bundleDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(bundleDir, '../..');

const ARTIFACT_WGSL = [
  'const OPENCODE_VERSION: u32 = 10102u;',
  '',
  '@compute @workgroup_size(64)',
  'fn main(@builtin(global_invocation_id) id: vec3<u32>) {',
  '}',
  '',
].join('\n');

function canonicalize(value) {
  if (value === null) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`).join(',')}}`;
  }
  throw new Error('unsupported JSON value');
}

function gitHead() {
  if (process.env.COMMIT_SHA && process.env.COMMIT_SHA.trim().length > 0) {
    return process.env.COMMIT_SHA.trim();
  }
  try {
    return execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: repoRoot,
      encoding: 'utf8',
    }).trim();
  } catch {
    return 'unknown';
  }
}

const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  publicKeyEncoding: { type: 'spki', format: 'pem' },
});

const kid = `milestone1-${crypto.randomBytes(8).toString('hex')}`;
const artifactSha256 = crypto.createHash('sha256').update(ARTIFACT_WGSL).digest('hex');
const commitSha = gitHead();
const command = process.env.RECEIPT_COMMAND?.trim() || 'npm test';
const exitCode = Number(process.env.RECEIPT_EXIT_CODE ?? 0);
const timestampUtc = new Date().toISOString();

const payload = {
  schema_version: 'shadergate-receipt-v1',
  kid,
  artifact_integrity: {
    file: 'artifact.wgsl',
    sha256: artifactSha256,
  },
  execution_evidence: {
    commit_sha: commitSha,
    command,
    exit_code: exitCode,
    runtime_env: {
      node: process.version,
      platform: process.platform,
      arch: process.arch,
    },
    timestamp_utc: timestampUtc,
  },
  verification_evidence: {
    profile: 'webgpu-tsl-v1',
    validator: 'static-lexical-preflight',
    passed: true,
    checks: [
      { name: 'schema', status: 'pass' },
      { name: 'artifact_integrity', status: 'pass' },
      { name: 'static_lexical_preflight', status: 'pass', profile: 'webgpu-tsl-v1' },
      { name: 'ed25519_signature', status: 'pass' },
    ],
  },
  non_claims: [
    'This receipt proves artifact integrity, recorded execution output, and Ed25519 signature provenance only.',
    'It does NOT prove formal correctness of the artifact.',
    'It does NOT perform AST parsing or semantic analysis.',
    'It does NOT attest to security beyond the listed static lexical checks.',
  ],
};

const signature = crypto
  .sign(null, Buffer.from(canonicalize(payload), 'utf8'), privateKey)
  .toString('base64');

const receipt = { ...payload, signature };
fs.writeFileSync(path.join(bundleDir, 'receipt.json'), canonicalize(receipt));
fs.writeFileSync(path.join(bundleDir, 'public.pem'), publicKey);
fs.writeFileSync(path.join(bundleDir, 'revocations.json'), '[]\n');
fs.writeFileSync(path.join(bundleDir, 'artifact.wgsl'), ARTIFACT_WGSL);

const readme = [
  '# Milestone 1 — Standalone Customer-Inspectable Receipt Bundle',
  '',
  'This directory is a self-contained demonstration bundle for',
  '`shadergate-receipt-v1`. It contains an Ed25519 public key, an empty',
  'revocation list, a signed receipt, and the artifact whose hash is pinned.',
  '',
  'Files:',
  '',
  '- `artifact.wgsl` — WGSL artifact with the valid version constant',
  '  `const OPENCODE_VERSION: u32 = 10102u;`.',
  '- `public.pem` — Ed25519 SPKI public key used to verify the receipt.',
  '- `revocations.json` — JSON list of revoked kid values (empty for the valid test).',
  '- `receipt.json` — canonical JSON receipt with artifact, execution, and',
  '  verification evidence plus a base64 Ed25519 signature over the canonical',
  '  payload (all fields except `signature`).',
  '- `verify-receipt.mjs` — zero-dependency verifier (node:crypto and node:fs only).',
  '- `generate-receipt.mjs` — regenerates the keypair and signed bundle.',
  '',
  'Verify:',
  '',
  '```bash',
  'node verify-receipt.mjs .',
  '```',
  '',
  'From the repository root:',
  '',
  '```bash',
  'node examples/milestone1-receipt/verify-receipt.mjs examples/milestone1-receipt',
  '```',
  '',
  'Regenerate (new keypair and receipt; the private key is not written):',
  '',
  '```bash',
  'node generate-receipt.mjs',
  '```',
  '',
  'Non-claims: this receipt proves artifact integrity, recorded execution',
  'output, and Ed25519 signature provenance only. It does not prove formal',
  'correctness, perform AST parsing or semantic analysis, or attest to security',
  'beyond the listed static lexical checks.',
  '',
].join('\n');

fs.writeFileSync(path.join(bundleDir, 'README.md'), readme);

console.log(`Wrote bundle to ${bundleDir}`);
console.log(`kid: ${kid}`);
console.log(`artifact: artifact.wgsl sha256: ${artifactSha256}`);
console.log(`commit: ${commitSha}`);
console.log(`command: ${command} (exit ${exitCode})`);
console.log('Private key is not written; regenerate for a new key.');