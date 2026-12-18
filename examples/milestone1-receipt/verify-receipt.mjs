import crypto from 'node:crypto';
import fs from 'node:fs';

const bundleDir = process.argv[2];
if (!bundleDir) {
  console.log('FAIL: usage: node verify-receipt.mjs <bundle-dir>');
  process.exit(2);
}

const root = bundleDir.replace(/\/+$/, '');
const read = (name) => fs.readFileSync(`${root}/${name}`, 'utf8');

function fail(reason) {
  console.log(`FAIL: ${reason}`);
  process.exit(1);
}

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

let rawReceipt;
let receipt;
let publicPem;
let revocations;

try {
  rawReceipt = read('receipt.json');
  receipt = JSON.parse(rawReceipt);
  publicPem = read('public.pem');
  revocations = JSON.parse(read('revocations.json'));
} catch (err) {
  fail(`unreadable bundle: ${err.message}`);
}

if (rawReceipt !== canonicalize(receipt)) {
  fail('receipt.json is not canonical JSON');
}

if (receipt.schema_version !== 'shadergate-receipt-v1') {
  fail('unsupported schema_version');
}

if (typeof receipt.kid !== 'string' || receipt.kid.length === 0) {
  fail('missing kid');
}

if (typeof receipt.signature !== 'string' || receipt.signature.length === 0) {
  fail('missing signature');
}

const { signature, ...payload } = receipt;
let signatureValid = false;
try {
  signatureValid = crypto.verify(
    null,
    Buffer.from(canonicalize(payload), 'utf8'),
    publicPem,
    Buffer.from(signature, 'base64'),
  );
} catch {
  signatureValid = false;
}
if (!signatureValid) fail('Ed25519 signature verification failed');

if (!Array.isArray(revocations)) fail('revocations.json must be a JSON array');
if (revocations.includes(receipt.kid)) fail(`kid revoked: ${receipt.kid}`);

const artifact = receipt.artifact_integrity;
if (!artifact || typeof artifact.file !== 'string' || artifact.file.length === 0) {
  fail('missing artifact_integrity.file');
}
if (typeof artifact.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(artifact.sha256)) {
  fail('artifact_integrity.sha256 must be 64 lowercase hex characters');
}

let artifactBytes;
try {
  artifactBytes = fs.readFileSync(`${root}/${artifact.file}`);
} catch {
  fail(`artifact not found: ${artifact.file}`);
}
const actualSha = crypto.createHash('sha256').update(artifactBytes).digest('hex');
if (actualSha !== artifact.sha256) fail('artifact sha256 mismatch');

const execution = receipt.execution_evidence;
if (!execution || typeof execution !== 'object') fail('missing execution_evidence');
for (const key of ['commit_sha', 'command', 'runtime_env', 'timestamp_utc']) {
  if (execution[key] === undefined || execution[key] === null || execution[key] === '') {
    fail(`missing execution_evidence.${key}`);
  }
}
if (execution.exit_code !== 0) fail(`execution exit_code is ${execution.exit_code}, expected 0`);

const verification = receipt.verification_evidence;
if (!verification || typeof verification !== 'object') fail('missing verification_evidence');
if (verification.passed !== true) fail('verification_evidence.passed is not true');
if (verification.profile !== 'webgpu-tsl-v1') fail('unexpected verification profile');
if (verification.validator !== 'static-lexical-preflight') {
  fail('unexpected verification validator');
}
if (!Array.isArray(verification.checks) || verification.checks.length === 0) {
  fail('verification_evidence.checks must be a non-empty array');
}

if (!Array.isArray(receipt.non_claims) || receipt.non_claims.length === 0) {
  fail('non_claims must be a non-empty array');
}
const nonClaimsText = receipt.non_claims.join(' ').toLowerCase();
for (const phrase of ['formal correctness', 'ast', 'security']) {
  if (!nonClaimsText.includes(phrase)) fail(`non_claims missing required caveat: ${phrase}`);
}

console.log('PASS: receipt verified');
console.log(`kid: ${receipt.kid}`);
console.log(`artifact: ${artifact.file} sha256: ${artifact.sha256}`);
console.log('signature: Ed25519 valid');
console.log('revocations: none');
console.log(`execution: ${execution.command} (exit ${execution.exit_code}) at ${execution.timestamp_utc}`);
console.log(`commit: ${execution.commit_sha}`);
process.exit(0);