import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const cliArgs = process.argv.slice(2);
let bundleDir = null;
let allowDirty = false;
let skipCommitBinding = false;

for (const arg of cliArgs) {
  if (arg === '--allow-dirty') {
    allowDirty = true;
  } else if (arg === '--skip-commit-binding') {
    skipCommitBinding = true;
  } else if (!arg.startsWith('-') && !bundleDir) {
    bundleDir = arg;
  } else {
    console.log(`FAIL: unknown argument: ${arg}`);
    process.exit(2);
  }
}

if (!bundleDir) {
  console.log('FAIL: usage: node verify-receipt.mjs <bundle-dir> [--allow-dirty]');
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
if (typeof execution.stdout_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(execution.stdout_sha256)) {
  fail('execution_evidence.stdout_sha256 must be 64 lowercase hex characters');
}
if (typeof execution.stderr_sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(execution.stderr_sha256)) {
  fail('execution_evidence.stderr_sha256 must be 64 lowercase hex characters');
}
if (typeof execution.duration_ms !== 'number' || !Number.isFinite(execution.duration_ms) || execution.duration_ms < 0) {
  fail('execution_evidence.duration_ms must be a non-negative finite number');
}
if (execution.timed_out !== false) {
  fail(`execution timed_out is ${execution.timed_out}, expected false`);
}
if (execution.exit_code !== 0) fail(`execution exit_code is ${execution.exit_code}, expected 0`);
if (typeof execution.git_dirty !== 'boolean') {
  fail('execution_evidence.git_dirty must be a boolean');
}
if (execution.git_dirty && !allowDirty) {
  fail('receipt was generated from a dirty git working tree (pass --allow-dirty to permit)');
}
if (execution.key_mode !== 'ephemeral_dev' && execution.key_mode !== 'pinned_external') {
  fail(`invalid execution_evidence.key_mode: ${execution.key_mode}`);
}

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

if (!skipCommitBinding) {
  const repoRoot = path.resolve(root, '../..');
  let head;
  try {
    head = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
    execFileSync('git', ['-C', repoRoot, 'cat-file', '-e', `${execution.commit_sha}^{commit}`], { stdio: 'ignore' });
  } catch {
    fail('commit binding: bundle is not in a git work tree, or receipt commit does not exist');
  }

  if (execution.commit_sha === head) {
    // Receipt is bound to the current commit.
  } else {
    let parent;
    try {
      parent = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD~1'], { encoding: 'utf8' }).trim();
    } catch {
      fail(`commit binding: receipt commit ${execution.commit_sha} is not HEAD (${head}) and HEAD has no parent`);
    }
    if (execution.commit_sha !== parent) {
      fail(`commit binding: receipt commit ${execution.commit_sha} does not match HEAD (${head}) or HEAD~1 (${parent})`);
    }
    const changed = execFileSync('git', ['-C', repoRoot, 'diff', '--name-only', `${parent}..${head}`], { encoding: 'utf8' })
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);
    const allowed = new Set([
      'examples/milestone1-receipt/receipt.json',
      'examples/milestone1-receipt/public.pem',
    ]);
    if (changed.length === 0) fail('commit binding: HEAD~1..HEAD is empty; expected a receipt metadata commit');
    const extra = changed.filter((file) => !allowed.has(file));
    if (extra.length > 0) fail(`commit binding: HEAD~1..HEAD includes non-receipt files: ${extra.join(', ')}`);
  }
  console.log(`commit binding: OK (${execution.commit_sha} -> HEAD ${head})`);
}

console.log('PASS: receipt verified');
console.log(`kid: ${receipt.kid}`);
console.log(`key_mode: ${execution.key_mode}`);
console.log(`artifact: ${artifact.file} sha256: ${artifact.sha256}`);
console.log('signature: Ed25519 valid');
console.log('revocations: none');
console.log(`execution: ${execution.command} (exit ${execution.exit_code}, ${execution.duration_ms}ms) at ${execution.timestamp_utc}`);
console.log(`stdout sha256: ${execution.stdout_sha256}`);
console.log(`stderr sha256: ${execution.stderr_sha256}`);
console.log(`commit: ${execution.commit_sha} (git_dirty=${execution.git_dirty})`);
process.exit(0);