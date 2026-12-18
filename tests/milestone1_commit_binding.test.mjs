import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const exampleDir = path.join(repoRoot, 'examples/milestone1-receipt');
const cli = path.join(exampleDir, 'verify-receipt.mjs');

function runCli(bundleDir, extraArgs = []) {
  return spawnSync(process.execPath, [cli, bundleDir, ...extraArgs], { encoding: 'utf8' });
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function cleanup(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

function canonicalizeForTest(value) {
  if (value === null) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (Array.isArray(value)) return `[${value.map((item) => canonicalizeForTest(item)).join(',')}]`;
  if (typeof value === 'object') {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalizeForTest(value[key])}`)
      .join(',')}}`;
  }
  throw new Error('unsupported JSON value');
}

function initRepo(prefix) {
  const dir = makeTempDir(prefix);
  execFileSync('git', ['init', '-q'], { cwd: dir });
  execFileSync('git', ['config', 'user.email', 'test@example.local'], { cwd: dir });
  execFileSync('git', ['config', 'user.name', 'Test'], { cwd: dir });
  return dir;
}

function commitAll(repo, message) {
  execFileSync('git', ['add', '-A'], { cwd: repo });
  execFileSync('git', ['commit', '-qm', message], { cwd: repo });
}

function makeBindingFixture() {
  const repo = initRepo('sg-bind-');
  const bundleDir = path.join(repo, 'examples/milestone1-receipt');
  fs.mkdirSync(bundleDir, { recursive: true });
  fs.copyFileSync(
    path.join(repoRoot, 'examples/milestone1-receipt/generate-receipt.mjs'),
    path.join(bundleDir, 'generate-receipt.mjs'),
  );

  // Code commit A: the artifact and support files, but no receipt yet.
  fs.copyFileSync(path.join(exampleDir, 'artifact.wgsl'), path.join(bundleDir, 'artifact.wgsl'));
  fs.copyFileSync(path.join(exampleDir, 'revocations.json'), path.join(bundleDir, 'revocations.json'));
  fs.writeFileSync(path.join(bundleDir, 'README.md'), '# code\n');
  commitAll(repo, 'code');

  // Generate the receipt at A with an explicit keypair, outside the repo.
  const keysDir = makeTempDir('sg-bind-keys-');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const privatePath = path.join(keysDir, 'private.pem');
  const publicPath = path.join(keysDir, 'public.pem');
  fs.writeFileSync(privatePath, privateKey);
  fs.writeFileSync(publicPath, publicKey);

  const outDir = makeTempDir('sg-bind-out-');
  const gen = spawnSync(
    process.execPath,
    [path.join(repoRoot, 'examples/milestone1-receipt/generate-receipt.mjs'), '--out-dir', outDir,
      '--allow-dirty',
      '--private-key', privatePath, '--public-key', publicPath,
      '--', process.execPath, '-e', 'process.exit(0)'],
    { encoding: 'utf8', cwd: repo },
  );
  assert.equal(gen.status, 0, gen.stderr || gen.stdout);

  // Metadata commit B: only receipt.json and public.pem.
  fs.copyFileSync(path.join(outDir, 'receipt.json'), path.join(bundleDir, 'receipt.json'));
  fs.copyFileSync(path.join(outDir, 'public.pem'), path.join(bundleDir, 'public.pem'));
  commitAll(repo, 'receipt metadata');

  return { repo, bundleDir, privateKey };
}

function addReceiptCommit(repo, message) {
  const keysDir = makeTempDir('sg-bind-keys-');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const privatePath = path.join(keysDir, 'private.pem');
  const publicPath = path.join(keysDir, 'public.pem');
  fs.writeFileSync(privatePath, privateKey);
  fs.writeFileSync(publicPath, publicKey);

  const outDir = makeTempDir('sg-bind-out-');
  const gen = spawnSync(
    process.execPath,
    [path.join(repo, 'examples/milestone1-receipt/generate-receipt.mjs'), '--out-dir', outDir,
      '--allow-dirty',
      '--private-key', privatePath, '--public-key', publicPath,
      '--', process.execPath, '-e', 'process.exit(0)'],
    { encoding: 'utf8', cwd: repo },
  );
  assert.equal(gen.status, 0, gen.stderr || gen.stdout);

  const bundleDir = path.join(repo, 'examples/milestone1-receipt');
  fs.copyFileSync(path.join(outDir, 'receipt.json'), path.join(bundleDir, 'receipt.json'));
  fs.copyFileSync(path.join(outDir, 'public.pem'), path.join(bundleDir, 'public.pem'));
  commitAll(repo, message);
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim();
}

function addReceiptWithExtraCommit(repo, extraRelPath, message) {
  const keysDir = makeTempDir('sg-bind-keys-');
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const privatePath = path.join(keysDir, 'private.pem');
  const publicPath = path.join(keysDir, 'public.pem');
  fs.writeFileSync(privatePath, privateKey);
  fs.writeFileSync(publicPath, publicKey);

  const outDir = makeTempDir('sg-bind-out-');
  const gen = spawnSync(
    process.execPath,
    [path.join(repo, 'examples/milestone1-receipt/generate-receipt.mjs'), '--out-dir', outDir,
      '--allow-dirty',
      '--private-key', privatePath, '--public-key', publicPath,
      '--', process.execPath, '-e', 'process.exit(0)'],
    { encoding: 'utf8', cwd: repo },
  );
  assert.equal(gen.status, 0, gen.stderr || gen.stdout);

  const bundleDir = path.join(repo, 'examples/milestone1-receipt');
  fs.copyFileSync(path.join(outDir, 'receipt.json'), path.join(bundleDir, 'receipt.json'));
  fs.copyFileSync(path.join(outDir, 'public.pem'), path.join(bundleDir, 'public.pem'));
  fs.writeFileSync(path.join(repo, extraRelPath), 'extra\n');
  commitAll(repo, message);
  return execFileSync('git', ['rev-parse', 'HEAD'], { cwd: repo, encoding: 'utf8' }).trim();
}

test('commit binding: valid receipt at HEAD~1 passes', () => {
  const result = runCli(exampleDir);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /commit binding: OK/);
});

test('commit binding: rejects a bogus commit_sha', () => {
  const { repo, bundleDir, privateKey } = makeBindingFixture();
  try {
    const receiptPath = path.join(bundleDir, 'receipt.json');
    const receipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
    receipt.execution_evidence.commit_sha = 'f'.repeat(64);

    const { signature, ...payload } = receipt;
    const sig = crypto.sign(null, Buffer.from(canonicalizeForTest(payload), 'utf8'), privateKey);
    receipt.signature = sig.toString('base64');
    fs.writeFileSync(receiptPath, canonicalizeForTest(receipt));

    const result = runCli(bundleDir, ['--allow-dirty']);
    assert.notEqual(result.status, 0);
    assert.match(`${result.stdout}${result.stderr}`, /commit binding/);
  } finally {
    cleanup(repo);
  }
});

test('commit binding: rejects a metadata commit that changes extra files', () => {
  const { repo, bundleDir } = makeBindingFixture();
  try {
    addReceiptCommit(repo, 'receipt metadata 2');
    addReceiptWithExtraCommit(repo, 'EXTRA.txt', 'receipt metadata 3 + extra');

    const result = runCli(bundleDir, ['--allow-dirty']);
    assert.notEqual(result.status, 0);
    assert.match(`${result.stdout}${result.stderr}`, /commit binding/);
    assert.match(`${result.stdout}${result.stderr}`, /non-receipt files/);
  } finally {
    cleanup(repo);
  }
});
