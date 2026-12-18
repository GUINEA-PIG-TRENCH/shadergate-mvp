import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const exampleDir = path.join(repoRoot, 'examples/milestone1-receipt');
const cli = path.join(exampleDir, 'verify-receipt.mjs');
const generatorCli = path.join(exampleDir, 'generate-receipt.mjs');
const bundleFiles = ['public.pem', 'revocations.json', 'receipt.json', 'artifact.wgsl'];

function runCli(bundleDir, extraArgs = []) {
  return spawnSync(process.execPath, [cli, bundleDir, ...extraArgs], { encoding: 'utf8' });
}

function runGenerator(args = [], envOverrides = {}) {
  const env = { ...process.env, ...envOverrides };
  if (!('RECEIPT_COMMAND' in envOverrides)) {
    delete env.RECEIPT_COMMAND;
  }
  return spawnSync(process.execPath, [generatorCli, ...args], {
    encoding: 'utf8',
    env,
  });
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function copyBundle() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-m1-'));
  for (const file of bundleFiles) {
    fs.copyFileSync(path.join(exampleDir, file), path.join(tmpDir, file));
  }
  return tmpDir;
}

function makeTempDir(prefix = 'sg-p1-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function cleanup(dir) {
  fs.rmSync(dir, { recursive: true, force: true });
}

test('Milestone 1: valid receipt bundle passes the standalone verifier', () => {
  const result = runCli(exampleDir);
  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /PASS: receipt verified/);
});

test('Milestone 1: one-byte receipt tamper fails verification', () => {
  const dir = copyBundle();
  try {
    const receiptPath = path.join(dir, 'receipt.json');
    const raw = fs.readFileSync(receiptPath, 'utf8');
    const tampered = raw.replace(/"kid":"([^"]*)"/, (_match, kid) => `"kid":"${kid.charAt(0).toUpperCase()}${kid.slice(1)}"`);
    assert.notEqual(tampered, raw);
    fs.writeFileSync(receiptPath, tampered);

    const result = runCli(dir);
    assert.notEqual(result.status, 0);
    assert.match(`${result.stdout}${result.stderr}`, /FAIL:/);
  } finally {
    cleanup(dir);
  }
});

test('Milestone 1: revoking the receipt kid fails verification', () => {
  const dir = copyBundle();
  try {
    const receipt = JSON.parse(fs.readFileSync(path.join(dir, 'receipt.json'), 'utf8'));
    const revocationsPath = path.join(dir, 'revocations.json');
    const revocations = JSON.parse(fs.readFileSync(revocationsPath, 'utf8'));
    revocations.push(receipt.kid);
    fs.writeFileSync(revocationsPath, JSON.stringify(revocations));

    const result = runCli(dir);
    assert.notEqual(result.status, 0);
    const output = `${result.stdout}${result.stderr}`;
    assert.match(output, /FAIL:/);
    assert.match(output, /revoked/i);
  } finally {
    cleanup(dir);
  }
});

test('Priority 1: missing or empty command exits 2 and writes no bundle files', () => {
  const outDir = makeTempDir('sg-p1-missing-');
  try {
    const missing = runGenerator(['--out-dir', outDir]);
    assert.equal(missing.status, 2, missing.stderr || missing.stdout);
    assert.equal(fs.existsSync(path.join(outDir, 'receipt.json')), false);

    const blank = runGenerator(['--out-dir', outDir], { RECEIPT_COMMAND: '   ' });
    assert.equal(blank.status, 2, blank.stderr || blank.stdout);
    assert.equal(fs.existsSync(path.join(outDir, 'receipt.json')), false);
  } finally {
    cleanup(outDir);
  }
});

test('Priority 1: passing command writes valid receipt with streamed sha256 digests and passes verifier', () => {
  const outDir = makeTempDir('sg-p1-pass-');
  try {
    const gen = runGenerator([
      '--out-dir',
      outDir,
      '--allow-dirty',
      '--',
      process.execPath,
      '-e',
      "process.stdout.write('ok');process.stderr.write('warn')",
    ]);
    assert.equal(gen.status, 0, gen.stderr || gen.stdout);

    const receipt = JSON.parse(fs.readFileSync(path.join(outDir, 'receipt.json'), 'utf8'));
    assert.equal(receipt.execution_evidence.exit_code, 0);
    assert.equal(receipt.execution_evidence.stdout_sha256, sha256Hex('ok'));
    assert.equal(receipt.execution_evidence.stderr_sha256, sha256Hex('warn'));
    assert.equal(receipt.execution_evidence.timed_out, false);
    assert.equal(receipt.execution_evidence.key_mode, 'ephemeral_dev');
    assert.equal(typeof receipt.execution_evidence.duration_ms, 'number');
    assert.ok(receipt.execution_evidence.duration_ms >= 0);
    assert.equal(receipt.verification_evidence.passed, true);

    const verify = runCli(outDir, ['--allow-dirty']);
    assert.equal(verify.status, 0, verify.stderr || verify.stdout);
    assert.match(verify.stdout, /PASS: receipt verified/);

    if (receipt.execution_evidence.git_dirty) {
      const strictVerify = runCli(outDir);
      assert.notEqual(strictVerify.status, 0);
      assert.match(`${strictVerify.stdout}${strictVerify.stderr}`, /dirty/i);
    }
  } finally {
    cleanup(outDir);
  }
});

test('Priority 1: failing command propagates exit 7, hashes stderr, records passed=false, and fails verifier', () => {
  const outDir = makeTempDir('sg-p1-fail-');
  try {
    const gen = runGenerator([
      '--out-dir',
      outDir,
      '--allow-dirty',
      '--',
      process.execPath,
      '-e',
      "process.stderr.write('boom');process.exit(7)",
    ]);
    assert.equal(gen.status, 7, gen.stderr || gen.stdout);

    const receipt = JSON.parse(fs.readFileSync(path.join(outDir, 'receipt.json'), 'utf8'));
    assert.equal(receipt.execution_evidence.exit_code, 7);
    assert.equal(receipt.execution_evidence.stderr_sha256, sha256Hex('boom'));
    assert.equal(receipt.execution_evidence.stdout_sha256, sha256Hex(''));
    assert.equal(receipt.execution_evidence.timed_out, false);
    assert.equal(receipt.verification_evidence.passed, false);
    const execCheck = receipt.verification_evidence.checks.find((c) => c.name === 'command_execution');
    assert.ok(execCheck);
    assert.equal(execCheck.status, 'fail');

    const verify = runCli(outDir, ['--allow-dirty']);
    assert.notEqual(verify.status, 0);
    assert.match(`${verify.stdout}${verify.stderr}`, /FAIL:/);
  } finally {
    cleanup(outDir);
  }
});

test('Priority 1: tampered stdout_sha256 fails verification', () => {
  const outDir = makeTempDir('sg-p1-tamper-');
  try {
    const gen = runGenerator([
      '--out-dir',
      outDir,
      '--allow-dirty',
      '--',
      process.execPath,
      '-e',
      "process.stdout.write('hello')",
    ]);
    assert.equal(gen.status, 0, gen.stderr || gen.stdout);

    const receiptPath = path.join(outDir, 'receipt.json');
    const raw = fs.readFileSync(receiptPath, 'utf8');
    const tampered = raw.replace(
      /"stdout_sha256":"([a-f0-9]{64})"/,
      (_match, hex) => `"stdout_sha256":"${hex[0] === 'a' ? 'b' : 'a'}${hex.slice(1)}"`,
    );
    assert.notEqual(tampered, raw);
    fs.writeFileSync(receiptPath, tampered);

    const verify = runCli(outDir, ['--allow-dirty']);
    assert.notEqual(verify.status, 0);
    assert.match(`${verify.stdout}${verify.stderr}`, /FAIL:/);
  } finally {
    cleanup(outDir);
  }
});

test('Priority 1: timeout kills process and fails closed with exit 124', () => {
  const outDir = makeTempDir('sg-p1-timeout-');
  try {
    const gen = runGenerator([
      '--out-dir',
      outDir,
      '--allow-dirty',
      '--timeout-ms',
      '150',
      '--',
      process.execPath,
      '-e',
      'setTimeout(() => {}, 10000)',
    ]);
    assert.equal(gen.status, 124, gen.stderr || gen.stdout);
    assert.match(`${gen.stdout}${gen.stderr}`, /timed out/i);
    assert.equal(fs.existsSync(path.join(outDir, 'receipt.json')), false);
  } finally {
    cleanup(outDir);
  }
});

test('Priority 1: dirty-tree gate rejects without --allow-dirty', () => {
  const outDir = makeTempDir('sg-p1-dirty-');
  const sentinelPath = path.join(repoRoot, `.sg-dirty-probe-${process.pid}-${Date.now()}.tmp`);
  try {
    fs.writeFileSync(sentinelPath, 'dirty');
    const gen = runGenerator([
      '--out-dir',
      outDir,
      '--',
      process.execPath,
      '-e',
      'process.exit(0)',
    ]);
    assert.equal(gen.status, 2, gen.stderr || gen.stdout);
    assert.match(`${gen.stdout}${gen.stderr}`, /dirty/i);
    assert.equal(fs.existsSync(path.join(outDir, 'receipt.json')), false);
  } finally {
    fs.rmSync(sentinelPath, { force: true });
    cleanup(outDir);
  }
});