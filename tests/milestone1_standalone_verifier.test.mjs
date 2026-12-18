import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const exampleDir = path.join(repoRoot, 'examples/milestone1-receipt');
const cli = path.join(exampleDir, 'verify-receipt.mjs');
const bundleFiles = ['public.pem', 'revocations.json', 'receipt.json', 'artifact.wgsl'];

function runCli(bundleDir) {
  return spawnSync(process.execPath, [cli, bundleDir], { encoding: 'utf8' });
}

function copyBundle() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-m1-'));
  for (const file of bundleFiles) {
    fs.copyFileSync(path.join(exampleDir, file), path.join(tmpDir, file));
  }
  return tmpDir;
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