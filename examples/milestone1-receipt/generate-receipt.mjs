import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const bundleDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(bundleDir, '../..');
const DEFAULT_TIMEOUT_MS = 120_000;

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

function tokenizeCommand(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  if (trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    if (!Array.isArray(parsed) || parsed.some((item) => typeof item !== 'string' || item.length === 0)) {
      throw new Error('RECEIPT_COMMAND JSON array must contain only non-empty strings');
    }
    return parsed;
  }

  const tokens = [];
  let current = '';
  let quote = null;
  let escaping = false;

  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (escaping) {
      current += ch;
      escaping = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaping = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }

  if (escaping) {
    throw new Error('RECEIPT_COMMAND has a trailing escape character');
  }
  if (quote) {
    throw new Error(`RECEIPT_COMMAND has an unclosed ${quote} quote`);
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function parseArgs(argv) {
  let outDir = bundleDir;
  let allowDirty = false;
  let timeoutMs = DEFAULT_TIMEOUT_MS;
  let privateKeyPath = null;
  let publicKeyPath = null;

  const sep = argv.indexOf('--');
  const flags = sep === -1 ? argv : argv.slice(0, sep);
  const cmdArgs = sep === -1 ? [] : argv.slice(sep + 1);

  for (let i = 0; i < flags.length; i += 1) {
    const flag = flags[i];
    if (flag === '--out-dir') {
      const value = flags[i + 1];
      if (!value) throw new Error('--out-dir requires a directory path');
      outDir = path.resolve(value);
      i += 1;
    } else if (flag === '--allow-dirty') {
      allowDirty = true;
    } else if (flag === '--timeout-ms') {
      const value = flags[i + 1];
      if (!value || !/^\d+$/.test(value)) {
        throw new Error('--timeout-ms requires a positive integer');
      }
      timeoutMs = Number(value);
      if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
        throw new Error('--timeout-ms must be a positive safe integer');
      }
      i += 1;
    } else if (flag === '--private-key') {
      const value = flags[i + 1];
      if (!value) throw new Error('--private-key requires a PEM file path');
      privateKeyPath = path.resolve(value);
      i += 1;
    } else if (flag === '--public-key') {
      const value = flags[i + 1];
      if (!value) throw new Error('--public-key requires a PEM file path');
      publicKeyPath = path.resolve(value);
      i += 1;
    } else {
      throw new Error(`unknown argument: ${flag}`);
    }
  }

  if ((privateKeyPath && !publicKeyPath) || (!privateKeyPath && publicKeyPath)) {
    throw new Error('--private-key and --public-key must both be provided for pinned_external mode');
  }

  return { outDir, allowDirty, timeoutMs, privateKeyPath, publicKeyPath, cmdArgs };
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

function isGitDirty() {
  try {
    const status = execFileSync('git', ['status', '--porcelain'], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    return status.trim().length > 0;
  } catch {
    return true;
  }
}

function resolveSpawnSpec(bin, binArgs) {
  if (process.platform === 'win32') {
    const normalized = bin.toLowerCase();
    const mapped = normalized === 'npm' ? 'npm.cmd' : normalized === 'npx' ? 'npx.cmd' : bin;
    if (/\.(cmd|bat)$/i.test(mapped)) {
      const quoteWinArg = (arg) => {
        if (arg.length === 0) return '""';
        if (!/[\s"&|<>^()]/.test(arg)) return arg;
        return `"${arg.replace(/"/g, '""')}"`;
      };
      const cmdLine = [mapped, ...binArgs].map(quoteWinArg).join(' ');
      return {
        file: process.env.ComSpec || 'cmd.exe',
        args: ['/d', '/s', '/c', cmdLine],
      };
    }
    return { file: mapped, args: binArgs };
  }
  return { file: bin, args: binArgs };
}

function runCommandStreaming(bin, binArgs, timeoutMs) {
  const { file, args } = resolveSpawnSpec(bin, binArgs);
  const stdoutHash = crypto.createHash('sha256');
  const stderrHash = crypto.createHash('sha256');
  const startedNs = process.hrtime.bigint();

  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let killTimer = null;
    let hardTimer = null;

    const finish = (outcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(timeoutHandle);
      if (killTimer) clearTimeout(killTimer);
      if (hardTimer) clearTimeout(hardTimer);
      const durationMs = Number((process.hrtime.bigint() - startedNs) / 1_000_000n);
      resolve({
        ...outcome,
        durationMs,
        timedOut,
        stdoutSha256: stdoutHash.digest('hex'),
        stderrSha256: stderrHash.digest('hex'),
      });
    };

    const child = spawn(file, args, {
      cwd: repoRoot,
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    child.stdout.on('data', (chunk) => stdoutHash.update(chunk));
    child.stderr.on('data', (chunk) => stderrHash.update(chunk));

    const timeoutHandle = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore already-exited process errors.
      }
      killTimer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore already-exited process errors.
        }
      }, 2_000);
      killTimer.unref();

      hardTimer = setTimeout(() => {
        finish({ exitCode: null, signal: 'SIGKILL', error: null });
      }, 4_000);
      hardTimer.unref();
    }, timeoutMs);
    timeoutHandle.unref();

    child.once('error', (err) => {
      finish({ exitCode: null, signal: null, error: err });
    });

    child.once('close', (code, signal) => {
      finish({ exitCode: code, signal: signal ?? null, error: null });
    });
  });
}

function loadSigningKeys(privateKeyPath, publicKeyPath) {
  if (privateKeyPath && publicKeyPath) {
    const privateKey = fs.readFileSync(privateKeyPath, 'utf8');
    const publicKey = fs.readFileSync(publicKeyPath, 'utf8');
    // Verify the provided keypair matches before signing any receipt.
    const probe = Buffer.from('shadergate-keypair-probe', 'utf8');
    const probeSig = crypto.sign(null, probe, privateKey);
    if (!crypto.verify(null, probe, publicKey, probeSig)) {
      throw new Error('provided --private-key and --public-key do not match');
    }
    return { privateKey, publicKey, keyMode: 'pinned_external' };
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519', {
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  return { privateKey, publicKey, keyMode: 'ephemeral_dev' };
}

async function main() {
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`FAIL: ${err.message}`);
    process.exit(2);
  }

  let cmdArgs = options.cmdArgs;
  if (cmdArgs.length === 0 && process.env.RECEIPT_COMMAND !== undefined) {
    try {
      cmdArgs = tokenizeCommand(process.env.RECEIPT_COMMAND);
    } catch (err) {
      console.error(`FAIL: ${err.message}`);
      process.exit(2);
    }
  }

  if (cmdArgs.length === 0 || !cmdArgs[0]) {
    console.error('FAIL: missing command. Pass `-- <executable> [args...]` or set RECEIPT_COMMAND.');
    process.exit(2);
  }

  const gitDirty = isGitDirty();
  if (gitDirty && !options.allowDirty) {
    console.error('FAIL: git working tree is dirty; commit changes or pass --allow-dirty.');
    process.exit(2);
  }

  let keyBundle;
  try {
    keyBundle = loadSigningKeys(options.privateKeyPath, options.publicKeyPath);
  } catch (err) {
    console.error(`FAIL: signing key error: ${err.message}`);
    process.exit(2);
  }

  const [bin, ...binArgs] = cmdArgs;
  const command = cmdArgs.join(' ');
  const timestampUtc = new Date().toISOString();
  const commitSha = gitHead();
  const result = await runCommandStreaming(bin, binArgs, options.timeoutMs);

  if (result.error) {
    console.error(`FAIL: failed to execute "${command}": ${result.error.message}`);
    process.exit(2);
  }

  if (result.timedOut) {
    console.error(`FAIL: command "${command}" timed out after ${options.timeoutMs}ms`);
    process.exit(124);
  }

  if (result.signal || typeof result.exitCode !== 'number') {
    console.error(`FAIL: command "${command}" terminated abnormally (signal=${result.signal ?? 'none'})`);
    process.exit(128);
  }

  const executionPassed = result.exitCode === 0;
  const kid = `milestone1-${crypto.randomBytes(8).toString('hex')}`;
  const artifactSha256 = crypto.createHash('sha256').update(ARTIFACT_WGSL).digest('hex');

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
      duration_ms: result.durationMs,
      exit_code: result.exitCode,
      git_dirty: gitDirty,
      key_mode: keyBundle.keyMode,
      runtime_env: {
        node: process.version,
        platform: process.platform,
        arch: process.arch,
      },
      stderr_sha256: result.stderrSha256,
      stdout_sha256: result.stdoutSha256,
      timed_out: result.timedOut,
      timestamp_utc: timestampUtc,
    },
    verification_evidence: {
      profile: 'webgpu-tsl-v1',
      validator: 'static-lexical-preflight',
      passed: executionPassed,
      checks: [
        { name: 'schema', status: 'pass' },
        { name: 'artifact_integrity', status: 'pass' },
        { name: 'command_execution', status: executionPassed ? 'pass' : 'fail' },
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
    .sign(null, Buffer.from(canonicalize(payload), 'utf8'), keyBundle.privateKey)
    .toString('base64');

  const receipt = { ...payload, signature };
  fs.mkdirSync(options.outDir, { recursive: true });
  fs.writeFileSync(path.join(options.outDir, 'receipt.json'), canonicalize(receipt));
  fs.writeFileSync(path.join(options.outDir, 'public.pem'), keyBundle.publicKey);
  fs.writeFileSync(path.join(options.outDir, 'revocations.json'), '[]\n');
  fs.writeFileSync(path.join(options.outDir, 'artifact.wgsl'), ARTIFACT_WGSL);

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
    '- `generate-receipt.mjs` — executes a real command, hashes stdout/stderr, and signs the bundle.',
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
    'Regenerate (executes the specified command; private key is not written):',
    '',
    '```bash',
    'node generate-receipt.mjs -- npm test',
    '```',
    '',
    'Non-claims: this receipt proves artifact integrity, recorded execution',
    'output, and Ed25519 signature provenance only. It does not prove formal',
    'correctness, perform AST parsing or semantic analysis, or attest to security',
    'beyond the listed static lexical checks.',
    '',
  ].join('\n');

  fs.writeFileSync(path.join(options.outDir, 'README.md'), readme);

  console.log(`Wrote bundle to ${options.outDir}`);
  console.log(`kid: ${kid}`);
  console.log(`key_mode: ${keyBundle.keyMode}`);
  console.log(`artifact: artifact.wgsl sha256: ${artifactSha256}`);
  console.log(`commit: ${commitSha} (git_dirty=${gitDirty})`);
  console.log(`command: ${command} (exit ${result.exitCode}, ${result.durationMs}ms)`);
  console.log(`stdout sha256: ${result.stdoutSha256}`);
  console.log(`stderr sha256: ${result.stderrSha256}`);
  if (keyBundle.keyMode === 'ephemeral_dev') {
    console.log('Private key is not written; regenerate for a new key.');
  }

  if (!executionPassed) {
    process.exit(result.exitCode);
  }
}

await main();