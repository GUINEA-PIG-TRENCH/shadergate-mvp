#!/usr/bin/env node
/**
 * ShaderGate OpenCode v1.1.2 Fail-Closed Lifecycle Hook, Review Packet Emitter, & CLI Runner
 * Subcommands: pre-invocation | pre-tool-use | post-tool-use | stop-gate | validate <file...>
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { validateOpenCodeV112 } from './opencode_v112_check.mjs';

const GATE_ID = 'shadergate-opencode-v1.1.2';
const DEFAULT_DEADLINE_MS = 5000;
const STDIN_TIMEOUT_MS = 1500;
const GIT_TIMEOUT_MS = 5000;
const MAX_FILE_BYTES = 512 * 1024;
const SNIFF_BYTES = 4096;
const MAX_VIOLATION_FILES = 10;
const MAX_ERRORS_PER_FILE = 10;

const MAX_DIFF_BYTES = 128 * 1024;  // 128 KB cap for inline diff
const MAX_STDOUT_BYTES = 64 * 1024; // 64 KB cap for inline test stdout
const EMPTY_GIT_TREE_SHA = '4b825dc642cb6eb9a060e54bf8d69288fbee4904';

const EXCLUDED_SEGMENTS = new Set(['node_modules', '.git', 'tests', 'validators']);
const EXCLUDED_EXTENSIONS = new Set([
  '.md', '.txt', '.json', '.yaml', '.yml', '.html', '.css', '.svg', '.png',
]);
const CATEGORY_A_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.tsl']);
const CATEGORY_B_EXTENSIONS = new Set(['.wgsl', '.glsl', '.vert', '.frag', '.comp']);
const EXCLUDED_BASENAMES = new Set(['opencode_v112_check.mjs', 'stop_hook.mjs']);

const SECRET_EXTENSIONS = new Set(['pem', 'key', 'p12', 'pfx']);
const SECRET_PATH_PATTERNS = [
  /(^|\/)stripe[-_]license\.mjs$/i,
  /(^|\/)secrets?\./i,
];

const TEST_OR_VALIDATOR_PATTERNS = [
  /(^|\/)tests?\//i,
  /\.test\.[cm]?[jt]sx?$/i,
  /\.spec\.[cm]?[jt]sx?$/i,
  /(^|\/)opencode_v112_check\.mjs$/i,
  /(^|\/)stop_hook\.mjs$/i,
];

const TEST_COMMAND_RE = /\b(npm\s+test|vitest|pytest|node\s+--test)\b/i;

const OPENCODE_DIRECTIVE_RE = /^\s*(?:\/\/|\*)\s*@opencode-module\b/m;
const OPENCODE_EXPORT_RE =
  /^\s*export\s+(?:const|function|async\s+function)\s+(?:SHADER_MANIFEST|createHardenedPbrMaterial)\b/m;

const FILE_EDIT_TOOLS = new Set([
  'write_file',
  'edit_file',
  'write_to_file',
  'replace_file_content',
  'multi_replace_file_content',
  'multi_edit',
  'apply_patch',
]);

let stdoutEmitted = false;
function emitJson(obj) {
  if (stdoutEmitted) return;
  stdoutEmitted = true;
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function normalizePosix(filePath) {
  return String(filePath ?? '').replace(/\\/g, '/');
}

function dedupeKey(absPath) {
  const resolved = path.resolve(absPath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function sha256Text(text) {
  return sha256Buffer(Buffer.from(text, 'utf8'));
}

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`)
      .join(',') +
    '}'
  );
}

function isSecretPath(posixPath) {
  const normalized = normalizePosix(posixPath);
  const base = path.posix.basename(normalized).toLowerCase();
  const dotEnvPrefix = '.' + 'env';
  if (base === dotEnvPrefix || base.startsWith(dotEnvPrefix + '.')) {
    return true;
  }
  const ext = path.posix.extname(base).slice(1);
  if (SECRET_EXTENSIONS.has(ext)) {
    return true;
  }
  return SECRET_PATH_PATTERNS.some((re) => re.test(normalized));
}

function boundText(raw, maxBytes) {
  const normalized = String(raw ?? '').replace(/\r\n/g, '\n');
  const buf = Buffer.from(normalized, 'utf8');
  const fullSha = sha256Buffer(buf);
  if (buf.byteLength <= maxBytes) {
    return { text: normalized, byte_length: buf.byteLength, truncated: false, sha256: fullSha };
  }
  const clipped = buf.subarray(0, maxBytes).toString('utf8');
  return { text: clipped, byte_length: buf.byteLength, truncated: true, sha256: fullSha };
}

function atomicWrite(targetPath, content) {
  const tmpPath = `${targetPath}.${process.pid}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, 'utf8');
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup errors.
    }
    throw err;
  }
}

function getPluginRoot() {
  if (process.env.PLUGIN_ROOT) {
    return path.resolve(process.env.PLUGIN_ROOT);
  }
  return path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
}

function isInsideDir(absPath, dirPath) {
  if (!dirPath) return false;
  const resolvedFile = path.resolve(absPath);
  const resolvedDir = path.resolve(dirPath);
  const cmpFile = process.platform === 'win32' ? resolvedFile.toLowerCase() : resolvedFile;
  const cmpDir = process.platform === 'win32' ? resolvedDir.toLowerCase() : resolvedDir;
  const rel = path.relative(cmpDir, cmpFile);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function toDisplayPath(absPath, cwd) {
  if (cwd && isInsideDir(absPath, cwd)) {
    return normalizePosix(path.relative(path.resolve(cwd), path.resolve(absPath)));
  }
  return normalizePosix(path.resolve(absPath));
}

function getTurnLogPath(payload) {
  const stateDir = payload?.artifactDirectoryPath
    ? path.join(payload.artifactDirectoryPath, 'scratch')
    : (process.env.PLUGIN_DATA || os.tmpdir());
  const convKey = String(payload?.conversationId || payload?.transcriptPath || 'default');
  const hash = sha256Text(convKey).slice(0, 16);
  return path.join(stateDir, `shadergate_turn_${hash}.jsonl`);
}

function appendTurnEvent(logPath, event) {
  fs.mkdirSync(path.dirname(logPath), { recursive: true });
  fs.appendFileSync(logPath, JSON.stringify(event) + '\n', 'utf8');
}

function clearTurnLog(logPath) {
  try {
    fs.rmSync(logPath, { force: true });
  } catch {
    // Ignore cleanup errors.
  }
}

function readTurnLog(logPath) {
  let raw = '';
  try {
    raw = fs.readFileSync(logPath, 'utf8');
  } catch {
    return [];
  }
  const events = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      events.push(JSON.parse(trimmed));
    } catch {
      // Ignore malformed/partial lines.
    }
  }
  return events;
}

function readStdinWithTimeout(timeoutMs = STDIN_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      process.stdin.pause();
      reject(new Error('STDIN_TIMEOUT'));
    }, timeoutMs);
    timer.unref();

    process.stdin.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
    process.stdin.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    process.stdin.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

function parseDeadlineMs() {
  const raw = process.env.SHADERGATE_DEADLINE_MS;
  if (raw === undefined || raw === '') return DEFAULT_DEADLINE_MS;
  const parsed = Number(raw);
  if (Number.isInteger(parsed) && parsed >= 0) return parsed;
  return DEFAULT_DEADLINE_MS;
}

function runGit(repoRoot, args, maxBuffer = 10 * 1024 * 1024) {
  return execFileSync('git', args, {
    cwd: repoRoot,
    encoding: 'utf8',
    timeout: GIT_TIMEOUT_MS,
    maxBuffer,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function getGitTopLevel(cwd) {
  if (!cwd) return null;
  try {
    const out = runGit(cwd, ['rev-parse', '--show-toplevel'], 1024 * 1024).trim();
    if (!out) return null;
    const resolved = path.resolve(out);
    // Never escape os.tmpdir() into an unrelated ancestor .git (e.g. home dir repo)
    if (isInsideDir(cwd, os.tmpdir()) && !isInsideDir(resolved, os.tmpdir())) {
      return null;
    }
    return resolved;
  } catch {
    return null;
  }
}

function parsePorcelainZ(porcelainOut) {
  const results = [];
  const tokens = porcelainOut.split('\0');
  let i = 0;
  while (i < tokens.length) {
    const entry = tokens[i++];
    if (!entry || entry.length < 4) continue;
    const x = entry[0];
    const y = entry[1];
    const relFile = entry.slice(3);

    // In porcelain v1 -z mode, renames/copies emit: XY NEW\0OLD\0
    if (x === 'R' || x === 'C' || y === 'R' || y === 'C') {
      i += 1;
    }

    results.push({ x, y, relFile });
  }
  return results;
}

function captureGitDirtyEntries(topLevel) {
  const entries = {};
  if (!topLevel) return entries;
  let out = '';
  try {
    out = runGit(topLevel, ['status', '--porcelain=v1', '-z', '-uall'], 1024 * 1024);
  } catch {
    return entries;
  }

  for (const { x, y, relFile } of parsePorcelainZ(out)) {
    if (x === 'D' || y === 'D') continue;
    const absPath = path.resolve(topLevel, relFile);
    const ext = path.extname(absPath).toLowerCase();
    if (!CATEGORY_A_EXTENSIONS.has(ext) && !CATEGORY_B_EXTENSIONS.has(ext)) {
      continue;
    }

    try {
      const st = fs.statSync(absPath);
      if (!st.isFile()) continue;
      entries[dedupeKey(absPath)] = {
        path: absPath,
        mtimeMs: Math.trunc(st.mtimeMs),
        size: st.size,
      };
    } catch {
      // Ignore vanished files.
    }
  }
  return entries;
}

function hashFileRaw(repoRoot, posixRelPath) {
  const abs = path.resolve(repoRoot, posixRelPath);
  if (!fs.existsSync(abs)) {
    return { path: posixRelPath, status: 'deleted', bytes: 0, sha256: null };
  }
  const stat = fs.statSync(abs);
  if (!stat.isFile()) {
    return { path: posixRelPath, status: 'non_file', bytes: 0, sha256: null };
  }
  const buf = fs.readFileSync(abs);
  return {
    path: posixRelPath,
    status: 'present',
    bytes: buf.byteLength,
    sha256: sha256Buffer(buf),
  };
}

function renderClaudeMarkdown(envelope) {
  const { packet_sha256, payload } = envelope;
  const flagLines = payload.red_flags.length
    ? payload.red_flags
        .map(
          (f) =>
            `- **${f.code}**: ${f.detail}${f.paths.length ? ` (${f.paths.join(', ')})` : ''}`
        )
        .join('\n')
    : '- None';

  const hashRows = payload.file_hashes.length
    ? payload.file_hashes
        .map((f) => `| \`${f.path}\` | ${f.status} | ${f.bytes} | \`${f.sha256 ?? 'null'}\` |`)
        .join('\n')
    : '| _(none)_ | - | 0 | - |';

  return [
    `# Claude Adversarial Review Packet (\`${packet_sha256.slice(0, 12)}\`)`,
    '',
    `- **Packet SHA-256 (canonical payload):** \`${packet_sha256}\``,
    `- **Branch / HEAD:** \`${payload.repo.branch}\` @ \`${payload.repo.head_commit}\``,
    `- **Redacted Secret Paths:** ${
      payload.redacted_paths.length
        ? payload.redacted_paths.map((p) => `\`${p}\``).join(', ')
        : 'None'
    }`,
    '',
    '## Adversarial Audit Instructions',
    'Treat the builder (Antigravity/Gemini) as untrusted. Inspect the diff, hashes, and test stdout below for:',
    '1. Weakened assertions or dropped negative controls in modified test files.',
    '2. Fail-open leaks, silent skips, or missing error paths.',
    '3. Unverified claims not backed by the captured test stdout.',
    '',
    '## Automatic Red Flags',
    flagLines,
    '',
    '## File SHA-256 Manifest',
    '| Path | Status | Bytes | SHA-256 |',
    '| :--- | :--- | ---: | :--- |',
    hashRows,
    '',
    `## Test Evidence (\`${payload.test_evidence.command ?? 'none'}\`, exit: \`${
      payload.test_evidence.exit_code ?? 'null'
    }\`, sha256: \`${payload.test_evidence.stdout.sha256}\`)`,
    '```text',
    payload.test_evidence.stdout.text || '(no stdout captured)',
    '```',
    '',
    `## Git Diff (sha256: \`${payload.git_diff.sha256}\`, truncated: \`${payload.git_diff.truncated}\`)`,
    '```diff',
    payload.git_diff.text || '(empty diff)',
    '```',
    '',
  ].join('\n');
}

/**
 * Builds and atomically writes a deterministic Claude adversarial review packet.
 * @param {object} opts
 * @param {string} opts.repoRoot - Workspace root containing .git
 * @param {string[]} [opts.touchedFiles] - Repo-relative or absolute paths touched this turn
 * @param {object|null} [opts.testRun] - { command, exitCode, stdout, stderr } captured from turn ledger
 * @param {object} [opts.gateSummary] - Validator summary from the passing Stop gate
 * @param {string} [opts.outDir] - Defaults to <repoRoot>/.shadergate/review-packets
 */
export function emitClaudeReviewPacket({
  repoRoot,
  touchedFiles = [],
  testRun = null,
  gateSummary = {},
  outDir = process.env.SHADERGATE_PACKET_DIR ||
    path.join(repoRoot, '.shadergate', 'review-packets'),
}) {
  const rootAbs = path.resolve(repoRoot);

  let headCommit = 'UNBORN_HEAD';
  let hasHead = true;
  try {
    headCommit = runGit(rootAbs, ['rev-parse', 'HEAD']).trim();
  } catch {
    hasHead = false;
  }

  let branch = 'HEAD';
  try {
    branch = runGit(rootAbs, ['symbolic-ref', '--short', 'HEAD']).trim();
  } catch {
    if (hasHead) {
      branch = runGit(rootAbs, ['rev-parse', '--abbrev-ref', 'HEAD']).trim();
    }
  }

  // Collect union of turn-touched files and NUL-delimited git status entries
  const porcelain = runGit(rootAbs, ['status', '--porcelain=v1', '-z', '-uall']);
  const gitDirty = parsePorcelainZ(porcelain).map((e) => e.relFile);

  const normalizedSet = new Set();
  for (const rawPath of [...touchedFiles, ...gitDirty]) {
    if (!rawPath) continue;
    const rel = path.isAbsolute(rawPath) ? path.relative(rootAbs, rawPath) : rawPath;
    const posix = normalizePosix(rel).replace(/^\.\//, '');
    if (!posix || posix.startsWith('../') || posix.startsWith('.shadergate/')) continue;
    normalizedSet.add(posix);
  }

  const allPaths = [...normalizedSet].sort();
  const redactedPaths = allPaths.filter(isSecretPath);
  const inspectablePaths = allPaths.filter((p) => !isSecretPath(p));

  // Build git diff excluding secret paths
  const diffBase = hasHead ? 'HEAD' : EMPTY_GIT_TREE_SHA;
  const diffArgs = ['diff', '--no-color', '--unified=3', diffBase, '--', ...inspectablePaths];
  const rawDiff = inspectablePaths.length > 0 ? runGit(rootAbs, diffArgs) : '';
  const diffBlock = boundText(rawDiff, MAX_DIFF_BYTES);

  // Hash raw bytes of every inspectable file
  const fileHashes = inspectablePaths.map((p) => hashFileRaw(rootAbs, p));

  // Capture test evidence
  const hasTestStdout = Boolean(
    testRun && typeof testRun.stdout === 'string' && testRun.stdout.trim().length > 0
  );
  const stdoutBlock = boundText(testRun?.stdout ?? '', MAX_STDOUT_BYTES);
  const stderrBlock = boundText(testRun?.stderr ?? '', MAX_STDOUT_BYTES);

  // Automatic adversarial red flags
  const redFlags = [];
  const modifiedTests = inspectablePaths.filter((p) =>
    TEST_OR_VALIDATOR_PATTERNS.some((re) => re.test(p))
  );
  if (modifiedTests.length > 0) {
    redFlags.push({
      code: 'TESTS_OR_VALIDATOR_MODIFIED',
      detail: 'Executor modified test or validator files; verify negative controls were not weakened.',
      paths: modifiedTests,
    });
  }
  if (!hasTestStdout) {
    redFlags.push({
      code: 'NO_TEST_STDOUT_CAPTURED',
      detail: 'No test stdout was captured in the turn ledger; verify tests actually executed.',
      paths: [],
    });
  }
  if (testRun && testRun.exitCode !== 0) {
    redFlags.push({
      code: 'NONZERO_TEST_EXIT',
      detail: `Captured test command exited with code ${testRun.exitCode}.`,
      paths: [],
    });
  }
  if (diffBlock.truncated || stdoutBlock.truncated) {
    redFlags.push({
      code: 'PAYLOAD_TRUNCATED',
      detail: 'Diff or test stdout exceeded inline cap; verify full artifact against recorded sha256.',
      paths: [],
    });
  }

  // Strictly deterministic payload (no timestamps, no random IDs)
  const payload = {
    schema: 'gpt.claude-review-packet.v1',
    repo: {
      branch,
      head_commit: headCommit,
    },
    gate_summary: gateSummary,
    red_flags: redFlags,
    redacted_paths: redactedPaths,
    file_hashes: fileHashes,
    git_diff: diffBlock,
    test_evidence: {
      command: testRun?.command ?? null,
      exit_code: testRun?.exitCode ?? null,
      stdout: stdoutBlock,
      stderr: stderrBlock,
    },
  };

  const canonicalPayload = canonicalJson(payload);
  const packetSha256 = sha256Text(canonicalPayload);
  const shortId = packetSha256.slice(0, 12);

  const envelope = {
    packet_sha256: packetSha256,
    emitted_at: new Date().toISOString(),
    payload,
  };

  fs.mkdirSync(outDir, { recursive: true });

  const jsonPath = path.join(outDir, `review_packet_${shortId}.json`);
  const mdPath = path.join(outDir, `review_packet_${shortId}.md`);
  const latestJsonPath = path.join(outDir, 'latest.json');

  atomicWrite(jsonPath, JSON.stringify(envelope, null, 2) + '\n');
  atomicWrite(latestJsonPath, JSON.stringify(envelope, null, 2) + '\n');
  atomicWrite(mdPath, renderClaudeMarkdown(envelope));

  return {
    packet_sha256: packetSha256,
    json_path: jsonPath,
    markdown_path: mdPath,
    red_flags: redFlags.map((f) => f.code),
  };
}

function extractTargetPath(args) {
  if (!args || typeof args !== 'object') return null;
  const candidate =
    args.TargetFile ??
    args.targetFile ??
    args.Path ??
    args.path ??
    args.AbsolutePath ??
    args.absolutePath ??
    args.filePath ??
    args.file_path ??
    null;
  return typeof candidate === 'string' && candidate.trim().length > 0 ? candidate.trim() : null;
}

function isExcludedPath(absPath, cwd, pluginRoot) {
  if (isInsideDir(absPath, pluginRoot)) return true;

  const base = path.basename(absPath).toLowerCase();
  if (EXCLUDED_BASENAMES.has(base)) return true;

  const ext = path.extname(absPath).toLowerCase();
  if (EXCLUDED_EXTENSIONS.has(ext)) return true;

  const relPosix = cwd && isInsideDir(absPath, cwd)
    ? normalizePosix(path.relative(path.resolve(cwd), path.resolve(absPath)))
    : normalizePosix(path.resolve(absPath));
  const lowerRel = relPosix.toLowerCase();

  if (lowerRel === 'plugins/shadergate' || lowerRel.startsWith('plugins/shadergate/')) {
    return true;
  }

  const segments = lowerRel.split('/').filter(Boolean);
  for (const seg of segments) {
    if (EXCLUDED_SEGMENTS.has(seg)) return true;
  }

  return false;
}

function readHeadBytes(absPath, maxBytes = SNIFF_BYTES) {
  const fd = fs.openSync(absPath, 'r');
  try {
    const buf = Buffer.alloc(maxBytes);
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
    return buf.subarray(0, bytesRead).toString('utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function classifyRelevantFile(absPath, cwd, pluginRoot, forceDirectMode = false) {
  if (!forceDirectMode && isExcludedPath(absPath, cwd, pluginRoot)) {
    return null;
  }

  const ext = path.extname(absPath).toLowerCase();
  if (CATEGORY_B_EXTENSIONS.has(ext)) {
    return 'raw-shader-bindings';
  }
  if (!CATEGORY_A_EXTENSIONS.has(ext)) {
    return null;
  }

  if (forceDirectMode) {
    return 'opencode-v1.1.2';
  }

  const relPosix = cwd && isInsideDir(absPath, cwd)
    ? normalizePosix(path.relative(path.resolve(cwd), path.resolve(absPath)))
    : normalizePosix(path.resolve(absPath));
  const segments = relPosix.toLowerCase().split('/').filter(Boolean);
  if (segments.includes('shaders')) {
    return 'opencode-v1.1.2';
  }

  const head = readHeadBytes(absPath, SNIFF_BYTES);
  if (OPENCODE_DIRECTIVE_RE.test(head) || OPENCODE_EXPORT_RE.test(head)) {
    return 'opencode-v1.1.2';
  }
  return null;
}

function validateFileByMode(absPath, mode, displayPath) {
  let st;
  try {
    st = fs.statSync(absPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return { skipped: true, violation: null };
    }
    throw err;
  }

  if (!st.isFile()) {
    return { skipped: true, violation: null };
  }

  if (st.size > MAX_FILE_BYTES) {
    return {
      skipped: false,
      violation: {
        file: displayPath,
        mode,
        opencodeVersion: null,
        errors: ['Shader file exceeds 512 KB validation limit (FILE_TOO_LARGE)'],
      },
    };
  }

  const source = fs.readFileSync(absPath, 'utf8');
  const ext = path.extname(absPath).toLowerCase();
  const kind = ext === '.wgsl' ? 'wgsl' : 'js';
  const result = validateOpenCodeV112(source, { kind });

  if (mode === 'opencode-v1.1.2') {
    if (result.valid) {
      return { skipped: false, violation: null };
    }
    return {
      skipped: false,
      violation: {
        file: displayPath,
        mode,
        opencodeVersion: result.opencodeVersion,
        errors: result.errors.slice(0, MAX_ERRORS_PER_FILE),
      },
    };
  }

  // Category B: raw shader files (.wgsl, .glsl, .vert, .frag, .comp)
  const hasDirective = /@opencode-module\b/.test(source);
  const filteredErrors = result.errors.filter(
    (errMsg) =>
      errMsg.startsWith('Deprecated WebGPU/GLSL binding detected (') ||
      errMsg === 'Shader source must be a non-empty string' ||
      (hasDirective && errMsg.startsWith('OpenCode module version mismatch:'))
  );

  if (filteredErrors.length === 0) {
    return { skipped: false, violation: null };
  }

  return {
    skipped: false,
    violation: {
      file: displayPath,
      mode,
      opencodeVersion: result.opencodeVersion,
      errors: filteredErrors.slice(0, MAX_ERRORS_PER_FILE),
    },
  };
}

function buildBlockedDiagnostic(checkedCount, allViolations) {
  const truncated =
    allViolations.length > MAX_VIOLATION_FILES ||
    allViolations.some((v) => v.errors.length >= MAX_ERRORS_PER_FILE);
  return {
    gate: GATE_ID,
    status: 'blocked',
    checkedCount,
    failedCount: allViolations.length,
    truncated,
    violations: allViolations.slice(0, MAX_VIOLATION_FILES),
    hint: 'Fix the OpenCode v1.1.2 violations above before completing the turn.',
  };
}

function buildErrorDiagnostic(errorCodeOrMsg, checkedCount = 0, violations = []) {
  const sanitized = String(errorCodeOrMsg || 'UNKNOWN_ERROR').replace(/\s+/g, ' ').slice(0, 240);
  const isDeadline = sanitized === 'DEADLINE_EXCEEDED';
  return {
    gate: GATE_ID,
    status: 'error',
    error: sanitized,
    checkedCount,
    failedCount: violations.length,
    violations: violations.slice(0, MAX_VIOLATION_FILES),
    hint: isDeadline
      ? 'Validation exceeded the hook deadline; narrow shader changes or run manual validation.'
      : 'Inspect shader files and re-run validation.',
  };
}

async function handlePreInvocation() {
  try {
    const raw = await readStdinWithTimeout();
    if (!raw.trim()) {
      emitJson({});
      return;
    }
    const payload = JSON.parse(raw);
    if (payload.invocationNum === 0) {
      clearTurnLog(getTurnLogPath(payload));
    }
  } catch {
    // Always fail-open on PreInvocation.
  }
  emitJson({});
}

async function handlePreToolUse() {
  try {
    const raw = await readStdinWithTimeout();
    if (!raw.trim()) {
      emitJson({});
      return;
    }
    const payload = JSON.parse(raw);
    const logPath = getTurnLogPath(payload);
    const existing = readTurnLog(logPath);
    if (!existing.some((e) => e.type === 'git_baseline')) {
      const topLevel = getGitTopLevel(payload.cwd);
      const entries = topLevel ? captureGitDirtyEntries(topLevel) : {};
      appendTurnEvent(logPath, { type: 'git_baseline', topLevel, entries });
    }
  } catch {
    // Never block PreToolUse on run_command.
  }
  emitJson({});
}

async function handlePostToolUse() {
  try {
    const raw = await readStdinWithTimeout();
    if (!raw.trim()) {
      emitJson({});
      return;
    }
    const payload = JSON.parse(raw);
    const toolName = payload.toolCall?.name ?? '';
    const args = payload.toolCall?.args ?? {};
    const logPath = getTurnLogPath(payload);

    if (toolName === 'run_command') {
      const command = String(args.CommandLine ?? args.command ?? args.cmd ?? '');
      if (TEST_COMMAND_RE.test(command)) {
        const exitCode =
          typeof payload.exitCode === 'number'
            ? payload.exitCode
            : typeof payload.toolResult?.exitCode === 'number'
              ? payload.toolResult.exitCode
              : payload.error
                ? 1
                : 0;
        const stdout = String(payload.stdout ?? payload.toolResult?.stdout ?? '');
        const stderr = String(
          payload.stderr ?? payload.toolResult?.stderr ?? (payload.error ? String(payload.error) : '')
        );
        appendTurnEvent(logPath, { type: 'test_run', command, exitCode, stdout, stderr });
      }
      if (!payload.error) {
        appendTurnEvent(logPath, { type: 'shell' });
      }
      emitJson({});
      return;
    }

    if (payload.error) {
      emitJson({});
      return;
    }

    if (FILE_EDIT_TOOLS.has(toolName)) {
      const rawTarget = extractTargetPath(args);
      if (rawTarget) {
        const resolved = payload.cwd ? path.resolve(payload.cwd, rawTarget) : path.resolve(rawTarget);
        appendTurnEvent(logPath, { type: 'edit', path: resolved });
      } else {
        appendTurnEvent(logPath, { type: 'shell' });
      }
    }
  } catch {
    // Always fail-open on PostToolUse.
  }
  emitJson({});
}

async function handleStopGate() {
  const startMs = Date.now();
  const deadlineMs = parseDeadlineMs();
  let continuationActive = false;
  let checkedCount = 0;
  const violations = [];

  const watchdog = setTimeout(() => {
    if (continuationActive) {
      emitJson({});
    } else {
      emitJson({
        decision: 'continue',
        reason: JSON.stringify(buildErrorDiagnostic('DEADLINE_EXCEEDED', checkedCount, violations)),
      });
    }
    process.exit(0);
  }, Math.max(deadlineMs, 10));
  watchdog.unref();

  let payload;
  try {
    const raw = await readStdinWithTimeout();
    if (!raw.trim()) {
      clearTimeout(watchdog);
      emitJson({});
      return;
    }
    payload = JSON.parse(raw);
  } catch {
    // Cannot verify continuationActive if stdin is unparseable -> fail-open to avoid infinite loop.
    clearTimeout(watchdog);
    emitJson({});
    return;
  }

  continuationActive = payload.continuationActive === true;
  const logPath = getTurnLogPath(payload);

  try {
    if (continuationActive) {
      clearTurnLog(logPath);
      clearTimeout(watchdog);
      emitJson({});
      return;
    }

    if (payload.terminationReason && payload.terminationReason !== 'NO_TOOL_CALL') {
      clearTurnLog(logPath);
      clearTimeout(watchdog);
      emitJson({});
      return;
    }

    const events = readTurnLog(logPath);
    const candidateMap = new Map();
    let sawShell = false;
    let baseline = null;
    let lastCapturedTestRun = null;

    for (const ev of events) {
      if (ev.type === 'edit' && typeof ev.path === 'string') {
        const abs = path.resolve(ev.path);
        candidateMap.set(dedupeKey(abs), abs);
      } else if (ev.type === 'shell') {
        sawShell = true;
      } else if (ev.type === 'git_baseline' && !baseline) {
        baseline = ev;
      } else if (ev.type === 'test_run') {
        lastCapturedTestRun = {
          command: ev.command,
          exitCode: ev.exitCode,
          stdout: ev.stdout,
          stderr: ev.stderr,
        };
      }
    }

    if (sawShell && payload.cwd) {
      const topLevel = baseline ? baseline.topLevel : getGitTopLevel(payload.cwd);
      if (topLevel) {
        const baselineEntries = baseline?.entries ?? {};
        const currentEntries = captureGitDirtyEntries(topLevel);
        for (const [key, cur] of Object.entries(currentEntries)) {
          const prev = baselineEntries[key];
          if (!prev || prev.mtimeMs !== cur.mtimeMs || prev.size !== cur.size) {
            candidateMap.set(key, cur.path);
          }
        }
      }
    }

    if (candidateMap.size === 0) {
      clearTurnLog(logPath);
      clearTimeout(watchdog);
      emitJson({});
      return;
    }

    const pluginRoot = getPluginRoot();
    const touchedFiles = [...candidateMap.values()];

    for (const absPath of touchedFiles) {
      if (Date.now() - startMs >= deadlineMs) {
        clearTimeout(watchdog);
        emitJson({
          decision: 'continue',
          reason: JSON.stringify(buildErrorDiagnostic('DEADLINE_EXCEEDED', checkedCount, violations)),
        });
        return;
      }

      let mode;
      try {
        mode = classifyRelevantFile(absPath, payload.cwd, pluginRoot, false);
      } catch (err) {
        if (err && err.code === 'ENOENT') {
          continue;
        }
        throw err;
      }

      if (!mode) continue;

      const displayPath = toDisplayPath(absPath, payload.cwd);
      const outcome = validateFileByMode(absPath, mode, displayPath);
      if (outcome.skipped) continue;
      checkedCount += 1;
      if (outcome.violation) {
        violations.push(outcome.violation);
      }
    }

    if (violations.length > 0) {
      clearTimeout(watchdog);
      emitJson({
        decision: 'continue',
        reason: JSON.stringify(buildBlockedDiagnostic(checkedCount, violations)),
      });
      return;
    }

    // All shader validations passed; emit deterministic Claude review packet when inside a git repo.
    const packetRepoRoot = baseline?.topLevel ?? getGitTopLevel(payload.cwd);
    if (checkedCount > 0 && packetRepoRoot) {
      try {
        const packet = emitClaudeReviewPacket({
          repoRoot: packetRepoRoot,
          touchedFiles,
          testRun: lastCapturedTestRun,
          gateSummary: {
            checked_files: checkedCount,
            passed: true,
          },
        });
        process.stderr.write(
          `[shadergate] Claude review packet emitted: ${packet.markdown_path} (sha256=${packet.packet_sha256})\n`
        );
      } catch (err) {
        clearTimeout(watchdog);
        emitJson({
          decision: 'continue',
          reason: JSON.stringify(
            buildErrorDiagnostic(
              `REVIEW_PACKET_EMIT_FAILED: ${err?.message || String(err)}`,
              checkedCount,
              violations
            )
          ),
        });
        return;
      }
    }

    clearTimeout(watchdog);
    clearTurnLog(logPath);
    emitJson({});
  } catch (err) {
    clearTimeout(watchdog);
    if (continuationActive) {
      clearTurnLog(logPath);
      emitJson({});
      return;
    }
    emitJson({
      decision: 'continue',
      reason: JSON.stringify(buildErrorDiagnostic(err?.message || String(err), checkedCount, violations)),
    });
  }
}

function handleManualValidate(fileArgs) {
  if (!fileArgs || fileArgs.length === 0) {
    process.stderr.write('Usage: node stop_hook.mjs validate <file1> [file2 ...]\n');
    process.exit(2);
  }

  const cwd = process.cwd();
  const pluginRoot = getPluginRoot();
  let checkedCount = 0;
  const violations = [];

  for (const rawFile of fileArgs) {
    const absPath = path.resolve(cwd, rawFile);
    const displayPath = toDisplayPath(absPath, cwd);
    if (!fs.existsSync(absPath)) {
      checkedCount += 1;
      violations.push({
        file: displayPath,
        mode: 'opencode-v1.1.2',
        opencodeVersion: null,
        errors: ['File not found (FILE_NOT_FOUND)'],
      });
      continue;
    }

    const mode = classifyRelevantFile(absPath, cwd, pluginRoot, true) || 'opencode-v1.1.2';
    const outcome = validateFileByMode(absPath, mode, displayPath);
    if (outcome.skipped) continue;
    checkedCount += 1;
    if (outcome.violation) {
      violations.push(outcome.violation);
    }
  }

  const summary = {
    gate: GATE_ID,
    status: violations.length === 0 ? 'passed' : 'blocked',
    checkedCount,
    failedCount: violations.length,
    truncated: violations.length > MAX_VIOLATION_FILES,
    violations: violations.slice(0, MAX_VIOLATION_FILES),
  };

  process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
  process.exit(violations.length === 0 ? 0 : 1);
}

async function main() {
  const [subcommand, ...rest] = process.argv.slice(2);
  switch (subcommand) {
    case 'pre-invocation':
      await handlePreInvocation();
      break;
    case 'pre-tool-use':
      await handlePreToolUse();
      break;
    case 'post-tool-use':
      await handlePostToolUse();
      break;
    case 'stop-gate':
      await handleStopGate();
      break;
    case 'validate':
      handleManualValidate(rest);
      break;
    default:
      process.stderr.write(
        'Usage: node stop_hook.mjs <pre-invocation|pre-tool-use|post-tool-use|stop-gate|validate>\n'
      );
      process.exit(2);
  }
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectRun) {
  main();
}
