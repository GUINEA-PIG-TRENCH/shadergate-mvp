import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { emitClaudeReviewPacket } from '../../plugins/shadergate/lib/stop_hook.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');
const PLUGIN_ROOT = path.join(REPO_ROOT, 'plugins', 'shadergate');
const CANONICAL_VALIDATOR = path.join(REPO_ROOT, 'src', 'validators', 'opencode_v112_check.mjs');
const BUNDLED_VALIDATOR = path.join(PLUGIN_ROOT, 'lib', 'opencode_v112_check.mjs');
const VALID_SHADER_PATH = path.join(REPO_ROOT, 'src', 'shaders', 'hardened_pbr_tsl.js');

const EXPECTED_BUNDLE_FILES = [
  'README.md',
  'hooks.json',
  'lib/opencode_v112_check.mjs',
  'lib/stop_hook.mjs',
  'plugin.json',
  'rules/AGENTS.md',
  'skills/shadergate-opencode-v112/SKILL.md',
].sort();

const FORBIDDEN_PATTERNS = [
  { label: 'api/', regex: /api\// },
  { label: 'stripe-license', regex: /stripe-license/ },
  { label: 'shader-preflight', regex: /shader-preflight/ },
  { label: 'server.mjs', regex: /server\.mjs/ },
  { label: 'whsec_', regex: /whsec_/ },
  { label: 'privateKey', regex: /privateKey/ },
  { label: '.env file reference', regex: /(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_-]+)?\b/ },
  { label: '.pem file reference', regex: /\.pem\b/i },
  { label: '.key file reference', regex: /\.key\b/i },
  { label: 'http://', regex: /http:\/\// },
  { label: 'https://', regex: /https:\/\// },
];

const ALLOWED_PLUGIN_KEYS = new Set([
  'name',
  'displayName',
  'version',
  'description',
  'logo',
  'suggestedPrompts',
  'author',
  'homepage',
  'repository',
  'disabled',
]);

async function walkRelativeFiles(rootDir, baseDir = rootDir) {
  const entries = await fs.readdir(rootDir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(rootDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await walkRelativeFiles(full, baseDir)));
    } else if (entry.isFile()) {
      files.push(path.relative(baseDir, full).replace(/\\/g, '/'));
    }
  }
  return files.sort();
}

function runHook(subcommand, payload, { pluginData, extraEnv = {}, rawInput = null } = {}) {
  const input = rawInput !== null ? rawInput : JSON.stringify(payload);
  const res = spawnSync('node', ['./lib/stop_hook.mjs', subcommand], {
    cwd: PLUGIN_ROOT,
    input,
    encoding: 'utf8',
    env: {
      ...process.env,
      PLUGIN_ROOT,
      PLUGIN_DATA: pluginData,
      ...extraEnv,
    },
    timeout: 8000,
    windowsHide: true,
  });

  assert.equal(res.error, undefined, `Hook spawn error: ${res.error?.message}`);
  assert.equal(res.status, 0, `Expected exit 0 for ${subcommand}, got ${res.status}: ${res.stderr}`);
  const parsed = JSON.parse(res.stdout.trim());
  const keys = Object.keys(parsed);
  if (subcommand === 'stop-gate') {
    for (const k of keys) {
      assert.ok(k === 'decision' || k === 'reason', `Unexpected Stop protojson key: ${k}`);
    }
  } else {
    assert.deepEqual(parsed, {}, `Expected empty JSON object for ${subcommand}`);
  }
  return parsed;
}

async function withTempWorkspace(fn) {
  const tmpBase = await fs.mkdtemp(path.join(os.tmpdir(), 'shadergate-plugin-test-'));
  const workspace = path.join(tmpBase, 'workspace');
  const pluginData = path.join(tmpBase, 'plugin-data');
  await fs.mkdir(workspace, { recursive: true });
  await fs.mkdir(pluginData, { recursive: true });
  try {
    return await fn({ tmpBase, workspace, pluginData });
  } finally {
    await fs.rm(tmpBase, { recursive: true, force: true });
  }
}

test('Packaging boundary: strict 7-file allowlist, zero server/secret tokens, and byte-for-byte validator parity', async () => {
  const actualFiles = await walkRelativeFiles(PLUGIN_ROOT);
  assert.deepEqual(actualFiles, EXPECTED_BUNDLE_FILES);

  for (const rel of actualFiles) {
    const content = await fs.readFile(path.join(PLUGIN_ROOT, rel), 'utf8');
    for (const { label, regex } of FORBIDDEN_PATTERNS) {
      assert.equal(
        regex.test(content),
        false,
        `Forbidden pattern "${label}" found in bundled file ${rel}`
      );
    }
  }

  // Static code checks on bundled lib/*.mjs
  for (const libFile of ['lib/opencode_v112_check.mjs', 'lib/stop_hook.mjs']) {
    const code = await fs.readFile(path.join(PLUGIN_ROOT, libFile), 'utf8');
    assert.equal(code.includes('../..'), false, `Parent escape import in ${libFile}`);
    for (const bannedApi of ['node:http', 'node:https', 'node:net', 'node:tls', 'fetch(', 'createHmac', 'generateKeyPair', 'crypto.sign']) {
      assert.equal(code.includes(bannedApi), false, `Forbidden API "${bannedApi}" in ${libFile}`);
    }
  }

  // Byte-for-byte parity between canonical and bundled validator
  const [canonicalBuf, bundledBuf] = await Promise.all([
    fs.readFile(CANONICAL_VALIDATOR),
    fs.readFile(BUNDLED_VALIDATOR),
  ]);
  assert.ok(canonicalBuf.equals(bundledBuf), 'Bundled opencode_v112_check.mjs must match canonical source byte-for-byte');
});

test('Manifest, hooks.json, AGENTS.md, and SKILL.md structural contracts', async () => {
  const manifest = JSON.parse(await fs.readFile(path.join(PLUGIN_ROOT, 'plugin.json'), 'utf8'));
  assert.equal(manifest.name, 'shadergate');
  for (const key of Object.keys(manifest)) {
    assert.ok(ALLOWED_PLUGIN_KEYS.has(key), `Unexpected plugin.json key: ${key}`);
  }
  assert.equal(Array.isArray(manifest.suggestedPrompts), true);
  assert.equal(manifest.suggestedPrompts.length, 3);

  const hooks = JSON.parse(await fs.readFile(path.join(PLUGIN_ROOT, 'hooks.json'), 'utf8'));
  const gate = hooks['shadergate-opencode-gate'];
  assert.ok(gate && gate.enabled === true);
  assert.ok(Array.isArray(gate.PreInvocation) && gate.PreInvocation.length === 1);
  assert.ok(Array.isArray(gate.PreToolUse) && gate.PreToolUse.length === 1);
  assert.ok(Array.isArray(gate.PostToolUse) && gate.PostToolUse.length === 1);
  assert.ok(Array.isArray(gate.Stop) && gate.Stop.length === 1);

  const agentsBuf = await fs.readFile(path.join(PLUGIN_ROOT, 'rules', 'AGENTS.md'));
  assert.ok(agentsBuf.length < 4096, 'rules/AGENTS.md must be under 4 KB');
  assert.equal(agentsBuf.toString('utf8').trimStart().startsWith('---'), false, 'Plugin rules/AGENTS.md must not contain YAML frontmatter');

  const skillText = await fs.readFile(path.join(PLUGIN_ROOT, 'skills', 'shadergate-opencode-v112', 'SKILL.md'), 'utf8');
  assert.ok(skillText.startsWith('---\n') || skillText.startsWith('---\r\n'), 'SKILL.md must start with YAML frontmatter');
  assert.ok(skillText.includes('name: shadergate-opencode-v112'));
  assert.ok(skillText.includes('description:'));
});

test('Stop hook no-op: pure Q&A, doc edits, non-shader callers, and validator self-exclusion', async () => {
  await withTempWorkspace(async ({ workspace, pluginData }) => {
    const convId = 'conv-noop-001';

    // 1. Pure Q&A
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    assert.deepEqual(
      runHook('stop-gate', { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' }, { pluginData }),
      {}
    );

    // 2. Doc-only edit (write_to_file README.md)
    const readmePath = path.join(workspace, 'README.md');
    await fs.writeFile(readmePath, '# Docs with @stage(fragment) example\n', 'utf8');
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'write_to_file', args: { TargetFile: readmePath } } },
      { pluginData }
    );
    assert.deepEqual(
      runHook('stop-gate', { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' }, { pluginData }),
      {}
    );

    // 3. Non-shader caller importing createHardenedPbrMaterial
    const appPath = path.join(workspace, 'src', 'app.js');
    await fs.mkdir(path.dirname(appPath), { recursive: true });
    await fs.writeFile(appPath, "import { createHardenedPbrMaterial } from './shaders/hardened_pbr_tsl.js';\nconsole.log(createHardenedPbrMaterial);\n", 'utf8');
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'edit_file', args: { Path: appPath } } },
      { pluginData }
    );
    assert.deepEqual(
      runHook('stop-gate', { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' }, { pluginData }),
      {}
    );

    // 4. Validator self-exclusion
    const valCopy = path.join(workspace, 'src', 'validators', 'opencode_v112_check.mjs');
    await fs.mkdir(path.dirname(valCopy), { recursive: true });
    await fs.copyFile(CANONICAL_VALIDATOR, valCopy);
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'edit_file', args: { Path: valCopy } } },
      { pluginData }
    );
    assert.deepEqual(
      runHook('stop-gate', { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' }, { pluginData }),
      {}
    );
  });
});

test('Stop hook negative & positive controls (Category A TSL + debounce + loop/cancel guards)', async () => {
  await withTempWorkspace(async ({ workspace, pluginData }) => {
    const convId = 'conv-tsl-001';
    const validShader = await fs.readFile(VALID_SHADER_PATH, 'utf8');
    const invalidShader = validShader.replace(
      'return {',
      '@stage(fragment) texture2D(uMap, vUv)\n  return {'
    );

    const shaderPath = path.join(workspace, 'src', 'shaders', 'pbr_tsl.js');
    await fs.mkdir(path.dirname(shaderPath), { recursive: true });
    await fs.writeFile(shaderPath, invalidShader, 'utf8');

    // Negative control via replace_file_content + TargetFile + PreInvocation(1) debounce check
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'replace_file_content', args: { TargetFile: shaderPath } } },
      { pluginData }
    );
    // invocationNum === 1 must NOT wipe turn state
    runHook('pre-invocation', { conversationId: convId, invocationNum: 1, cwd: workspace }, { pluginData });

    const blocked = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData }
    );
    assert.equal(blocked.decision, 'continue');
    const diag = JSON.parse(blocked.reason);
    assert.equal(diag.gate, 'shadergate-opencode-v1.1.2');
    assert.equal(diag.status, 'blocked');
    assert.equal(diag.checkedCount, 1);
    assert.equal(diag.failedCount, 1);
    assert.equal(diag.violations[0].file, 'src/shaders/pbr_tsl.js');
    assert.equal(diag.violations[0].mode, 'opencode-v1.1.2');
    assert.ok(diag.violations[0].errors.some((e) => e.includes('legacy_wgsl_stage_attr')));
    assert.ok(diag.violations[0].errors.some((e) => e.includes('legacy_glsl_texture2d')));

    // Infinite-loop guard: continuationActive === true must allow stop
    const loopGuarded = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: true, terminationReason: 'NO_TOOL_CALL' },
      { pluginData }
    );
    assert.deepEqual(loopGuarded, {});

    // Cancel guard: terminationReason === USER_CANCELED must allow stop
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'edit_file', args: { Path: shaderPath } } },
      { pluginData }
    );
    const canceled = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'USER_CANCELED' },
      { pluginData }
    );
    assert.deepEqual(canceled, {});

    // Positive control: valid shader edit passes cleanly
    await fs.writeFile(shaderPath, validShader, 'utf8');
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'edit_file', args: { Path: shaderPath } } },
      { pluginData }
    );
    const passed = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData }
    );
    assert.deepEqual(passed, {});
  });
});

test('Stop hook Category B raw .wgsl (valid passes without JS exports; deprecated binding blocks)', async () => {
  await withTempWorkspace(async ({ workspace, pluginData }) => {
    const convId = 'conv-wgsl-001';
    const wgslPath = path.join(workspace, 'kernels', 'erosion.wgsl');
    await fs.mkdir(path.dirname(wgslPath), { recursive: true });

    // Valid for the static lexical preflight: non-comment version declaration,
        // no JS exports, no deprecated bindings.
        await fs.writeFile(
          wgslPath,
          'opencodeVersion = "1.1.2"\n@compute @workgroup_size(64)\nfn main(@builtin(global_invocation_id) id: vec3<u32>) {}\n',
          'utf8',
        );
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'write_file', args: { Path: wgslPath } } },
      { pluginData }
    );
    assert.deepEqual(
      runHook('stop-gate', { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' }, { pluginData }),
      {}
    );

    // Invalid WGSL with deprecated @stage(fragment)
    await fs.writeFile(wgslPath, '@stage(fragment)\nfn fs_main() -> @location(0) vec4<f32> { return vec4<f32>(1.0); }\n', 'utf8');
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'edit_file', args: { Path: wgslPath } } },
      { pluginData }
    );
    const blocked = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData }
    );
    assert.equal(blocked.decision, 'continue');
    const diag = JSON.parse(blocked.reason);
    assert.equal(diag.violations[0].mode, 'raw-shader-bindings');
    assert.ok(diag.violations[0].errors.some((e) => e.includes('legacy_wgsl_stage_attr')));
  });
});

test('Stop hook edge cases: ENOENT deleted file, >512 KB FILE_TOO_LARGE, deadline, malformed stdin, and CLI validate', async () => {
  await withTempWorkspace(async ({ workspace, pluginData }) => {
    const convId = 'conv-edge-001';

    // 1. Deleted file before Stop -> silently ignored
    const tempShader = path.join(workspace, 'src', 'shaders', 'ephemeral.js');
    await fs.mkdir(path.dirname(tempShader), { recursive: true });
    await fs.writeFile(tempShader, 'broken', 'utf8');
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'write_file', args: { Path: tempShader } } },
      { pluginData }
    );
    await fs.unlink(tempShader);
    assert.deepEqual(
      runHook('stop-gate', { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' }, { pluginData }),
      {}
    );

    // 2. Oversized shader (> 512 KB) -> fail-closed FILE_TOO_LARGE
    const bigShader = path.join(workspace, 'src', 'shaders', 'huge.wgsl');
    await fs.writeFile(bigShader, '// ' + 'x'.repeat(525 * 1024), 'utf8');
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'write_file', args: { Path: bigShader } } },
      { pluginData }
    );
    const bigRes = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData }
    );
    assert.equal(bigRes.decision, 'continue');
    const bigDiag = JSON.parse(bigRes.reason);
    assert.ok(bigDiag.violations[0].errors.some((e) => e.includes('FILE_TOO_LARGE')));

    // 3. Deadline exceeded -> fail-closed DEADLINE_EXCEEDED
    const deadlineRes = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData, extraEnv: { SHADERGATE_DEADLINE_MS: '0' } }
    );
    assert.equal(deadlineRes.decision, 'continue');
    const deadlineDiag = JSON.parse(deadlineRes.reason);
    assert.equal(deadlineDiag.status, 'error');
    assert.equal(deadlineDiag.error, 'DEADLINE_EXCEEDED');

    // 4. Malformed stdin JSON -> fails open to prevent infinite loop
    const malformedRes = runHook('stop-gate', null, { pluginData, rawInput: '{not-valid-json' });
    assert.deepEqual(malformedRes, {});

    // 5. Manual CLI validate subcommand (pass -> 0, fail -> 1, unknown -> 2)
    const cliPass = spawnSync('node', [path.join(PLUGIN_ROOT, 'lib', 'stop_hook.mjs'), 'validate', VALID_SHADER_PATH], {
      cwd: workspace,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(cliPass.status, 0);
    assert.equal(JSON.parse(cliPass.stdout).status, 'passed');

    const badWgsl = path.join(workspace, 'bad_cli.wgsl');
    await fs.writeFile(badWgsl, '@stage(vertex) fn main() {}\n', 'utf8');
    const cliFail = spawnSync('node', [path.join(PLUGIN_ROOT, 'lib', 'stop_hook.mjs'), 'validate', badWgsl], {
      cwd: workspace,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(cliFail.status, 1);
    assert.equal(JSON.parse(cliFail.stdout).status, 'blocked');

    const cliUnknown = spawnSync('node', [path.join(PLUGIN_ROOT, 'lib', 'stop_hook.mjs'), 'bogus-cmd'], {
      cwd: workspace,
      encoding: 'utf8',
      windowsHide: true,
    });
    assert.equal(cliUnknown.status, 2);
  });
});

test('Stop hook dirty git tree shell fallback: ignores pre-existing dirty shader, blocks newly shell-written shader', async () => {
  await withTempWorkspace(async ({ workspace, pluginData }) => {
    const convId = 'conv-git-001';

    execFileSync('git', ['init'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.email', 'test@example.local'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: workspace, stdio: 'ignore', windowsHide: true });

    const shadersDir = path.join(workspace, 'src', 'shaders');
    await fs.mkdir(shadersDir, { recursive: true });
    const preDirty = path.join(shadersDir, 'preexisting_dirty.wgsl');
    await fs.writeFile(preDirty, '@stage(fragment) fn old_bad() {}\n', 'utf8');

    // Turn 1: Read-only run_command on dirty repo must NOT block on preexisting_dirty.wgsl
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook('pre-tool-use', { conversationId: convId, cwd: workspace, toolCall: { name: 'run_command', args: { CommandLine: 'git status' } } }, { pluginData });
    runHook('post-tool-use', { conversationId: convId, cwd: workspace, toolCall: { name: 'run_command', args: { CommandLine: 'git status' } } }, { pluginData });
    assert.deepEqual(
      runHook('stop-gate', { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' }, { pluginData }),
      {}
    );

    // Turn 2: Shell command creates a brand-new broken shader -> must block ONLY the new shader
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook('pre-tool-use', { conversationId: convId, cwd: workspace, toolCall: { name: 'run_command', args: { CommandLine: 'generate shader' } } }, { pluginData });
    const newBroken = path.join(shadersDir, 'shell_created_bad.wgsl');
    await fs.writeFile(newBroken, 'fn broken() { gl_FragColor = vec4(1.0); }\n', 'utf8');
    runHook('post-tool-use', { conversationId: convId, cwd: workspace, toolCall: { name: 'run_command', args: { CommandLine: 'generate shader' } } }, { pluginData });

    const blocked = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData }
    );
    assert.equal(blocked.decision, 'continue');
    const diag = JSON.parse(blocked.reason);
    assert.equal(diag.failedCount, 1);
    assert.equal(diag.violations[0].file, 'src/shaders/shell_created_bad.wgsl');
    assert.ok(diag.violations[0].errors.some((e) => e.includes('legacy_glsl_fragcolor')));
  });
});

test('review packet emitter is byte-deterministic and detects 1-byte tampering', async () => {
  await withTempWorkspace(async ({ tmpBase, workspace }) => {
    const outDir = path.join(tmpBase, 'packets');
    execFileSync('git', ['init'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.email', 'test@example.local'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: workspace, stdio: 'ignore', windowsHide: true });

    const shaderRel = 'src/shader.wgsl';
    const shaderAbs = path.join(workspace, shaderRel);
    await fs.mkdir(path.dirname(shaderAbs), { recursive: true });
    await fs.writeFile(shaderAbs, '@compute @workgroup_size(64)\nfn main() {}\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: workspace, stdio: 'ignore', windowsHide: true });

    // Modify committed shader
    await fs.appendFile(shaderAbs, '// v2\n', 'utf8');

    const first = emitClaudeReviewPacket({
      repoRoot: workspace,
      touchedFiles: [shaderRel],
      testRun: { command: 'npm test', exitCode: 0, stdout: '8/8 passed\n', stderr: '' },
      gateSummary: { checked_files: 1, passed: true },
      outDir,
    });
    const second = emitClaudeReviewPacket({
      repoRoot: workspace,
      touchedFiles: [shaderRel],
      testRun: { command: 'npm test', exitCode: 0, stdout: '8/8 passed\n', stderr: '' },
      gateSummary: { checked_files: 1, passed: true },
      outDir,
    });
    assert.equal(first.packet_sha256, second.packet_sha256);
    assert.deepEqual(first.red_flags, []);

    const latestEnvelope = JSON.parse(await fs.readFile(path.join(outDir, 'latest.json'), 'utf8'));
    assert.equal(latestEnvelope.packet_sha256, first.packet_sha256);
    assert.equal(latestEnvelope.payload.schema, 'gpt.claude-review-packet.v1');

    // 1-byte mutation must change packet_sha256
    await fs.appendFile(shaderAbs, ' ', 'utf8');
    const mutated = emitClaudeReviewPacket({
      repoRoot: workspace,
      touchedFiles: [shaderRel],
      testRun: { command: 'npm test', exitCode: 0, stdout: '8/8 passed\n', stderr: '' },
      gateSummary: { checked_files: 1, passed: true },
      outDir,
    });
    assert.notEqual(first.packet_sha256, mutated.packet_sha256);
  });
});

test('review packet redacts secret files, flags modified tests, nonzero exits, and preserves full pre-truncation sha256', async () => {
  await withTempWorkspace(async ({ tmpBase, workspace }) => {
    const outDir = path.join(tmpBase, 'packets');
    execFileSync('git', ['init'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.email', 'test@example.local'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: workspace, stdio: 'ignore', windowsHide: true });

    await fs.writeFile(path.join(workspace, 'README.md'), '# init\n', 'utf8');
    execFileSync('git', ['add', '.'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: workspace, stdio: 'ignore', windowsHide: true });

    await fs.writeFile(path.join(workspace, 'stripe-license.mjs'), 'export const KEY = "sk_live_FAKE";\n', 'utf8');
    await fs.writeFile(path.join(workspace, '.env.local'), 'SECRET=API_SECRET_FAKE\n', 'utf8');
    await fs.writeFile(path.join(workspace, 'cert.pem'), '-----BEGIN PRIVATE_PEM_FAKE-----\n', 'utf8');
    await fs.mkdir(path.join(workspace, 'tests'), { recursive: true });
    await fs.writeFile(path.join(workspace, 'tests', 'foo.test.mjs'), '// edited\n', 'utf8');

    const res = emitClaudeReviewPacket({
      repoRoot: workspace,
      touchedFiles: ['stripe-license.mjs', '.env.local', 'cert.pem', 'tests/foo.test.mjs'],
      testRun: null,
      outDir,
    });

    const md = await fs.readFile(res.markdown_path, 'utf8');
    const jsonRaw = await fs.readFile(res.json_path, 'utf8');
    const envelope = JSON.parse(jsonRaw);

    for (const secretVal of ['sk_live_FAKE', 'API_SECRET_FAKE', 'PRIVATE_PEM_FAKE']) {
      assert.equal(md.includes(secretVal), false, `Secret leaked into markdown: ${secretVal}`);
      assert.equal(jsonRaw.includes(secretVal), false, `Secret leaked into JSON: ${secretVal}`);
    }
    assert.deepEqual(envelope.payload.redacted_paths, ['.env.local', 'cert.pem', 'stripe-license.mjs']);
    assert.ok(res.red_flags.includes('TESTS_OR_VALIDATOR_MODIFIED'));
    assert.ok(res.red_flags.includes('NO_TEST_STDOUT_CAPTURED'));

    // Nonzero test exit + oversized stdout truncation preserves full pre-truncation sha256
    const hugeStdout = 'A'.repeat(70 * 1024);
    const expectedFullSha = crypto.createHash('sha256').update(hugeStdout, 'utf8').digest('hex');
    const truncRes = emitClaudeReviewPacket({
      repoRoot: workspace,
      touchedFiles: ['tests/foo.test.mjs'],
      testRun: { command: 'npm test', exitCode: 1, stdout: hugeStdout, stderr: 'failed\n' },
      outDir,
    });
    const truncEnvelope = JSON.parse(await fs.readFile(truncRes.json_path, 'utf8'));
    assert.ok(truncRes.red_flags.includes('NONZERO_TEST_EXIT'));
    assert.ok(truncRes.red_flags.includes('PAYLOAD_TRUNCATED'));
    assert.equal(truncEnvelope.payload.test_evidence.stdout.truncated, true);
    assert.equal(truncEnvelope.payload.test_evidence.stdout.byte_length, 70 * 1024);
    assert.equal(truncEnvelope.payload.test_evidence.stdout.sha256, expectedFullSha);
  });
});

test('Stop gate end-to-end emits review packet with captured test_run and fails closed on emit error', async () => {
  await withTempWorkspace(async ({ tmpBase, workspace, pluginData }) => {
    const convId = 'conv-packet-e2e-001';
    const packetOut = path.join(tmpBase, 'review-packets');

    execFileSync('git', ['init'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.email', 'test@example.local'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['config', 'user.name', 'Test'], { cwd: workspace, stdio: 'ignore', windowsHide: true });

    const validShader = await fs.readFile(VALID_SHADER_PATH, 'utf8');
    const shaderPath = path.join(workspace, 'src', 'shaders', 'hardened_pbr_tsl.js');
    await fs.mkdir(path.dirname(shaderPath), { recursive: true });
    await fs.writeFile(shaderPath, validShader, 'utf8');
    execFileSync('git', ['add', '.'], { cwd: workspace, stdio: 'ignore', windowsHide: true });
    execFileSync('git', ['commit', '-m', 'init'], { cwd: workspace, stdio: 'ignore', windowsHide: true });

    // Edit valid shader + record npm test stdout in turn ledger -> Stop passes and emits packet
    await fs.appendFile(shaderPath, '\n// verified tweak\n', 'utf8');
    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'edit_file', args: { Path: shaderPath } } },
      { pluginData }
    );
    runHook(
      'post-tool-use',
      {
        conversationId: convId,
        cwd: workspace,
        toolCall: { name: 'run_command', args: { CommandLine: 'npm test' } },
        exitCode: 0,
        stdout: '11/11 tests passed\n',
        stderr: '',
      },
      { pluginData }
    );

    const passOut = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData, extraEnv: { SHADERGATE_PACKET_DIR: packetOut } }
    );
    assert.deepEqual(passOut, {});

    const emitted = JSON.parse(await fs.readFile(path.join(packetOut, 'latest.json'), 'utf8'));
    assert.equal(emitted.payload.gate_summary.checked_files, 1);
    assert.equal(emitted.payload.gate_summary.passed, true);
    assert.equal(emitted.payload.test_evidence.command, 'npm test');
    assert.equal(emitted.payload.test_evidence.exit_code, 0);
    assert.equal(emitted.payload.red_flags.length, 0);

    // Negative control: unwriteable packet output path (regular file) must fail closed
    const blockingFile = path.join(tmpBase, 'not-a-dir');
    await fs.writeFile(blockingFile, 'blocker', 'utf8');

    runHook('pre-invocation', { conversationId: convId, invocationNum: 0, cwd: workspace }, { pluginData });
    runHook(
      'post-tool-use',
      { conversationId: convId, cwd: workspace, toolCall: { name: 'edit_file', args: { Path: shaderPath } } },
      { pluginData }
    );
    const failClosedOut = runHook(
      'stop-gate',
      { conversationId: convId, cwd: workspace, continuationActive: false, terminationReason: 'NO_TOOL_CALL' },
      { pluginData, extraEnv: { SHADERGATE_PACKET_DIR: blockingFile } }
    );
    assert.equal(failClosedOut.decision, 'continue');
    const errDiag = JSON.parse(failClosedOut.reason);
    assert.equal(errDiag.status, 'error');
    assert.ok(errDiag.error.startsWith('REVIEW_PACKET_EMIT_FAILED:'));
  });
});
