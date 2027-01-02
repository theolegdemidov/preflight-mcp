import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync, execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { maskSecret, sanitizeEvidence, scanFiles, scanSnippet, scanGitHistory } from '../src/rules.mjs';

// Fake secrets are assembled at runtime so this repository scans clean.
const openaiKey = ['sk', 'proj', 'Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8'].join('-');
const jwt = (role) => [{ alg: 'HS256' }, { role }]
  .map((o) => Buffer.from(JSON.stringify(o)).toString('base64url')).join('.') + '.c2lnbmF0dXJl';
const uri = (scheme, user, pass, host) => `${scheme}://${user}:${pass}@${host}`;
const rules = (code, file) => scanSnippet(code, file).findings.map((f) => f.rule);
const root = fileURLToPath(new URL('..', import.meta.url));

function project(t, files) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nulvet-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

test('masking never returns secret material', () => {
  assert.equal(maskSecret(openaiKey), 'sk-proj-…****');
  assert.equal(maskSecret('hunter2'), '****');
  for (const text of [`key=${openaiKey}`, `Authorization: Bearer ${'abc123def456ghi789'}`, `DB_PASSWORD="hunter2hunter2"`, `x ${jwt('anon')}`]) {
    assert.doesNotMatch(sanitizeEvidence(text), /Ab1Cd2|abc123def|hunter2|c2lnbmF0dXJl/);
  }
  assert.doesNotMatch(JSON.stringify(scanSnippet(`const k = "${openaiKey}"; el.innerHTML = k`)), /Ab1Cd2/);
});

test('every token family is detected and masked', () => {
  const body = 'Zz9'.repeat(14);
  const samples = {
    'anthropic-key': `sk-ant-${body}`,
    'stripe-live-key': `sk_live_${body}`,
    'github-token': `ghp_${body}`,
    'aws-access-key': `AKIA${'A1B2'.repeat(4)}`,
    'slack-token': `xoxb-${body}`,
    'telegram-bot-token': `123456789:${body.slice(0, 35)}`,
    'supabase-secret-key': `sb_secret_${body}`,
    'google-api-key': `AIza${body.slice(0, 35)}`,
    'private-key': ['-----BEGIN', 'PRIVATE KEY-----'].join(' '),
  };
  for (const [rule, value] of Object.entries(samples)) {
    const { findings } = scanSnippet(`x = "${value}"`, 'config.py');
    assert.deepEqual(findings.map((f) => f.rule), [rule]);
    assert.ok(!JSON.stringify(findings).includes(value), rule);
  }
  assert.deepEqual(rules(`x = "sb_publishable_${body}"`, 'a.js'), []);
});

test('redis URI with empty username', () => {
  const code = `REDIS_URL=${uri('redis', '', 's3cretpass', 'cache.internal:6379')}`;
  const { findings } = scanSnippet(code, '.env');
  assert.equal(findings[0].rule, 'uri-password');
  assert.doesNotMatch(JSON.stringify(findings), /s3cretpass/);
});

test('password containing @ is split on the last @', () => {
  const out = sanitizeEvidence(uri('postgres', 'app', 'p@ssw0rd!', 'db.example.com:5432/main'));
  assert.equal(out, 'postgres://***:****@db.example.com:5432/main');
  assert.deepEqual(rules('import x from "https://cdn.jsdelivr.net/npm/react@18.3.1/index.js"', 'a.js'), []);
});

test('Supabase service_role is flagged, anon is ignored', () => {
  assert.deepEqual(rules(`const k = "${jwt('service_role')}"`, 'a.js'), ['supabase-service-role']);
  assert.deepEqual(rules(`const k = "${jwt('anon')}"`, 'a.js'), []);
});

test('SQL RLS keeps the schema prefix and works across migrations', (t) => {
  const { findings } = scanSnippet('CREATE TABLE orders (id int);\n-- ALTER TABLE orders ENABLE ROW LEVEL SECURITY;', 'a.sql');
  assert.deepEqual(findings.map((f) => f.evidence), ['public.orders']);
  const dir = project(t, {
    'm/1.sql': 'create table if not exists orders (id int); create table auth.logs (id int);',
    'm/2.sql': 'ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;',
  });
  assert.deepEqual(scanFiles(dir).findings.map((f) => f.evidence), ['auth.logs']);
});

test('Stripe webhook needs constructEvent; docs and UI are skipped', () => {
  const bad = "import Stripe from 'stripe';\nexport async function POST(req) { const e = await req.json(); // constructEvent TODO\n }";
  assert.deepEqual(rules(bad, 'app/api/stripe/webhook/route.ts'), ['stripe-webhook-unverified']);
  assert.deepEqual(rules(`${bad}\nstripe.webhooks.constructEvent(body, sig, secret)`, 'api/webhook.ts'), []);
  assert.deepEqual(rules(bad, 'docs/stripe-webhook.md'), []);
  assert.deepEqual(rules(bad, 'components/StripeWebhookHelp.tsx'), []);
});

test('client LLM call is flagged, server code is not', () => {
  const call = "fetch('https://api.openai.com/v1/responses')";
  assert.deepEqual(rules(call, 'src/Chat.tsx'), ['client-llm-call']);
  assert.deepEqual(rules(`'use server';\n${call}`, 'src/actions.ts'), []);
  assert.deepEqual(rules(call, 'src/llm.server.ts'), []);
  assert.deepEqual(rules(call, 'app/api/chat/route.ts'), []);
});

test('mcp.json token leak is flagged; env references are not', (t) => {
  const config = (value) => JSON.stringify({ mcpServers: { db: { command: 'x', env: { SERVICE_TOKEN: value } } } });
  const dir = project(t, { '.cursor/mcp.json': config('q7w8e9r0t1y2u3i4') });
  const { findings } = scanFiles(dir);
  assert.equal(findings[0].rule, 'agent-config-secret');
  assert.doesNotMatch(JSON.stringify(findings), /q7w8e9/);
  assert.deepEqual(rules(config('${SERVICE_TOKEN}'), 'mcp.json'), []);
});

test('skipped files and ignored dirs are counted; outside symlinks are not followed', (t) => {
  const outside = project(t, { 'secret.js': `const k = "${openaiKey}"` });
  const dir = project(t, {
    'app.js': 'export {}', 'v.min.js': 'x', 'big.txt': 'a'.repeat(1024 * 1024 + 1),
    'node_modules/p/i.js': 'x', 'dist/a.js': 'x',
  });
  fs.symlinkSync(path.join(outside, 'secret.js'), path.join(dir, 'link.js'), 'file');
  const report = scanFiles(dir);
  assert.equal(report.scannedFiles, 1);
  assert.equal(report.skippedFiles, 3);
  assert.equal(report.ignoredDirs, 2);
  assert.deepEqual(report.findings, []);
  assert.ok(scanFiles(dir, { maxFiles: 0 }).findings.some((f) => f.rule === 'scan-incomplete'));
});

test('.env: critical when not ignored, warning when ignored and untracked', (t) => {
  const env = `OPENAI_API_KEY=${openaiKey}`;
  assert.equal(scanFiles(project(t, { '.env': env })).findings[0].severity, 'critical');
  const safe = scanFiles(project(t, { '.env': env, '.gitignore': '.env\n' })).findings;
  assert.deepEqual(safe.map((f) => f.severity), ['warning']);
});

test('git history finds a removed secret; non-repo does not throw', (t) => {
  const dir = project(t, { 'a.js': `const k = "${openaiKey}"` });
  assert.equal(scanGitHistory(dir).available, false);
  const run = (...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd: dir, stdio: 'ignore' });
  run('init');
  run('add', '.');
  run('commit', '-m', 'one');
  fs.writeFileSync(path.join(dir, 'a.js'), 'export {}');
  run('commit', '-am', 'two');
  const history = scanGitHistory(dir);
  assert.equal(history.findings[0].rule, 'history:openai-key');
  assert.doesNotMatch(JSON.stringify(history), /Ab1Cd2/);
});

test('CLI exit code and masked JSON output', (t) => {
  const dir = project(t, { 'a.js': `const k = "${openaiKey}"` });
  const run = spawnSync(process.execPath, [path.join(root, 'bin/cli.mjs'), dir, '--json'], { encoding: 'utf8' });
  assert.equal(run.status, 1);
  assert.equal(JSON.parse(run.stdout).counts.critical, 1);
  assert.doesNotMatch(run.stdout, /Ab1Cd2/);
});

test('MCP initialize, tools/list, tools/call', () => {
  const messages = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/list' },
    { id: 3, method: 'tools/call', params: { name: 'scan_snippet', arguments: { code: `k="${openaiKey}"` } } },
  ];
  const run = spawnSync(process.execPath, [path.join(root, 'bin/mcp.mjs')], {
    input: messages.map((m) => JSON.stringify({ jsonrpc: '2.0', ...m })).join('\n') + '\n',
    encoding: 'utf8',
  });
  const replies = run.stdout.trim().split('\n').map((l) => JSON.parse(l));
  assert.deepEqual(replies.map((r) => r.id), [1, 2, 3]);
  assert.equal(replies[0].result.protocolVersion, '2025-06-18');
  assert.deepEqual(replies[1].result.tools.map((x) => x.name), ['scan_project', 'scan_snippet']);
  assert.match(replies[2].result.content[0].text, /fix the root cause/);
  assert.doesNotMatch(run.stdout, /Ab1Cd2/);
});

test('globs are not comments, and hostile 1 MB inputs stay fast', () => {
  assert.deepEqual(rules('<input accept="image/*" />;\nel.innerHTML = x', 'a.jsx'), ['dangerous-html']);
  const started = Date.now();
  for (const chunk of ['eyJ', 'TOKEN', '<!--', '/* ']) {
    scanSnippet(chunk.repeat(Math.floor(1_000_000 / chunk.length)), 'mcp.json');
    scanSnippet(chunk.repeat(Math.floor(1_000_000 / chunk.length)), 'a.js');
  }
  assert.ok(Date.now() - started < 10_000);
});

test('sanitizer masks passphrases, PWD and Basic auth', () => {
  for (const line of [`{"password": "${'my pass phrase'}"}`, `DB_PWD=${'abcd1234'}`, `Authorization: Basic ${'dXNlcjpwYXNz'}`]) {
    assert.doesNotMatch(sanitizeEvidence(line), /phrase|abcd1234|dXNlcjpw/);
  }
});

test('git history never downloads objects in a partial clone', (t) => {
  const dir = project(t, { 'src/a.js': 'one' });
  const src = path.join(dir, 'src');
  const clone = path.join(dir, 'partial');
  const run = (cwd, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'pipe', encoding: 'utf8' });
  run(src, 'init');
  run(src, 'add', '.');
  run(src, 'commit', '-m', 'one');
  fs.writeFileSync(path.join(src, 'a.js'), 'two');
  run(src, 'commit', '-am', 'two');
  run(dir, 'clone', '--filter=blob:none', '--upload-pack', 'git -c uploadpack.allowFilter=true upload-pack', pathToFileURL(src).href, clone);
  const missing = () => run(clone, 'rev-list', '--objects', '--all', '--missing=print').split('\n').filter((l) => l.startsWith('?')).length;
  const before = missing();
  assert.ok(before > 0);
  assert.equal(scanGitHistory(clone).available, false);
  assert.equal(missing(), before);
});
