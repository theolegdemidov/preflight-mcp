import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

export const MAX_FILE_SIZE = 1024 * 1024;
export const MAX_FILES = 2000;

const IGNORED_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', 'out', '.nuxt', '.svelte-kit', '.vercel', 'coverage',
]);
const BINARY_EXT = /\.(png|jpe?g|gif|webp|avif|ico|bmp|pdf|zip|gz|tgz|br|7z|rar|woff2?|ttf|otf|eot|mp[34]|mov|webm|wasm|exe|dll|so|dylib|class|jar|pyc|sqlite|db)$/i;
const CODE_EXT = /\.(m?[jt]sx?|c[jt]s|vue|svelte|astro|html?)$/i;
const SEVERITY_ORDER = { critical: 0, important: 1, warning: 2 };

// ---------------------------------------------------------------- secrets

const KNOWN_PREFIX = /^(sk-ant-|sk-proj-|sk_live_|rk_live_|sb_secret_|github_pat_|gh[pousr]_|AKIA|ASIA|xox[bp]-|AIza|sk-|eyJ)/;

/** Never reveals secret characters: only a public, well-known prefix survives. */
export function maskSecret(value) {
  const prefix = KNOWN_PREFIX.exec(String(value ?? ''));
  return prefix ? `${prefix[1]}…****` : '****';
}

const looksRandom = (v) => /[0-9A-Z]/.test(v.replace(/^sk-(proj-|svcacct-|admin-)?/, ''));

function jwtRole(token) {
  try {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8')).role;
  } catch {
    return undefined;
  }
}

const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,4000}\.eyJ[A-Za-z0-9_-]{4,4000}\.[A-Za-z0-9_-]{4,1000}/g;

const TOKEN_PATTERNS = [
  { id: 'anthropic-key', label: 'Anthropic API key', re: /(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{20,}/g },
  { id: 'openai-key', label: 'OpenAI API key', re: /(?<![A-Za-z0-9_-])sk-(?!ant-)[A-Za-z0-9_-]{20,}/g, test: looksRandom },
  { id: 'stripe-live-key', label: 'Stripe live secret key', re: /(?<![A-Za-z0-9])(?:sk|rk)_live_[A-Za-z0-9]{16,}/g },
  { id: 'github-token', label: 'GitHub token', re: /(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})/g },
  { id: 'aws-access-key', label: 'AWS access key ID', re: /(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])/g },
  { id: 'slack-token', label: 'Slack token', re: /(?<![A-Za-z0-9])xox[bp]-[A-Za-z0-9-]{10,}/g },
  { id: 'telegram-bot-token', label: 'Telegram bot token', re: /(?<!\d)\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g },
  { id: 'supabase-secret-key', label: 'Supabase secret key', re: /sb_secret_[A-Za-z0-9_-]{16,}/g },
  { id: 'supabase-service-role', label: 'Supabase service_role JWT', re: JWT_RE, test: (v) => jwtRole(v) === 'service_role' },
  { id: 'google-api-key', label: 'Google API key: restrict referrer/API and keep it separate from any Gemini key', re: /AIza[0-9A-Za-z_-]{35}/g, severity: 'warning' },
];

const PRIVATE_KEY_HEADER = /-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----/g;
const PRIVATE_KEY_BLOCK = /-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]*-----|$)/g;
const BEARER_RE = /\bBearer[ \t]+([A-Za-z0-9._~+/=-]{16,})/g;

// Whole URI tokens; credentials are split manually so passwords may contain "@".
const URI_RE = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb|rediss?|amqps?|smtps?|ftps?|https?)(?:\+[a-z0-9]+)?:\/\/[^\s'"`<>]+/gi;

function parseUri(uri) {
  const start = uri.indexOf('://') + 3;
  const rest = uri.slice(start);
  const at = rest.lastIndexOf('@');
  if (at < 0) return null;
  const userinfo = rest.slice(0, at);
  const colon = userinfo.indexOf(':');
  if (colon < 0) return null;
  // In web URLs an "@" after "/", "?" or "#" belongs to the path, not to credentials.
  if (/^(https?|ftps?)/i.test(uri) && /[/?#]/.test(userinfo)) return null;
  if (/^[^:@/]*:\d+[/?]/.test(userinfo)) return null; // host:port/...?mail=a@b
  const password = userinfo.slice(colon + 1);
  if (!password) return null;
  return {
    password,
    host: rest.slice(at + 1),
    masked: `${uri.slice(0, start)}${userinfo.slice(0, colon) ? '***' : ''}:****@${rest.slice(at + 1)}`,
  };
}

const PLACEHOLDER = /^(\$\{.*|\$[A-Z_][A-Z0-9_]*$|\{\{.*|<.*|\[.*|%s$|\*+$|x{4,}|\.{3}|(your|my)[-_ ].*|.*(change[-_]?me|replace[-_]?me|placeholder).*|password$|example$)/i;

const ASSIGNMENT_RE = /((?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API[_-]?KEY|PRIVATE[_-]?KEY|SERVICE[_-]?ROLE|ACCESS[_-]?KEY)[\w-]{0,60}["']?[ \t]*[:=][ \t]*)(?:"([^"\n]{4,})"|'([^'\n]{4,})'|([^\s"',;]{4,}))/gi;

/** Mask every recognisable secret in free text. Masks first, truncates last. */
export function sanitizeEvidence(text, maxLength = 160) {
  let out = String(text ?? '');
  out = out.replace(PRIVATE_KEY_BLOCK, '[PRIVATE KEY ****]');
  out = out.replace(URI_RE, (uri) => parseUri(uri)?.masked ?? uri);
  out = out.replace(JWT_RE, (v) => maskSecret(v));
  for (const { re, test } of TOKEN_PATTERNS) {
    if (re !== JWT_RE) out = out.replace(re, (v) => (test && !test(v) ? v : maskSecret(v)));
  }
  out = out.replace(BEARER_RE, 'Bearer ****');
  out = out.replace(/\bBasic[ \t]+[A-Za-z0-9+/=]{8,}/g, 'Basic ****');
  out = out.replace(ASSIGNMENT_RE, (m, head, dq, sq, bare) => {
    if (m.includes('****')) return m;
    const quote = dq !== undefined ? '"' : sq !== undefined ? "'" : '';
    return `${head}${quote}****${quote}`;
  });
  return out.length > maxLength ? `${out.slice(0, maxLength)}…` : out;
}

const finding = (severity, rule, file, line, message, evidence = '') => ({
  severity,
  rule,
  file: sanitizeEvidence(file),
  line,
  message,
  evidence: sanitizeEvidence(evidence),
});

function lineIndex(text) {
  const starts = [0];
  for (let i = text.indexOf('\n'); i >= 0; i = text.indexOf('\n', i + 1)) starts.push(i + 1);
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** Secret matches in text. `value` is raw and must never leave this module. */
function matchSecrets(text) {
  const hits = [];
  const add = (index, value, rule, label, severity = 'critical') => {
    const overlaps = hits.some((h) => index < h.index + h.value.length && h.index < index + value.length);
    if (!overlaps) hits.push({ index, value, rule, label, severity });
  };
  for (const { id, label, re, test, severity } of TOKEN_PATTERNS) {
    for (const m of text.matchAll(re)) {
      if (!test || test(m[0])) add(m.index, m[0], id, label, severity);
    }
  }
  for (const m of text.matchAll(PRIVATE_KEY_HEADER)) add(m.index, m[0], 'private-key', 'Private key');
  for (const m of text.matchAll(URI_RE)) {
    const uri = parseUri(m[0]);
    if (!uri || PLACEHOLDER.test(uri.password)) continue;
    const local = /^(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/.test(uri.host);
    add(m.index, m[0], 'uri-password', 'Password in connection URI', local ? 'important' : 'critical');
  }
  for (const m of text.matchAll(BEARER_RE)) {
    const token = m[1];
    if (!/\d/.test(token)) continue;
    if (token.startsWith('eyJ') && ['anon', 'service_role'].includes(jwtRole(token))) continue;
    add(m.index + m[0].indexOf(token), token, 'bearer-token', 'Hardcoded Authorization Bearer token');
  }
  return hits;
}

const secretEvidence = (hit) => {
  if (hit.rule === 'uri-password') return parseUri(hit.value).masked;
  if (hit.rule === 'private-key') return 'PRIVATE KEY header';
  return maskSecret(hit.value);
};

// ---------------------------------------------------------------- file rules

const blank = (s) => s.replace(/[^\n]/g, ' ');

/** Blank out comments, keeping offsets and line numbers. Heuristic, not a parser. */
function stripComments(text, file) {
  // "/*" opens a comment only after a separator, so accept="image/*" or "src/**/*.ts" do not.
  const out = text.replace(/(?<![^\s;{}(),=])\/\*[\s\S]*?(\*\/|$)/g, blank);
  if (/\.sql$/i.test(file)) return out.replace(/--.*$/gm, blank);
  if (/\.py$/i.test(file)) return text.replace(/(^|\s)#.*$/gm, blank);
  return out.replace(/(^|[\s;{}(),])\/\/.*$/gm, blank).replace(/<!--[\s\S]*?(-->|$)/g, blank);
}

const AI_CONFIG = /(^|\/)(\.?mcp\.json|claude_desktop_config\.json|\.claude\/settings(\.local)?\.json|\.codex\/config\.toml)$/i;
const CONFIG_SECRET = /(?<![\w-])["']?([\w-]{0,60}(?:TOKEN|SECRET|PASSWORD|API[_-]?KEY|ACCESS[_-]?KEY|Authorization)[\w-]{0,60})["']?[ \t]*[:=][ \t]*["']([^"'\n]{8,})["']/gi;
const CONFIG_ARG = /--[\w-]{0,40}(?:token|key|secret|password)(?:=|["'][ \t]*,[ \t\r\n]*["'])([^"'\s]{8,})/gi;

const isTestPath = (file) => /(^|\/)(tests?|__tests__|__mocks__|e2e)\/|\.(test|spec)\.[\w]+$/i.test(file);

function isServerFile(file, code) {
  return /\.server\.[\w]+$|(^|\/)(api|server|backend|functions|scripts|workers?|bin)\/|(^|\/)(route|middleware|\+server)\.[cm]?[jt]s$/i.test(file)
    || /^\s*["']use server["']/m.test(code)
    || /from\s+["'](node:[\w/]+|express|fastify|hono)["']|require\(["'](node:[\w/]+|express|fs|http)["']\)/.test(code)
    || /process\.env\.(?!NEXT_PUBLIC_|REACT_APP_|VITE_)[A-Z]/.test(code)
    || /\bDeno\.(serve|env)\b/.test(code);
}

const PATTERN_RULES = [
  { rule: 'dangerous-html', severity: 'warning', re: /dangerouslySet[I]nnerHTML|\.innerHTML[ \t]*\+?=(?!=)/g, message: 'Raw HTML sink: sanitize input or render as text (XSS).' },
  { rule: 'dangerous-eval', severity: 'important', re: /(?<![\w.$])eval[ \t]*\(|\bnew[ \t]+Function[ \t]*\(/g, message: 'Dynamic code execution: remove eval/new Function.' },
];

function analyzeFile(file, text) {
  const results = [];
  const lineOf = lineIndex(text);
  const add = (severity, rule, index, message, evidence) =>
    results.push(finding(severity, rule, file, lineOf(index), message, evidence));

  const secrets = matchSecrets(text);
  for (const hit of secrets) {
    add(hit.severity, hit.rule, hit.index, `${hit.label}. Remove from code and rotate it.`, secretEvidence(hit));
  }

  if (AI_CONFIG.test(file)) {
    for (const re of [CONFIG_SECRET, CONFIG_ARG]) {
      for (const m of text.matchAll(re)) {
        const value = m[m.length - 1];
        const bare = value.replace(/^(Bearer|Basic|token)\s+/i, '');
        if (PLACEHOLDER.test(bare) || bare.startsWith('${')) continue;
        if (secrets.some((h) => value.includes(h.value) || h.value.includes(bare))) continue;
        add('critical', 'agent-config-secret', m.index, 'Hardcoded secret in AI-agent config: use an env variable.', `${re === CONFIG_SECRET ? m[1] : 'argument'}: ****`);
      }
    }
  }

  if (!/\.(md|mdx|txt)$/i.test(file)) {
    const seen = new Set();
    for (const m of text.matchAll(/\b(?:VITE|NEXT_PUBLIC)_[A-Z0-9_]{0,80}/g)) {
      const name = m[0];
      if (seen.has(name) || /ANON|PUBLISHABLE|PUBLIC_KEY|SITE_KEY/.test(name)) continue;
      const hard = /SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|PASSWD/.test(name);
      if (!hard && !/TOKEN|API_KEY/.test(name)) continue;
      seen.add(name);
      add(hard ? 'critical' : 'important', 'public-env-secret', m.index, 'Secret-named variable is bundled into client code.', name);
    }
  }

  const code = stripComments(text, file);
  const isCode = CODE_EXT.test(file);

  if (isCode && !isTestPath(file)) {
    for (const { rule, severity, re, message } of PATTERN_RULES) {
      for (const m of code.matchAll(re)) add(severity, rule, m.index, message, m[0]);
    }
    const llm = /api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com/.exec(code);
    if (llm && !isServerFile(file, code)) {
      add('critical', 'client-llm-call', llm.index, 'LLM API called from client code: proxy it through your server.', llm[0]);
    }
  }

  if (/\.(m?[jt]s|c[jt]s|py)$/i.test(file) && !isTestPath(file) && /stripe/i.test(code)) {
    const webhook = /webhook/i.test(file)
      || /stripe-signature|checkout\.session\.completed|payment_intent\.succeeded|invoice\.(paid|payment_succeeded)|customer\.subscription\./i.test(code);
    const handler = /export[ \t]+(async[ \t]+)?function[ \t]+POST\b|export[ \t]+const[ \t]+POST\b|export[ \t]+default\b|module\.exports|\.post\(|\bDeno\.serve\b|\breq(uest)?\.(body|json\(|text\()|@\w+\.(post|route)\(/.exec(code);
    if (webhook && handler && !/constructEvent(Async)?\b|construct_event\b/.test(code)) {
      add('critical', 'stripe-webhook-unverified', handler.index, 'Stripe webhook without signature check: use stripe.webhooks.constructEvent.', 'no constructEvent');
    }
  }

  if (/\.(html?|s?css|less|m?[jt]sx?|vue|svelte|astro)$/i.test(file) && !isTestPath(file)) {
    const font = /fonts\.(googleapis|gstatic)\.com/.exec(code);
    if (font) add('warning', 'google-fonts', font.index, 'Remote Google Fonts send visitor IPs to Google: self-host.', font[0]);
  }

  return results;
}

// ---------------------------------------------------------------- SQL / RLS

const IDENT = '("[^"\\n]+"|[A-Za-z_][\\w$]*)';
const QUALIFIED = `${IDENT}(?:\\s*\\.\\s*${IDENT})?`;
const CREATE_TABLE = new RegExp(`\\bcreate\\s+(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?${QUALIFIED}`, 'gi');
const ENABLE_RLS = new RegExp(`\\balter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?${QUALIFIED}\\s+enable\\s+row\\s+level\\s+security`, 'gi');

const ident = (s) => (s.startsWith('"') ? s.slice(1, -1) : s.toLowerCase());
const tableName = (a, b) => (b ? `${ident(a)}.${ident(b)}` : `public.${ident(a)}`);

/** RLS may be enabled in a later migration, so tables are matched across all files. */
function createSqlTracker() {
  const created = new Map();
  const enabled = new Set();
  return {
    add(file, text) {
      const code = stripComments(text, file);
      const lineOf = lineIndex(code);
      for (const m of code.matchAll(CREATE_TABLE)) {
        const name = tableName(m[1], m[2]);
        if (!created.has(name)) created.set(name, { file, line: lineOf(m.index) });
      }
      for (const m of code.matchAll(ENABLE_RLS)) enabled.add(tableName(m[1], m[2]));
    },
    findings: () => [...created]
      .filter(([name]) => !enabled.has(name))
      .map(([name, at]) => finding(name.startsWith('public.') ? 'critical' : 'important', 'sql-rls-missing', at.file, at.line,
        'Table without ENABLE ROW LEVEL SECURITY: enable RLS and add policies.', name)),
  };
}

const sortFindings = (list) => list.sort((a, b) =>
  SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  || (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line));

export function scanSnippet(code, filename) {
  const text = String(code ?? '');
  if (Buffer.byteLength(text) > MAX_FILE_SIZE) throw new RangeError('Snippet exceeds 1 MB');
  let file = filename ? String(filename).replace(/\\/g, '/') : 'snippet.js';
  if (!filename && /\bcreate\s+table\b/i.test(text)) file = 'snippet.sql';
  if (!filename && /"mcpServers"/.test(text)) file = 'mcp.json';
  const results = analyzeFile(file, text);
  if (/\.sql$/i.test(file)) {
    const sql = createSqlTracker();
    sql.add(file, text);
    results.push(...sql.findings());
  }
  return { findings: sortFindings(results) };
}

// ---------------------------------------------------------------- project scan

const isInside = (root, target) => {
  const rel = path.relative(root, target);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
};

// No shell; repo-controlled git helpers (fsmonitor, ext diff, textconv) are disabled.
// Network is blocked too: in a partial clone git would otherwise download missing objects.
const git = (cwd, args) => execFileSync('git', ['-c', 'core.fsmonitor=false', '-c', 'log.showSignature=false', ...args], {
  cwd, env: { ...process.env, GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: '' }, encoding: 'utf8', maxBuffer: 20 * 1024 * 1024, timeout: 10_000, stdio: ['ignore', 'pipe', 'ignore'],
});

function isTracked(root, rel) {
  try {
    return git(root, ['ls-files', '--', rel]).trim() !== '';
  } catch {
    return false;
  }
}

function checkGitignore(root, envFiles, hasPackageJson, buildDirs) {
  const results = [];
  if (!hasPackageJson && envFiles.length === 0) return { results, patterns: [] };
  let patterns = [];
  try {
    const file = fs.realpathSync(path.join(root, '.gitignore'));
    if (isInside(root, file) && fs.statSync(file).size <= MAX_FILE_SIZE) {
      patterns = fs.readFileSync(file, 'utf8').split(/\r?\n/).map((l) => l.trim().replace(/^(\*\*\/|\/)/, '').replace(/\/(\*\*?)?$/, ''));
    }
  } catch { /* no .gitignore */ }
  const has = (...names) => names.some((n) => patterns.includes(n));
  const add = (severity, message, evidence) => results.push(finding(severity, 'gitignore', '.gitignore', 1, message, evidence));
  if (!has('.env', '.env*', '*.env', '.env.*')) add(envFiles.length ? 'critical' : 'important', '.env is not ignored by git.', '.env');
  if (hasPackageJson && !has('node_modules')) add('important', 'node_modules/ is not ignored by git.', 'node_modules/');
  for (const dir of buildDirs) if (!has(dir)) add('warning', 'Build output is not ignored by git.', `${dir}/`);
  return { results, patterns };
}

const envIgnored = (name, patterns) => patterns.some((p) =>
  p === name || (p === '.env*' && name.startsWith('.env')) || (p === '.env.*' && name.startsWith('.env.')) || (p === '*.env' && name.endsWith('.env')));

export function scanFiles(rootDir = '.', options = {}) {
  const maxFiles = options.maxFiles ?? MAX_FILES;
  const maxFileSize = options.maxFileSize ?? MAX_FILE_SIZE;
  const root = fs.realpathSync(path.resolve(rootDir));
  if (!fs.statSync(root).isDirectory()) throw new Error('Scan target is not a directory');

  const results = [];
  const sql = createSqlTracker();
  const skipped = { minified: 0, binary: 0, tooLarge: 0, outsideRoot: 0, fileLimit: 0, unreadable: 0 };
  const visited = new Set();
  const envFiles = [];
  const buildDirs = [];
  let ignoredDirs = 0;
  let scannedFiles = 0;
  let hasPackageJson = false;

  const scanOne = (real, rel) => {
    const name = path.basename(rel);
    if (/\.min\.(js|css)$/i.test(name) || /\.min\.(js|css)$/i.test(real)) return void skipped.minified++;
    if (BINARY_EXT.test(name)) return void skipped.binary++;
    let text;
    try {
      const stat = fs.statSync(real);
      if (!stat.isFile()) return void skipped.unreadable++;
      if (stat.size > maxFileSize) return void skipped.tooLarge++;
      if (scannedFiles >= maxFiles) return void skipped.fileLimit++;
      text = fs.readFileSync(real, 'utf8');
    } catch {
      return void skipped.unreadable++;
    }
    if (text.includes('\0')) return void skipped.binary++;
    scannedFiles++;
    if (rel === 'package.json') hasPackageJson = true;
    if (!rel.includes('/') && /^(\.env(\..+)?|.+\.env)$/.test(name) && !/example|sample|template/i.test(name)) envFiles.push(name);
    results.push(...analyzeFile(rel, text));
    if (/\.sql$/i.test(name)) sql.add(rel, text);
  };

  const walk = (dir, relDir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return void skipped.unreadable++;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : 1));
    for (const entry of entries) {
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      let real = path.join(dir, entry.name);
      let isDir = entry.isDirectory();
      if (entry.isSymbolicLink()) {
        try {
          real = fs.realpathSync(real);
          isDir = fs.statSync(real).isDirectory();
        } catch {
          skipped.unreadable++;
          continue;
        }
        if (!isInside(root, real)) {
          skipped.outsideRoot++;
          continue;
        }
      }
      const realSegments = path.relative(root, real).split(path.sep);
      if (!isDir) realSegments.pop();
      if ((isDir && IGNORED_DIRS.has(entry.name)) || realSegments.some((s) => IGNORED_DIRS.has(s))) {
        ignoredDirs++;
        if (!relDir && ['dist', 'build', '.next', 'out'].includes(entry.name)) buildDirs.push(entry.name);
        continue;
      }
      if (visited.has(real)) continue;
      visited.add(real);
      if (isDir) walk(real, rel);
      else scanOne(real, rel);
    }
  };

  walk(root, '');

  const ignore = checkGitignore(root, envFiles, hasPackageJson, buildDirs);
  // A secret in a local, ignored, untracked .env is where it belongs: report it, do not fail on it.
  const local = new Set(envFiles.filter((n) => envIgnored(n, ignore.patterns) && !isTracked(root, n)));
  for (const f of results) {
    if (local.has(f.file) && f.rule !== 'public-env-secret') {
      f.severity = 'warning';
      f.message = 'Secret in a local git-ignored .env: never commit or ship it.';
    }
  }
  results.push(...ignore.results, ...sql.findings());
  if (skipped.fileLimit) {
    results.push(finding('important', 'scan-incomplete', '.', 0, `File limit ${maxFiles} reached: scan subdirectories separately.`, `${skipped.fileLimit} not scanned`));
  }

  return {
    findings: sortFindings(results),
    scannedFiles,
    skippedFiles: Object.values(skipped).reduce((a, b) => a + b, 0),
    skippedByReason: skipped,
    ignoredDirs,
  };
}

// ---------------------------------------------------------------- git history

/** Secrets in the last 50 commits (added or removed lines). Never throws. */
export function scanGitHistory(rootDir = '.') {
  let log;
  try {
    log = git(path.resolve(rootDir), ['log', '-p', '-n', '50', '--no-color', '--no-ext-diff', '--no-textconv', '--', '.']);
  } catch (error) {
    const reason = error?.code === 'ENOBUFS' ? 'history output is too large' : 'not a git repository, no commits, git unavailable, or objects missing in a partial clone';
    return { available: false, reason, findings: [] };
  }
  const results = [];
  const seen = new Set();
  let commit = '';
  let file = '';
  for (const line of log.split('\n')) {
    if (line.startsWith('commit ')) commit = line.slice(7, 15);
    else if (line.startsWith('diff --git ')) file = line.slice(line.lastIndexOf(' b/') + 3);
    else if ((line[0] === '+' || line[0] === '-') && !/^(\+\+\+|---) (a\/|b\/|\/dev\/null)/.test(line)) {
      for (const hit of matchSecrets(line.slice(1))) {
        const key = `${hit.rule}\0${hit.value}`;
        if (seen.has(key)) continue;
        seen.add(key);
        results.push(finding(hit.severity, `history:${hit.rule}`, `${file}@${commit}`, 0, `${hit.label} in git history. Rotate it.`, secretEvidence(hit)));
      }
    }
  }
  return { available: true, findings: sortFindings(results) };
}
