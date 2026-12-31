#!/usr/bin/env node
// Minimal MCP server: newline-delimited JSON-RPC 2.0 over stdio. stdout carries protocol only.
import { createInterface } from 'node:readline';
import { scanFiles, scanSnippet, scanGitHistory, sanitizeEvidence } from '../src/rules.mjs';

const PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const MAX_SHOWN = 20;
const ANTI_CHEAT = 'Do not suppress rules or add files to .gitignore to pass — fix the root cause.';

const TOOLS = [
  {
    name: 'scan_project',
    description: 'Local pre-launch security scan of a project directory. Returns masked findings.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Project directory (default: server working directory)' },
        git_history: { type: 'boolean', description: 'Also check the last 50 commits for secrets' },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'scan_snippet',
    description: 'Security scan of a code snippet before writing it. Returns masked findings.',
    inputSchema: {
      type: 'object',
      properties: {
        code: { type: 'string' },
        filename: { type: 'string', description: 'Target path, e.g. src/App.tsx (improves accuracy)' },
      },
      required: ['code'],
      additionalProperties: false,
    },
  },
];

class RpcError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function format(findings, extra = []) {
  const count = (s) => findings.filter((f) => f.severity === s).length;
  const lines = [findings.length
    ? `${count('critical')} critical, ${count('important')} important, ${count('warning')} warning`
    : 'No findings by these rules (not a proof of security).'];
  for (const f of findings.slice(0, MAX_SHOWN)) {
    const row = `${f.severity} ${f.file}:${f.line} ${f.rule}${f.evidence ? ` (${f.evidence})` : ''} — ${f.message}`;
    lines.push(row.replace(/[\x00-\x1f\x7f-\x9f]/g, '?').slice(0, 240));
  }
  if (findings.length > MAX_SHOWN) lines.push(`+${findings.length - MAX_SHOWN} more (run the CLI for the full list)`);
  lines.push(...extra, ANTI_CHEAT);
  return lines.join('\n');
}

function callTool({ name, arguments: args = {} } = {}) {
  if (name === 'scan_snippet') {
    if (typeof args.code !== 'string') throw new RpcError(-32602, 'scan_snippet requires a string "code"');
    return format(scanSnippet(args.code, typeof args.filename === 'string' ? args.filename : undefined).findings);
  }
  if (name === 'scan_project') {
    if (args.path !== undefined && typeof args.path !== 'string') throw new RpcError(-32602, '"path" must be a string');
    const dir = args.path || process.cwd();
    const report = scanFiles(dir);
    const extra = [`scannedFiles=${report.scannedFiles} skippedFiles=${report.skippedFiles} ignoredDirs=${report.ignoredDirs}`];
    if (args.git_history === true) {
      const history = scanGitHistory(dir);
      report.findings.push(...history.findings);
      if (!history.available) extra.push(`Git history NOT scanned: ${history.reason}.`);
    }
    return format(report.findings, extra);
  }
  throw new RpcError(-32602, 'Unknown tool');
}

function handle(method, params) {
  switch (method) {
    case 'initialize':
      return {
        protocolVersion: PROTOCOLS.includes(params?.protocolVersion) ? params.protocolVersion : PROTOCOLS[0],
        capabilities: { tools: {} },
        serverInfo: { name: 'preflight-mcp', version: '0.1.0' },
      };
    case 'ping':
      return {};
    case 'tools/list':
      return { tools: TOOLS };
    case 'tools/call':
      try {
        return { content: [{ type: 'text', text: callTool(params) }] };
      } catch (error) {
        if (error instanceof RpcError) throw error;
        return { content: [{ type: 'text', text: `Scan failed: ${sanitizeEvidence(error.message)}` }], isError: true };
      }
    default:
      throw new RpcError(-32601, 'Method not found');
  }
}

const send = (message) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...message })}\n`);

createInterface({ input: process.stdin, crlfDelay: Infinity }).on('line', (line) => {
  if (!line.trim()) return;
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    // Never echo the input: it may contain secrets.
    return void send({ id: null, error: { code: -32700, message: 'Parse error' } });
  }
  if (!request || request.jsonrpc !== '2.0' || typeof request.method !== 'string') {
    if (request && ('result' in request || 'error' in request)) return;
    return void send({ id: null, error: { code: -32600, message: 'Invalid Request' } });
  }
  if (request.id === undefined) return; // notifications (e.g. notifications/initialized)
  try {
    send({ id: request.id, result: handle(request.method, request.params) });
  } catch (error) {
    const known = error instanceof RpcError;
    send({ id: request.id, error: { code: known ? error.code : -32603, message: known ? error.message : 'Internal error' } });
  }
});
