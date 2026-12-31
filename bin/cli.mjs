#!/usr/bin/env node
import { scanFiles, scanGitHistory } from '../src/rules.mjs';

const USAGE = 'Usage: preflight-scan [dir] [--json] [--git-history] [--fail-on=critical|important]';

function parseArgs(argv) {
  const options = { dir: '.', json: false, history: false, failOn: 'critical', help: false };
  let dirSeen = false;
  for (const arg of argv) {
    if (arg === '--json') options.json = true;
    else if (arg === '--git-history') options.history = true;
    else if (arg === '-h' || arg === '--help') options.help = true;
    else if (arg === '--fail-on=critical' || arg === '--fail-on=important') options.failOn = arg.split('=')[1];
    else if (arg.startsWith('-') || dirSeen) throw new Error(USAGE);
    else {
      options.dir = arg;
      dirSeen = true;
    }
  }
  return options;
}

function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) return void console.log(USAGE);

  const report = scanFiles(options.dir);
  if (options.history) {
    const history = scanGitHistory(options.dir);
    report.gitHistory = { available: history.available, reason: history.reason };
    report.findings.push(...history.findings);
  }

  const counts = { critical: 0, important: 0, warning: 0 };
  for (const f of report.findings) counts[f.severity]++;
  const failed = counts.critical > 0 || (options.failOn === 'important' && counts.important > 0);
  // exitCode (not process.exit) lets piped stdout flush completely.
  process.exitCode = failed ? 1 : 0;

  if (options.json) return void console.log(JSON.stringify({ passed: !failed, failOn: options.failOn, counts, ...report }, null, 2));

  // Strip control characters so hostile file names cannot inject terminal escapes.
  const clean = (s) => String(s).replace(/[\x00-\x1f\x7f-\x9f]/g, '?');
  for (const f of report.findings) {
    console.log(clean(`${f.severity.toUpperCase().padEnd(9)} ${f.file}:${f.line} [${f.rule}] ${f.message}${f.evidence ? ` (${f.evidence})` : ''}`));
  }
  if (report.gitHistory && !report.gitHistory.available) console.log(`Git history NOT scanned: ${report.gitHistory.reason}.`);
  console.log(`\n${failed ? 'FAIL' : 'PASS'} (fail-on=${options.failOn}): ${counts.critical} critical, ${counts.important} important, ${counts.warning} warning`);
  console.log(`scannedFiles=${report.scannedFiles} skippedFiles=${report.skippedFiles} ignoredDirs=${report.ignoredDirs}`);
}

try {
  main();
} catch (error) {
  console.error(`preflight-scan: ${error.code === 'ENOENT' ? 'directory not found' : error.message}`);
  process.exitCode = 2;
}
