import { spawn, spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = resolve(fileURLToPath(new URL('../', import.meta.url)));
const previewFile = resolve(appRoot, '../ONE_CLICK_PREVIEW.html');
const defaultDriver = resolve(appRoot, 'tests/lib/cdp.mjs');
const driver = process.env.KARGUS_CDP_DRIVER || process.env.CDP_DRIVER || defaultDriver;

const args = process.argv.slice(2);
let mode = 'all';
let suiteFilter = null;
for (const arg of args) {
  if (arg.startsWith('--mode=')) mode = arg.slice('--mode='.length);
  else if (arg.startsWith('--suite=')) suiteFilter = arg.slice('--suite='.length);
}
if (!['all', 'offline', 'served'].includes(mode)) {
  console.error(`Invalid --mode=${mode}. Expected all, offline, or served.`);
  process.exit(2);
}

const allSuites = [
  { name: 'browser', file: 'tests/browser.mjs', needsDriverArg: true,
    completion: /^Chrome passed [1-9]\d* assertions against (?:standalone preview|editable server)\.$/m },
  { name: 'demo-workspace', file: 'tests/demo-workspace.browser.mjs', needsDriverArg: true,
    completion: /^PASS seven demo destinations, five widths, bookmark and Back, focus, copy, theme, and source isolation$/m },
  { name: 'display-unit', file: 'tests/display-unit.browser.mjs', needsDriverArg: true,
    completion: /^Chrome passed [1-9]\d* display-unit assertions across [1-9]\d* routes\.$/m },
  { name: 'inspector', file: 'tests/inspector.browser.mjs', needsDriverArg: true,
    completion: /^[1-9]\d* inspector checks passed in Chrome at 1440 × 900$/m },
  { name: 'node-access', file: 'tests/node-access.browser.mjs', needsDriverArg: true,
    completion: /^Chrome passed [1-9]\d* direct node and evidence access assertions\.$/m },
  { name: 'replay-flow', file: 'tests/replay-flow.browser.mjs', needsDriverArg: true,
    completion: /^Chrome passed [1-9]\d* correlated replay assertions on (?:offline|served)\.$/m },
  { name: 'replay-links', file: 'tests/replay-links.browser.mjs', needsDriverArg: true,
    completion: /^[1-9]\d* replay link checks passed in Chrome at 1440 × 900$/m },
  { name: 'enterprise-cdp', file: 'tests/enterprise-cdp.mjs', needsDriverArg: false,
    completion: /^ALL [1-9]\d* CDP VERIFICATION CHECKS PASSED$/m },
  { name: 'verify-all-destinations', file: 'tests/verify-all-destinations.mjs', needsDriverArg: false,
    completion: /^SUCCESS: ALL [1-9]\d* CDP DESTINATION & RESPONSIVENESS CHECKS PASSED$/m },
];

const exactSuite = allSuites.find(suite => suite.name === suiteFilter || suite.file === suiteFilter);
const suites = suiteFilter
  ? exactSuite ? [exactSuite] : allSuites.filter(suite => suite.file.includes(suiteFilter))
  : allSuites;

if (!suites.length) {
  console.error(`No browser suites matched --suite=${suiteFilter}`);
  process.exit(2);
}

const nodeMajor = Number(process.versions.node.split('.')[0]);
const nodeFlags = typeof WebSocket === 'undefined' || nodeMajor < 22 ? ['--experimental-websocket'] : [];

function runSuite(suite, target) {
  const suiteArgs = suite.needsDriverArg
    ? [...nodeFlags, resolve(appRoot, suite.file), driver, target]
    : [...nodeFlags, resolve(appRoot, suite.file), target];
  console.log(`\n>>> [${suite.name}] ${target}`);
  const res = spawnSync(process.execPath, suiteArgs, {
    cwd: appRoot,
    encoding: 'utf8',
    stdio: ['inherit', 'pipe', 'pipe'],
    env: { ...process.env, KARGUS_CDP_DRIVER: driver },
  });
  process.stdout.write(res.stdout ?? '');
  process.stderr.write(res.stderr ?? '');
  if (res.error) throw res.error;
  if (res.status !== 0) {
    throw new Error(`Suite ${suite.name} failed on ${target} with ${res.signal ?? `exit code ${res.status}`}`);
  }
  if (!suite.completion.test(res.stdout)) {
    throw new Error(`Suite ${suite.name} exited without reporting successful checks on ${target}`);
  }
}

async function startServer() {
  const proc = spawn(process.execPath, [resolve(appRoot, 'scripts/serve.mjs')], {
    cwd: appRoot,
    env: { ...process.env, PORT: '0' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const url = await new Promise((res, rej) => {
    let out = '';
    let err = '';
    const timer = setTimeout(() => rej(new Error(`Server failed to start within 10s:\n${out}\n${err}`)), 10000);
    proc.stdout.on('data', (chunk) => {
      out += chunk.toString();
      const match = out.match(/http:\/\/127\.0\.0\.1:\d+/);
      if (match) {
        clearTimeout(timer);
        res(match[0]);
      }
    });
    proc.stderr.on('data', (chunk) => { err += chunk.toString(); });
    proc.once('exit', (code) => {
      clearTimeout(timer);
      rej(new Error(`Server exited prematurely (${code}):\n${out}\n${err}`));
    });
  });
  return { proc, url };
}

const modes = mode === 'all' ? ['offline', 'served'] : [mode];
for (const current of modes) {
  if (current === 'offline') {
    console.log(`\n=== Running browser suites in offline mode (${previewFile}) ===`);
    for (const suite of suites) runSuite(suite, previewFile);
  } else {
    const { proc, url } = await startServer();
    try {
      console.log(`\n=== Running browser suites in served mode (${url}) ===`);
      for (const suite of suites) runSuite(suite, url);
    } finally {
      proc.kill('SIGTERM');
    }
  }
}
console.log(`\nBrowser verification passed (${suites.length} suites x ${modes.length} mode(s)).`);
