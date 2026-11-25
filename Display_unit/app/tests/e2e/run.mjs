#!/usr/bin/env node
// Opaque-box E2E test runner for K-ARGUS Display Layer & Investigation Workbench.
// Usage: node --experimental-websocket tests/e2e/run.mjs [--tier=1|2|3|4|all] [--mode=all|served|standalone|http|cli] [--feature=F01..F22] [--filter=substr] [--json] [--fail-fast]
import { readdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { performance } from 'node:perf_hooks';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as browserLib from './lib/browser.mjs';
import * as oraclesLib from './lib/oracles.mjs';
import * as serverLib from './lib/server.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SUITES_DIR = resolve(HERE, 'suites');

function printHelp() {
  console.log(`K-ARGUS Opaque-Box E2E Test Runner
Usage:
  node --experimental-websocket Display_unit/app/tests/e2e/run.mjs [options]

Options:
  --tier=1|2|3|4|all           Filter by test tier (default: all)
  --mode=all|served|standalone|http|cli
                               Filter by execution mode (default: all)
  --feature=F01..F22           Filter by feature ID (comma-separated allowed)
  --filter=<substring>         Filter by id/title/feature substring
  --list                       List matched tests and tier/feature counts without running
  --json                       Emit machine-readable JSON summary
  --fail-fast                  Stop after first failure
  --help                       Show this help message`);
}

function parseArgs(argv) {
  const opts = {
    tier: 'all',
    mode: 'all',
    features: null,
    filter: '',
    list: false,
    json: false,
    failFast: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg === '--list') {
      opts.list = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--fail-fast') {
      opts.failFast = true;
    } else if (arg.startsWith('--tier=')) {
      opts.tier = arg.slice('--tier='.length).toLowerCase();
    } else if (arg === '--tier' && argv[i + 1]) {
      opts.tier = argv[++i].toLowerCase();
    } else if (arg.startsWith('--mode=')) {
      opts.mode = arg.slice('--mode='.length).toLowerCase();
    } else if (arg === '--mode' && argv[i + 1]) {
      opts.mode = argv[++i].toLowerCase();
    } else if (arg.startsWith('--feature=')) {
      opts.features = new Set(
        arg
          .slice('--feature='.length)
          .split(',')
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean),
      );
    } else if (arg === '--feature' && argv[i + 1]) {
      opts.features = new Set(
        argv[++i]
          .split(',')
          .map((s) => s.trim().toUpperCase())
          .filter(Boolean),
      );
    } else if (arg.startsWith('--filter=')) {
      opts.filter = arg.slice('--filter='.length).toLowerCase();
    } else if (arg === '--filter' && argv[i + 1]) {
      opts.filter = argv[++i].toLowerCase();
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return opts;
}

function validateTestDescriptor(t, fileName) {
  if (!t || typeof t !== 'object') throw new Error(`${fileName}: invalid test descriptor`);
  for (const key of ['id', 'feature', 'title', 'mode']) {
    if (typeof t[key] !== 'string' || t[key].length === 0) {
      throw new Error(`${fileName}: test ${t.id || '?'} missing string field '${key}'`);
    }
  }
  if (![1, 2, 3, 4].includes(t.tier)) {
    throw new Error(`${fileName}: test ${t.id} invalid tier ${t.tier}`);
  }
  if (!Array.isArray(t.features) || t.features.length === 0) {
    throw new Error(`${fileName}: test ${t.id} missing non-empty 'features' array`);
  }
  if (!Array.isArray(t.requirementRefs) || t.requirementRefs.length === 0) {
    throw new Error(`${fileName}: test ${t.id} missing non-empty 'requirementRefs' array`);
  }
  if (typeof t.run !== 'function') {
    throw new Error(`${fileName}: test ${t.id} missing async 'run(ctx)' function`);
  }
}

async function discoverTests() {
  const entries = (await readdir(SUITES_DIR)).filter((name) => name.endsWith('.mjs')).sort();
  const tests = [];
  const seenIds = new Set();
  for (const name of entries) {
    const mod = await import(pathToFileURL(resolve(SUITES_DIR, name)).href);
    if (typeof mod.getTests !== 'function') {
      throw new Error(`Suite ${name} must export function getTests()`);
    }
    const list = mod.getTests();
    if (!Array.isArray(list)) {
      throw new Error(`Suite ${name}.getTests() must return an array`);
    }
    for (const item of list) {
      validateTestDescriptor(item, name);
      if (seenIds.has(item.id)) {
        throw new Error(`Duplicate test ID '${item.id}' in ${name}`);
      }
      seenIds.add(item.id);
      tests.push({ ...item, suiteFile: name });
    }
  }
  return tests;
}

function matchesFilter(test, opts) {
  if (opts.tier !== 'all' && String(test.tier) !== opts.tier) return false;
  if (opts.mode !== 'all') {
    if (test.mode === 'dual') {
      if (!['served', 'standalone'].includes(opts.mode)) return false;
    } else if (test.mode !== opts.mode) {
      return false;
    }
  }
  if (opts.features) {
    const matched = test.features.some((f) => opts.features.has(f.toUpperCase()));
    if (!matched) return false;
  }
  if (opts.filter) {
    const hay = `${test.id} ${test.feature} ${test.title} ${test.requirementRefs.join(' ')}`.toLowerCase();
    if (!hay.includes(opts.filter)) return false;
  }
  return true;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printHelp();
    return;
  }

  const allTests = await discoverTests();
  const selected = allTests.filter((t) => matchesFilter(t, opts));
  if (selected.length === 0) {
    throw new Error('No E2E tests matched the requested filters.');
  }

  if (opts.list) {
    const byTier = {};
    const byFeature = {};
    for (const t of selected) {
      const tKey = `T${t.tier}`;
      byTier[tKey] = (byTier[tKey] || 0) + 1;
      byFeature[t.feature] = (byFeature[t.feature] || 0) + 1;
    }
    if (opts.json) {
      console.log(
        JSON.stringify(
          {
            total: selected.length,
            byTier,
            byFeature,
            tests: selected.map(({ id, tier, feature, features, title, mode, requirementRefs, suiteFile }) => ({
              id,
              tier,
              feature,
              features,
              title,
              mode,
              requirementRefs,
              suiteFile,
            })),
          },
          null,
          2,
        ),
      );
    } else {
      for (const t of selected) {
        console.log(`${t.id}\tT${t.tier}\t${t.feature}\t${t.mode}\t${t.title}`);
      }
      console.log(`\nTotal: ${selected.length} | By Tier: ${Object.entries(byTier).map(([k, v]) => `${k}=${v}`).join(', ')}`);
    }
    return;
  }

  const pool = new browserLib.BrowserPool();
  let sharedServe = null;
  let sharedServePromise = null;
  const activeMockServers = new Set();

  const ctx = {
    oracles: oraclesLib,
    browser: browserLib,
    server: serverLib,
    previewUrl: () => serverLib.previewFileUrl(),
    withPage: (pageOpts, fn) => pool.withPage(pageOpts, fn),
    async getServeUrl() {
      if (sharedServe) return sharedServe.url;
      if (!sharedServePromise) {
        sharedServePromise = serverLib.startRealServe().then((srv) => {
          sharedServe = srv;
          return srv.url;
        });
      }
      return sharedServePromise;
    },
    async startMockCollector(options = {}) {
      const srv = await serverLib.startMockCollector(options);
      activeMockServers.add(srv);
      const origStop = srv.stop.bind(srv);
      srv.stop = async () => {
        activeMockServers.delete(srv);
        await origStop();
      };
      return srv;
    },
  };

  const results = [];
  const startedAt = performance.now();

  try {
    for (const testCase of selected) {
      const testStart = performance.now();
      const testScopedMocks = new Set();
      const scopedCtx = {
        ...ctx,
        async startMockCollector(options = {}) {
          const srv = await ctx.startMockCollector(options);
          testScopedMocks.add(srv);
          return srv;
        },
      };

      let status = 'PASS';
      let errorMessage = null;
      let errorStack = null;
      try {
        await testCase.run(scopedCtx);
      } catch (err) {
        status = 'FAIL';
        errorMessage = err?.message || String(err);
        errorStack = err?.stack || null;
      } finally {
        for (const srv of [...testScopedMocks]) {
          await srv.stop().catch(() => {});
        }
      }

      const durationMs = Math.round(performance.now() - testStart);
      const record = {
        id: testCase.id,
        tier: testCase.tier,
        feature: testCase.feature,
        features: testCase.features,
        title: testCase.title,
        mode: testCase.mode,
        requirementRefs: testCase.requirementRefs,
        status,
        durationMs,
        ...(errorMessage ? { error: errorMessage, stack: errorStack } : {}),
      };
      results.push(record);

      if (!opts.json) {
        const reqs = testCase.requirementRefs.join(', ');
        if (status === 'PASS') {
          console.log(`PASS [${testCase.id}] (${testCase.feature} · ${testCase.mode} · ${durationMs}ms) ${testCase.title} [${reqs}]`);
        } else {
          console.log(`FAIL [${testCase.id}] (${testCase.feature} · ${testCase.mode} · ${durationMs}ms) ${testCase.title} [${reqs}]`);
          console.log(`     -> ${errorMessage}`);
        }
      }

      if (status === 'FAIL' && opts.failFast) {
        break;
      }
    }
  } finally {
    for (const srv of [...activeMockServers]) {
      await srv.stop().catch(() => {});
    }
    if (sharedServe) {
      await sharedServe.stop().catch(() => {});
    }
    await pool.closeAll().catch(() => {});
  }

  const totalDurationMs = Math.round(performance.now() - startedAt);
  const passed = results.filter((r) => r.status === 'PASS').length;
  const failed = results.filter((r) => r.status === 'FAIL').length;

  const byTier = {};
  const byFeature = {};
  for (const r of results) {
    const tKey = `T${r.tier}`;
    byTier[tKey] ||= { total: 0, pass: 0, fail: 0 };
    byTier[tKey].total++;
    byTier[tKey][r.status === 'PASS' ? 'pass' : 'fail']++;

    byFeature[r.feature] ||= { total: 0, pass: 0, fail: 0 };
    byFeature[r.feature].total++;
    byFeature[r.feature][r.status === 'PASS' ? 'pass' : 'fail']++;
  }

  const summary = {
    total: results.length,
    passed,
    failed,
    durationMs: totalDurationMs,
    byTier,
    byFeature,
  };

  if (opts.json) {
    console.log(JSON.stringify({ summary, results }, null, 2));
  } else {
    console.log('\n=== E2E Summary ===');
    console.log(`Total: ${summary.total} | Passed: ${passed} | Failed: ${failed} | Duration: ${totalDurationMs}ms`);
    console.log('By Tier:', Object.entries(byTier).map(([k, v]) => `${k}=${v.pass}/${v.total}`).join(', '));
    console.log(
      'By Feature:',
      Object.entries(byFeature)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => `${k}:${v.pass}/${v.total}`)
        .join(' '),
    );
  }

  if (failed > 0) process.exitCode = 1;
}

main().catch((err) => {
  console.error('E2E runner fatal error:', err);
  process.exitCode = 1;
});
