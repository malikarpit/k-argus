import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = resolve(fileURLToPath(new URL('../', import.meta.url)));

function collectJsFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === 'node_modules') continue;
    const full = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectJsFiles(full));
    } else if (entry.isFile() && (entry.name.endsWith('.js') || entry.name.endsWith('.mjs'))) {
      results.push(full);
    }
  }
  return results.sort();
}

const files = ['src', 'scripts', 'tests'].flatMap(sub => collectJsFiles(resolve(appRoot, sub)));
for (const file of files) {
  const res = spawnSync(process.execPath, ['--check', file], { stdio: 'inherit' });
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}
console.log(`Syntax check passed for ${files.length} JS/MJS files.`);

const unitTests = collectJsFiles(resolve(appRoot, 'tests')).filter(f => f.endsWith('.test.mjs'));
const testRes = spawnSync(process.execPath, ['--test', ...unitTests], { cwd: appRoot, stdio: 'inherit' });
process.exit(testRes.status ?? 1);
