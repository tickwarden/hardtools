import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = fileURLToPath(new URL('../', import.meta.url));
const cli = path.join(root, 'scripts/hardtools.mjs');
const run = (...args) => spawnSync(process.execPath, [cli, ...args], { cwd: root, encoding: 'utf8' });

test('project CLI: help documents safe development commands', () => {
  const r = run('help');
  assert.equal(r.status, 0, r.stderr);
  for (const command of ['doctor', 'install', 'build', 'test', 'bundle', 'serve', 'codespaces']) assert.match(r.stdout, new RegExp(`\\b${command}\\b`));
  assert.match(r.stdout, /never patch source files/i);
});

test('project CLI: unknown commands fail with usage and exit code 2', () => {
  const r = run('does-not-exist');
  assert.equal(r.status, 2);
  assert.match(r.stderr, /Unknown command/);
  assert.match(r.stderr, /Usage:/);
});

test('Codespaces compatibility wrapper delegates without patching or printing credentials', () => {
  const script = fs.readFileSync(path.join(root, 'scripts/run.sh'), 'utf8');
  assert.match(script, /hardtools\.mjs.*codespaces/);
  assert.doesNotMatch(script, /sed -i|pkill -f|cat.*TOKEN_FILE|Access token.*cat/i);
});
