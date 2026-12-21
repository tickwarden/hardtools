import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { prepareScratch } from '../dist/workspace-shell.js';

function fixture() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'ht-scratch-'));
  const root = path.join(base, 'workspace');
  const home = path.join(base, 'service-home');
  fs.mkdirSync(root); fs.mkdirSync(home);
  const policy = { roots: [root] };
  return { base, root, home, policy };
}
function withHome(home, fn) {
  const previous = process.env.HOME;
  process.env.HOME = home;
  try { return fn(); }
  finally { if (previous === undefined) delete process.env.HOME; else process.env.HOME = previous; }
}

test('workspace scratch: host scratch is outside the user-controlled workspace', () => {
  const { base, root, home, policy } = fixture();
  withHome(home, () => {
    const outside = path.join(base, 'outside'); fs.mkdirSync(outside);
    fs.symlinkSync(outside, path.join(root, '.hardtools'));
    const scratch = prepareScratch(policy);
    assert.ok(scratch);
    assert.ok(!scratch.base.startsWith(root + path.sep));
    assert.ok(scratch.base.startsWith(home + path.sep));
    assert.equal(fs.statSync(scratch.base).mode & 0o777, 0o700);
    assert.deepEqual(fs.readdirSync(outside), [], 'workspace symlink must not redirect host scratch writes');
    fs.rmSync(scratch.base, { recursive: true, force: true });
  });
});

test('workspace scratch: a replaced bind-source directory is rejected and recovers after repair', () => {
  const { base, home, policy } = fixture();
  withHome(home, () => {
    const scratch = prepareScratch(policy);
    assert.ok(scratch);
    const outside = path.join(base, 'outside'); fs.mkdirSync(outside);
    fs.rmSync(scratch.tmp, { recursive: true, force: true });
    fs.symlinkSync(outside, scratch.tmp);
    assert.equal(prepareScratch(policy), null, 'tampered bind source must fail closed');
    assert.deepEqual(fs.readdirSync(outside), []);
    fs.unlinkSync(scratch.tmp);
    const next = prepareScratch(policy);
    assert.ok(next, 'scratch should recover after the unsafe link is removed');
    assert.equal(next.base, scratch.base);
    fs.rmSync(next.base, { recursive: true, force: true });
  });
});

test('workspace scratch: creates real bind-source directories with restrictive permissions', () => {
  const { root, home, policy } = fixture();
  withHome(home, () => {
    const scratch = prepareScratch(policy);
    assert.ok(scratch);
    assert.ok(!scratch.base.startsWith(root + path.sep));
    for (const dir of [scratch.tmp, scratch.home, scratch.bin, scratch.root, scratch.aptLists, scratch.aptCache]) {
      const st = fs.lstatSync(dir);
      assert.ok(st.isDirectory());
      assert.equal(st.isSymbolicLink(), false);
      assert.ok(fs.realpathSync(dir).startsWith(scratch.base + path.sep));
    }
    fs.rmSync(scratch.base, { recursive: true, force: true });
  });
});
