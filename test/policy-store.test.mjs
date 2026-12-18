// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// Reading, validating and atomically writing the operator policy file.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ALL_TOOLS } from "../dist/settings.js";
import {
  PolicyStoreError, getByPath, listBackups, parseText, previewEffective, readPolicyFile, serialize, setByPath, unsetByPath,
  validateData, writePolicyFile,
} from "../dist/policy-store.js";

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ht-store-")));
const code = (c) => (e) => e instanceof PolicyStoreError && e.code === c;

test("read: a missing file is an empty policy with version 'none'; an existing one is parsed and versioned", () => {
  const dir = tmp(), f = path.join(dir, "config.json");
  assert.deepEqual(readPolicyFile(f), { path: f, exists: false, text: "", version: "none", data: {} });
  fs.writeFileSync(f, '{"profile":"custom"}');
  const r = readPolicyFile(f);
  assert.equal(r.exists, true);
  assert.deepEqual(r.data, { profile: "custom" });
  assert.match(r.version, /^[0-9a-f]{16}$/);
  fs.writeFileSync(f, "   \n");
  assert.deepEqual(readPolicyFile(f).data, {});
});

test("read: invalid JSON, non-objects and symlinks are refused", () => {
  const dir = tmp(), f = path.join(dir, "config.json");
  fs.writeFileSync(f, "{nope");
  assert.throws(() => readPolicyFile(f), code("invalid"));
  fs.writeFileSync(f, "[1]");
  assert.throws(() => readPolicyFile(f), code("invalid"));
  fs.unlinkSync(f);
  const real = path.join(dir, "real.json"); fs.writeFileSync(real, "{}");
  fs.symlinkSync(real, f);
  assert.throws(() => readPolicyFile(f), code("not_regular_file"));
  assert.deepEqual(parseText('{"a":1}'), { ok: true, data: { a: 1 } });
  assert.equal(parseText("null").ok, false);
});

test("validate: schema errors, cross-field rule, unknown tool names, management tools", () => {
  assert.deepEqual(validateData({ profile: "custom", custom: { lock: true } }, ALL_TOOLS), []);
  assert.match(validateData({ shell: { timeoutMz: 1 } })[0], /shell/);
  assert.match(validateData({ custom: { lock: true } })[0], /requires "profile": "custom"/);
  assert.match(validateData({ profile: "balanced", custom: {} })[0], /requires "profile": "custom"/);
  assert.match(validateData({ profile: "custom", custom: { tools: { ht_nope: { enabled: false } } } }, ALL_TOOLS)[0], /unknown tool\(s\): ht_nope/);
  assert.match(validateData({ profile: "custom", custom: { tools: { ht_status: { enabled: false } } } })[0], /cannot be disabled/);
  assert.deepEqual(validateData({ profile: "custom", custom: { tools: { ht_nope: { enabled: false } } } }), []);   // names are only checked when a catalog is given
});

test("validate: shell deny lists are compiled as regexes at call time, so invalid ones are rejected up front", () => {
  assert.deepEqual(validateData({ shell: { denyCommands: ["^sudo( |$)"], denyArgs: ["--force"], shellDenyPatterns: ["a|b"] } }), []);
  const e = validateData({ shell: { denyCommands: ["ok", "(unclosed"], denyArgs: ["[bad"] } });
  assert.equal(e.length, 2);
  assert.match(e[0], /shell\.denyCommands\[1\]: not a valid regular expression/);
  assert.match(e[1], /shell\.denyArgs\[0\]/);
});

test("preview: pinned to what the file says, not to HARDTOOLS_PROFILE in the shell", () => {
  const prev = process.env.HARDTOOLS_PROFILE;
  process.env.HARDTOOLS_PROFILE = "strict";
  try {
    const roots = [tmp()];
    assert.equal(previewEffective({}, roots).profile, "balanced");
    assert.equal(previewEffective({ profile: "custom" }, roots).profile, "custom");
  } finally { if (prev === undefined) delete process.env.HARDTOOLS_PROFILE; else process.env.HARDTOOLS_PROFILE = prev; }
});

test("paths: get/set/unset are immutable, create parents, drop emptied objects, and refuse prototype keys", () => {
  const data = { shell: { timeoutMs: 5 }, custom: { tools: { ht_fetch: { enabled: false } } } };
  const frozen = JSON.stringify(data);
  const set = setByPath(data, "fs.secretScan", "off");
  assert.equal(JSON.stringify(data), frozen, "input is not mutated");
  assert.deepEqual(set.fs, { secretScan: "off" });
  assert.equal(getByPath(set, "custom.tools.ht_fetch.enabled"), false);
  assert.equal(getByPath(set, "custom.nope.x"), undefined);
  assert.deepEqual(unsetByPath(data, "custom.tools.ht_fetch.enabled"), { shell: { timeoutMs: 5 } });
  assert.deepEqual(unsetByPath(data, "shell.nope"), data);
  assert.throws(() => setByPath(data, "shell.timeoutMs.x", 1), code("invalid"));
  for (const bad of ["__proto__.x", "a.constructor.b", "prototype", "", "a..b", "a.b c", "a/b"]) {
    assert.throws(() => setByPath({}, bad, 1), code("invalid"), bad);
    assert.throws(() => getByPath({}, bad), code("invalid"), bad);
  }
  assert.equal({}.polluted, undefined);
  assert.equal(serialize({ a: 1 }), '{\n  "a": 1\n}\n');
});

test("write: creates the directory, mode 0600, no temp file left, returns the new version", () => {
  const f = path.join(tmp(), "nested", "dir", "config.json");
  const w = writePolicyFile(f, serialize({ profile: "custom" }), "none");
  assert.equal(w.backup, null);
  assert.deepEqual(JSON.parse(fs.readFileSync(f, "utf8")), { profile: "custom" });
  if (process.platform !== "win32") assert.equal(fs.statSync(f).mode & 0o777, 0o600);
  assert.deepEqual(fs.readdirSync(path.dirname(f)), ["config.json"]);
  assert.equal(readPolicyFile(f).version, w.version);
});

test("write: a stale version is a conflict and changes nothing; a matching one succeeds and backs up the old content", () => {
  const f = path.join(tmp(), "config.json");
  writePolicyFile(f, serialize({ profile: "custom" }));
  const seen = readPolicyFile(f);
  fs.writeFileSync(f, serialize({ profile: "custom", shell: { timeoutMs: 9 } }));   // somebody else edits meanwhile
  assert.throws(() => writePolicyFile(f, serialize({ profile: "strict" }), seen.version), code("conflict"));
  assert.equal(JSON.parse(fs.readFileSync(f, "utf8")).shell.timeoutMs, 9);
  assert.equal(listBackups(f).length, 0);
  const now = readPolicyFile(f);
  const w = writePolicyFile(f, serialize({ profile: "strict" }), now.version);
  assert.equal(fs.readFileSync(w.backup, "utf8"), now.text);
  assert.deepEqual(listBackups(f), [w.backup]);
  assert.throws(() => writePolicyFile(f, "{}", "none"), code("conflict"), "creating over an existing file is a conflict");
});

test("write: refuses to write through a symlink and keeps at most 10 backups (newest kept)", () => {
  const dir = tmp(), f = path.join(dir, "config.json");
  const target = path.join(dir, "elsewhere.json"); fs.writeFileSync(target, "{}");
  fs.symlinkSync(target, f);
  assert.throws(() => writePolicyFile(f, "{}\n"), code("not_regular_file"));
  assert.equal(fs.readFileSync(target, "utf8"), "{}");
  fs.unlinkSync(f);
  writePolicyFile(f, serialize({ n: 0 }));
  for (let i = 1; i <= 14; i++) writePolicyFile(f, serialize({ n: i }));
  const backups = listBackups(f);
  assert.equal(backups.length, 10);
  const newest = JSON.parse(fs.readFileSync(backups[0], "utf8")).n;
  assert.equal(newest, 13, "the newest backup holds the previous content");
  if (process.platform !== "win32") assert.equal(fs.statSync(backups[0]).mode & 0o777, 0o600);
});
