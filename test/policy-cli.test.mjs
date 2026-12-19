// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// `hardtools --policy ...`: exit codes, the loosening gate, array edits that never drop base entries, repair of broken files.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { ALL_TOOLS } from "../dist/settings.js";
import { runPolicyCli } from "../dist/policy-cli.js";
import { loadPolicy } from "../dist/config.js";

const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");
const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ht-cli-")));
function cli() {
  const configPath = path.join(tmp(), "config.json");
  const run = (...args) => {
    const o = [], e = [];
    const code = runPolicyCli(args, { configPath, knownTools: ALL_TOOLS, io: { out: (s) => o.push(s), err: (s) => e.push(s) } });
    return { code, out: o.join("\n"), err: e.join("\n") };
  };
  const file = () => JSON.parse(fs.readFileSync(configPath, "utf8"));
  return { configPath, run, file };
}

test("usage: no command, help, unknown command and unknown flag", () => {
  const { run } = cli();
  assert.equal(run().code, 2);
  assert.equal(run("help").code, 0);
  assert.match(run("help").out, /--policy <komut>/);
  assert.equal(run("frobnicate").code, 2);
  const f = run("show", "--nope");
  assert.equal(f.code, 2);
  assert.match(f.err, /bilinmeyen bayrak: --nope/);
});

test("init writes a custom profile once; --force replaces it and keeps a backup; bad --extends is a usage error", () => {
  const { run, file, configPath } = cli();
  assert.equal(run("init").code, 0);
  assert.deepEqual(file(), { profile: "custom", custom: { lock: false } });
  assert.equal(run("init").code, 1);
  assert.match(run("init").err, /--force/);
  assert.equal(run("init", "--force", "--extends", "strict").code, 0);
  assert.deepEqual(file(), { profile: "custom", custom: { extends: "strict", lock: false } });
  assert.equal(fs.readdirSync(path.dirname(configPath)).filter((n) => n.includes(".bak-")).length, 1);
  assert.equal(run("init", "--force", "--extends", "wild").code, 2);
});

test("show / validate / explain / get on a fresh custom policy", () => {
  const { run } = cli();
  assert.match(run("show").out, /yok; tüm değerler profilin tabanından/);
  run("init");
  assert.match(run("show").out, /"profile": "custom"/);
  const v = run("validate");
  assert.equal(v.code, 0);
  assert.match(v.out, /Geçerli \(profil: custom\)/);
  assert.match(v.out, /UYARI\s+Kabuk sözdizimi açık/);
  const ex = run("explain");
  assert.equal(ex.code, 0);
  assert.match(ex.out, /profil: custom \(taban: custom geliştirici tabanı\)\s+\[dosya\]/);
  assert.match(ex.out, /audit\.failClosed = true\s+\[taban\]/);
  assert.match(ex.out, /custom\.lock = false\s+\[dosya\]/);
  const g = run("get", "audit.failClosed");
  assert.equal(g.code, 0);
  assert.match(g.out, /^true\n# kaynak: taban/);
  assert.equal(run("get", "nope.x").code, 1);
  assert.equal(run("get").code, 2);
});

test("set: tightening applies; loosening is refused (exit 3, file untouched) until --allow-loosen", () => {
  const { run, file } = cli();
  run("init");
  assert.equal(run("set", "shell.timeoutMs", "5000").code, 0);
  assert.equal(file().shell.timeoutMs, 5000);
  const refused = run("set", "fs.secretScan", '"off"');
  assert.equal(refused.code, 3);
  assert.match(refused.err, /GEVŞETİYOR[\s\S]*fs\.secretScan: block → off[\s\S]*--allow-loosen/);
  assert.equal(file().fs, undefined, "nothing was written");
  const ok = run("set", "fs.secretScan", '"off"', "--allow-loosen");
  assert.equal(ok.code, 0);
  assert.equal(file().fs.secretScan, "off");
  assert.match(ok.out, /Gevşetilenler \(onaylandı\)/);
  assert.match(ok.out, /UYARI\s+fs\.secretScan kapalı/);
  assert.match(ok.out, /yeniden başlayınca/);
});

test("set: values are JSON when they parse, plain text otherwise; invalid results are rejected before writing", () => {
  const { run, file } = cli();
  run("init");
  assert.equal(run("set", "net.allowDomains", '["github.com"]').code, 0);
  assert.deepEqual(file().net.allowDomains, ["github.com"]);
  const bad = run("set", "shell.timeoutMs", "fast");
  assert.equal(bad.code, 1);
  assert.match(bad.err, /Geçersiz politika, hiçbir şey yazılmadı/);
  assert.equal(file().shell, undefined);
  assert.equal(run("set", "__proto__.x", "1").code, 1);
  assert.equal(run("set", "shell.nope", "1").code, 1);
  assert.equal(run("set", "only-a-path").code, 2);
});

test("add/remove start from the EFFECTIVE array, so base entries are never silently dropped", () => {
  const { run, file } = cli();
  run("init");
  const base = loadPolicy({ roots: [tmp()], configPath: null, override: { profile: "custom" } }).fs.denyWrite;
  assert.equal(run("add", "fs.denyWrite", "secrets/**").code, 0);
  assert.deepEqual(file().fs.denyWrite, [...base, "secrets/**"]);
  assert.match(run("add", "fs.denyWrite", "secrets/**").out, /zaten var/);
  const refused = run("remove", "fs.denyWrite", ".git");
  assert.equal(refused.code, 3);
  assert.match(refused.err, /fs\.denyWrite: "\.git" kaldırıldı/);
  assert.equal(run("remove", "fs.denyWrite", "secrets/**").code, 3, "even removing your own deny entry is a loosening");
  assert.equal(run("remove", "fs.denyWrite", "secrets/**", "--allow-loosen").code, 0);
  assert.deepEqual(file().fs.denyWrite, base);
  assert.equal(run("remove", "fs.denyWrite", "not-there").code, 1);
  assert.equal(run("add", "shell.timeoutMs", "1").code, 1);   // not an array
});

test("unset returns a value to the base; custom.tools rules are validated (unknown names, management tools)", () => {
  const { run, file } = cli();
  run("init");
  assert.equal(run("set", "custom.tools.ht_fetch", '{"maxCallsPerMinute":30}').code, 0);
  assert.deepEqual(file().custom.tools, { ht_fetch: { maxCallsPerMinute: 30 } });
  const typo = run("set", "custom.tools.ht_shel", '{"enabled":false}');
  assert.equal(typo.code, 1);
  assert.match(typo.err, /unknown tool\(s\): ht_shel/);
  const mgmt = run("set", "custom.tools.ht_manage_tool", '{"enabled":false}');
  assert.equal(mgmt.code, 1);
  assert.match(mgmt.err, /cannot be disabled/);
  assert.equal(run("unset", "custom.tools.ht_fetch").code, 3, "removing a limit loosens");
  assert.equal(run("unset", "custom.tools.ht_fetch", "--allow-loosen").code, 0);
  assert.equal(file().custom.tools, undefined);
});

test("lock/unlock need the custom profile; unlock is a loosening that must be confirmed", () => {
  const { run, file } = cli();
  assert.equal(run("lock").code, 1);
  assert.match(run("lock").err, /"profile": "custom"/);
  run("init");
  assert.equal(run("lock").code, 0);
  assert.equal(file().custom.lock, true);
  assert.equal(run("unlock").code, 3);
  assert.equal(file().custom.lock, true);
  assert.equal(run("unlock", "--allow-loosen").code, 0);
  assert.equal(file().custom.lock, false);
});

test("diff compares with the latest backup or a named one", () => {
  const { run } = cli();
  assert.equal(run("diff").code, 1);
  run("init");
  run("set", "shell.timeoutMs", "5000");
  const d = run("diff");
  assert.equal(d.code, 0);
  assert.match(d.out, /shell\.timeoutMs: \(yok\) → 5000/);
});

test("an already-broken file can be inspected and repaired (no valid baseline to compare, so no loosening gate)", () => {
  const { run, file, configPath } = cli();
  fs.writeFileSync(configPath, JSON.stringify({ profile: "custom", bogus: 1, shell: { timeoutMs: 1 } }));
  const v = run("validate");
  assert.equal(v.code, 1);
  assert.match(v.err, /bogus/);
  const fix = run("unset", "bogus");
  assert.equal(fix.code, 0, fix.err);
  assert.match(fix.out, /önceki dosya geçersizdi/);
  assert.equal(file().bogus, undefined);
  assert.equal(run("validate").code, 0);
});

test("the real binary: --policy runs before loadPolicy, so a broken config does not block it", () => {
  const configPath = path.join(tmp(), "config.json");
  fs.writeFileSync(configPath, JSON.stringify({ profile: "custom", typo: true }));
  const env = { ...process.env, HARDTOOLS_CONFIG: configPath, HARDTOOLS_ROOTS: "" };
  const bad = spawnSync(process.execPath, [entry, "--policy", "validate"], { encoding: "utf8", env });
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /typo/);
  const fixed = spawnSync(process.execPath, [entry, "--policy", "unset", "typo"], { encoding: "utf8", env });
  assert.equal(fixed.status, 0, fixed.stderr);
  const ok = spawnSync(process.execPath, [entry, "--policy", "validate"], { encoding: "utf8", env });
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /Geçerli \(profil: custom\)/);
});

test("the server itself refuses to start with a custom.tools typo (fail fast, not at first request)", () => {
  const configPath = path.join(tmp(), "config.json");
  fs.writeFileSync(configPath, JSON.stringify({ profile: "custom", custom: { tools: { ht_shel: { enabled: false } } } }));
  const r = spawnSync(process.execPath, [entry], { encoding: "utf8", input: "", timeout: 20_000,
    env: { ...process.env, HARDTOOLS_CONFIG: configPath, HARDTOOLS_ROOTS: tmp() } });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr + r.stdout, /unknown tool\(s\): ht_shel/);
});
