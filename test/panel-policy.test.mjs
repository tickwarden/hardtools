// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// Operator-panel policy editor: PolicyAdmin logic (unit) and the real HTTP page (session, same-origin, operator-key
// step-up, throttle, lock, loosening confirmation, concurrency, audit). The model must never be able to reach it.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { loadPolicy } from "../dist/config.js";
import { ALL_TOOLS } from "../dist/settings.js";
import { PolicyAdmin, renderPolicyBody } from "../dist/panel-policy.js";

const tmp = (p = "ht-pp-") => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const readJson = (f) => JSON.parse(fs.readFileSync(f, "utf8"));

// ---- unit: PolicyAdmin ---------------------------------------------------------------------------------------
function admin(extra = {}, { profile = "custom", write = true } = {}) {
  const dir = tmp(), configPath = path.join(dir, "config.json");
  if (write) fs.writeFileSync(configPath, JSON.stringify({ profile, ...extra }));
  const running = loadPolicy({ roots: [dir], configPath });
  const events = [];
  return { pa: new PolicyAdmin({ configPath, running, knownTools: ALL_TOOLS, audit: (e) => events.push(e) }), configPath, events, dir };
}
const ver = (a) => a.pa.view().version;

test("only offered when the running profile is custom", () => {
  const a = admin({}, { profile: "strict" });
  assert.equal(a.pa.enabled, false);
  assert.equal(a.pa.view().enabled, false);
  const r = a.pa.save('{"profile":"custom"}', ver(a), true);
  assert.equal(r.ok, false);
  assert.match(r.error, /yalnızca custom profilde/);
  assert.equal(a.events[0].reason, "not_custom");
  assert.deepEqual(readJson(a.configPath), { profile: "strict" });
  assert.match(renderPolicyBody({ view: a.pa.view() }), /yalnızca <strong>custom<\/strong> profilde açıktır/);
  assert.doesNotMatch(renderPolicyBody({ view: a.pa.view() }), /<textarea/);
});

test("view: status, lint, lock and the 'restart needed' marker", () => {
  const a = admin();
  let v = a.pa.view();
  assert.deepEqual([v.enabled, v.exists, v.locked, v.fileProfile, v.restartNeeded], [true, true, false, "custom", false]);
  assert.match(v.version, /^[0-9a-f]{16}$/);
  assert.ok(v.lint.some((f) => f.id === "policy-unlocked"));
  fs.writeFileSync(a.configPath, JSON.stringify({ profile: "custom", custom: { lock: true } }));
  v = a.pa.view();
  assert.equal(v.locked, true);
  assert.equal(v.restartNeeded, true, "the file now differs from what the running process loaded");
  fs.writeFileSync(a.configPath, "{broken");
  v = a.pa.view();
  assert.match(v.error, /not valid JSON/);
  assert.equal(v.restartNeeded, true);
});

test("view: with no file yet the editor starts from a minimal custom policy and nothing needs a restart", () => {
  const dir = tmp(), configPath = path.join(dir, "config.json");
  const running = loadPolicy({ roots: [dir], configPath: null, override: { profile: "custom" } });
  const pa = new PolicyAdmin({ configPath, running, knownTools: ALL_TOOLS });
  const v = pa.view();
  assert.deepEqual([v.exists, v.version, v.restartNeeded], [false, "none", false]);
  assert.deepEqual(JSON.parse(v.text), { profile: "custom", custom: { lock: false } });
  assert.equal(pa.save(v.text, v.version, false).ok, true);
  assert.equal(fs.existsSync(configPath), true);
});

test("preview: parse errors, schema errors, unknown tools, size; no writes", () => {
  const a = admin();
  const before = fs.readFileSync(a.configPath, "utf8");
  const bad = (text, re) => { const p = a.pa.preview(text); assert.equal(p.ok, false); assert.match(p.errors.join("|"), re); };
  bad("{nope", /not valid JSON/);
  bad("[]", /must be a JSON object/);
  bad('{"profile":"custom","shell":{"timeoutMz":1}}', /shell/);
  bad('{"profile":"balanced","custom":{"lock":true}}', /requires "profile": "custom"/);
  bad('{"profile":"custom","custom":{"tools":{"ht_shel":{"enabled":false}}}}', /unknown tool\(s\): ht_shel/);
  bad(" ".repeat(40_001), /en fazla 40000 karakter/);
  assert.equal(fs.readFileSync(a.configPath, "utf8"), before);
});

test("preview: changes, loosening and new findings are computed from the current file, not from the submitted text", () => {
  const a = admin();
  const same = a.pa.preview('{"profile":"custom"}');
  assert.deepEqual([same.ok, same.changes, same.loosens], [true, [], []]);
  const tighter = a.pa.preview('{"profile":"custom","shell":{"timeoutMs":5000}}');
  assert.deepEqual(tighter.changes.map((c) => c.path), ["shell.timeoutMs"]);
  assert.deepEqual(tighter.loosens, []);
  const looser = a.pa.preview('{"profile":"custom","fs":{"secretScan":"off"}}');
  assert.match(looser.loosens.join(), /fs\.secretScan: block → off/);
  assert.ok(looser.newWarnings.some((f) => f.id === "fs-secret-scan-off"));
  assert.equal(looser.text, '{\n  "profile": "custom",\n  "fs": {\n    "secretScan": "off"\n  }\n}\n');
});

test("save: writes canonical JSON, backs up, audits paths and counts but never values", () => {
  const a = admin();
  const r = a.pa.save('{"profile":"custom","net":{"allowDomains":["marker-9f3a.example.com"]}}', ver(a), false);
  assert.equal(r.ok, true);
  assert.deepEqual(readJson(a.configPath).net, { allowDomains: ["marker-9f3a.example.com"] });
  assert.equal(fs.readFileSync(r.backup, "utf8"), '{"profile":"custom"}');
  const ev = a.events.find((e) => e.ev === "policy_changed");
  assert.deepEqual(ev.changed_paths, ["net.allowDomains"]);
  assert.equal(ev.via, "operator_panel");
  assert.equal(ev.loosened, 0);
  assert.doesNotMatch(JSON.stringify(a.events), /marker-9f3a/);
  assert.equal(a.pa.view().restartNeeded, true);
});

test("save: a loosening change needs explicit confirmation; the confirmation is audited", () => {
  const a = admin();
  const text = '{"profile":"custom","fs":{"secretScan":"off"}}';
  const no = a.pa.save(text, ver(a), false);
  assert.equal(no.ok, false);
  assert.match(no.error, /gevşetiyor/);
  assert.match(no.loosens.join(), /secretScan/);
  assert.deepEqual(readJson(a.configPath), { profile: "custom" });
  assert.equal(a.pa.save(text, ver(a), true).ok, true);
  const ev = a.events.find((e) => e.ev === "policy_changed");
  assert.deepEqual([ev.loosened, ev.loosens_confirmed], [1, true]);
});

test("save: refused while locked (file or running policy), for invalid input, and for a stale version", () => {
  const a = admin({ custom: { lock: true } });
  const r = a.pa.save('{"profile":"custom"}', ver(a), true);
  assert.equal(r.ok, false);
  assert.match(r.error, /kilitli/);
  assert.equal(a.events.at(-1).reason, "locked");
  assert.deepEqual(readJson(a.configPath), { profile: "custom", custom: { lock: true } }, "the panel cannot unlock");

  const b = admin();
  const bad = b.pa.save('{"profile":"custom","shell":{"timeoutMs":"fast"}}', ver(b), true);
  assert.equal(bad.ok, false);
  assert.match(bad.error, /Geçersiz politika/);
  const stale = ver(b);
  fs.writeFileSync(b.configPath, JSON.stringify({ profile: "custom", shell: { timeoutMs: 9 } }));   // someone else edits meanwhile
  const c = b.pa.save('{"profile":"custom","shell":{"timeoutMs":5000}}', stale, true);
  assert.equal(c.ok, false);
  assert.match(c.error, /sen düzenlerken değişti/);
  assert.equal(readJson(b.configPath).shell.timeoutMs, 9);
  assert.deepEqual(b.events.map((e) => e.reason).slice(-2), ["invalid", "conflict"]);
});

test("page: every value is HTML-escaped (a malicious policy text cannot inject markup)", () => {
  const a = admin();
  const evil = '"><img src=x onerror=alert(1)>';
  const html = renderPolicyBody({ view: a.pa.view(), text: evil, preview: { ok: false, errors: [evil], changes: [], loosens: [], newWarnings: [], text: evil }, notice: evil, kind: "err" });
  assert.doesNotMatch(html, /<img src=x/);
  const html2 = renderPolicyBody({ view: a.pa.view(), preview: { ok: true, errors: [], changes: [{ path: evil, from: evil, to: evil }], loosens: [evil], newWarnings: [{ id: "x", level: "warn", message: evil }], text: evil } });
  assert.doesNotMatch(html2, /<img src=x/);
  assert.match(html2, /&lt;img src=x/);
});

// ---- HTTP ---------------------------------------------------------------------------------------------------------
const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");
const TOKEN = "m".repeat(4) + "0123456789abcdef0123456789abcdef";
const OP = "operator-anahtar-0123456789";
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const enc = (o) => new URLSearchParams(o).toString();

function request(port, { method = "GET", target = "/", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: target, method, headers }, (res) => {
      let data = ""; res.on("data", (c) => { data += c; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

function layout(cfg = {}) {
  const root = tmp("ht-pp-root-"), audit = tmp("ht-pp-audit-");
  const file = path.join(audit, "config.json");
  fs.writeFileSync(file, JSON.stringify({ profile: "custom", audit: { dir: audit, failClosed: false }, shell: { enabled: false }, ...cfg }));
  return { root, audit, file, stateDir: path.join(audit, "state") };
}

async function start(t, l, args = []) {
  const probe = http.createServer();
  await new Promise((r) => probe.listen(0, "127.0.0.1", r));
  const port = probe.address().port;
  await new Promise((r) => probe.close(r));
  const child = spawn(process.execPath, [entry, "--http", "--port", String(port), ...args], {
    env: { ...process.env, HARDTOOLS_ROOTS: l.root, HARDTOOLS_CONFIG: l.file, HARDTOOLS_STATE_DIR: l.stateDir, HARDTOOLS_HTTP_TOKEN: TOKEN,
      HARDTOOLS_ALLOWED_HOSTS: `127.0.0.1:${port}`, HARDTOOLS_LOCAL_SIGNUP: "first", HARDTOOLS_OPERATOR_TOKEN: OP },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let err = ""; child.stderr.on("data", (d) => { err += d; });
  for (let i = 0; i < 120; i++) { if (/listening/.test(err) || child.exitCode !== null) break; await new Promise((r) => setTimeout(r, 100)); }
  t.after(() => { child.kill("SIGKILL"); fs.rmSync(l.root, { recursive: true, force: true }); });
  assert.match(err, /listening/, err);
  return port;
}

async function login(port) {
  const r = await request(port, { method: "POST", target: "/operator/login", headers: FORM, body: enc({ token: OP }) });
  return /^ht_op=([^;]+)/.exec([].concat(r.headers["set-cookie"] ?? [])[0] ?? "")?.[1] ?? "";
}
const page = (port, cookie) => request(port, { target: "/operator/policy", headers: cookie ? { cookie: `ht_op=${cookie}` } : {} });
const post = (port, cookie, fields, extra = {}) => request(port, { method: "POST", target: "/operator/policy", headers: { ...FORM, cookie: `ht_op=${cookie}`, ...extra }, body: enc(fields) });
const baseOf = (html) => /name="base" value="([0-9a-f]+|none)"/.exec(html)?.[1];
const events = (l) => fs.readdirSync(l.audit).filter((f) => f.endsWith(".jsonl")).flatMap((f) =>
  fs.readFileSync(path.join(l.audit, f), "utf8").trim().split("\n").filter(Boolean).map((x) => JSON.parse(x)));
const text = (o) => JSON.stringify({ profile: "custom", audit: { dir: "X", failClosed: false }, shell: { enabled: false }, ...o });

test("http: editor needs the operator session; every save needs the operator key again, from the same origin", async (t) => {
  const l = layout();
  const port = await start(t, l);
  const disk = () => fs.readFileSync(l.file, "utf8");
  const orig = disk();
  const dirOf = { audit: { dir: l.audit, failClosed: false } };
  const body = (o) => JSON.stringify({ profile: "custom", ...dirOf, shell: { enabled: false }, ...o }, null, 2);

  // no session: login page, no editor
  const anon = await page(port);
  assert.doesNotMatch(anon.body, /name="policy"/);
  assert.equal((await post(port, "forged", { action: "save", policy: body({}), base: "x", token: OP })).body.includes("Kaydedildi"), false);

  const cookie = await login(port);
  assert.ok(cookie);
  const p1 = await page(port, cookie);
  assert.equal(p1.status, 200);
  assert.match(p1.headers["cache-control"], /no-store/);
  assert.match(p1.body, /name="policy"/);
  assert.match(p1.body, /Dosya çalışan politikayla aynı/);
  const base = baseOf(p1.body);

  // preview writes nothing and shows the diff
  const prev = await post(port, cookie, { action: "preview", policy: body({ net: { allowDomains: ["marker-7c1.example.com"] } }), base });
  assert.match(prev.body, /<code>net\.allowDomains<\/code>/);
  assert.match(prev.body, /name="token"/);
  assert.equal(disk(), orig);

  const save = (extra = {}, fields = {}) => post(port, cookie, { action: "save", base, policy: body({ net: { allowDomains: ["marker-7c1.example.com"] } }), ...fields }, extra);
  // no key / wrong key / other origin → nothing written
  const noKey = await save({}, { token: "" });
  assert.equal(noKey.status, 403);
  assert.match(noKey.body, /anahtarı yanlış/);
  assert.equal((await save({}, { token: "yanlis-anahtar-0123456789" })).status, 403);
  const cross = await save({ origin: "https://evil.example" }, { token: OP });
  assert.match(cross.body, /başka bir siteden/);
  assert.equal(disk(), orig);

  // correct key → saved, backed up, audited without values
  const ok = await save({ origin: `http://127.0.0.1:${port}` }, { token: OP });
  assert.equal(ok.status, 200, ok.body);
  assert.match(ok.body, /Kaydedildi/);
  assert.match(ok.body, /yeniden başlayınca/);
  assert.deepEqual(JSON.parse(disk()).net, { allowDomains: ["marker-7c1.example.com"] });
  assert.equal(fs.readdirSync(l.audit).filter((f) => f.startsWith("config.json.bak-")).length, 1);
  const ev = events(l).filter((e) => e.ev === "policy_changed");
  assert.equal(ev.length, 1);
  assert.deepEqual(ev[0].changed_paths, ["net.allowDomains"]);
  assert.doesNotMatch(JSON.stringify(events(l)), /marker-7c1/);
  assert.ok(events(l).some((e) => e.ev === "policy_save_denied" && e.reason === "bad_operator_key"));
  const p2 = await page(port, cookie);
  assert.match(p2.body, /çalışan sunucunun yüklediğinden farklı/);

  // loosening needs the confirmation box
  const base2 = baseOf(p2.body);
  const loose = (extra) => post(port, cookie, { action: "save", base: base2, token: OP, policy: body({ net: { allowDomains: ["marker-7c1.example.com"] }, fs: { secretScan: "off" } }), ...extra });
  const prevLoose = await post(port, cookie, { action: "preview", base: base2, policy: body({ net: { allowDomains: ["marker-7c1.example.com"] }, fs: { secretScan: "off" } }) });
  assert.match(prevLoose.body, /Politikayı gevşetiyor/);
  assert.match(prevLoose.body, /name="confirm_loosen"/);
  const refused = await loose({});
  assert.equal(refused.status, 409);
  assert.match(refused.body, /gevşetiyor/);
  assert.equal(JSON.parse(disk()).fs, undefined);
  assert.equal((await loose({ confirm_loosen: "1" })).status, 200);
  assert.equal(JSON.parse(disk()).fs.secretScan, "off");

  // a stale editor cannot overwrite a newer file
  const stale = await post(port, cookie, { action: "save", base, token: OP, policy: body({ shell: { enabled: false, timeoutMs: 5000 } }) });
  assert.equal(stale.status, 409);
  assert.match(stale.body, /sen düzenlerken değişti/);
});

test("http: wrong keys are throttled (shared with the login), and the right key is then refused too", async (t) => {
  const l = layout();
  const port = await start(t, l);
  const cookie = await login(port), orig = fs.readFileSync(l.file, "utf8");
  const base = baseOf((await page(port, cookie)).body);
  const policy = JSON.stringify({ profile: "custom", audit: { dir: l.audit, failClosed: false }, shell: { enabled: false, timeoutMs: 5000 } });
  let throttledAt = 0;
  for (let i = 1; i <= 15 && !throttledAt; i++) {
    const r = await post(port, cookie, { action: "save", base, policy, token: `falsch-schluessel-${i}-0123456789` });
    if (r.status === 429) throttledAt = i; else assert.equal(r.status, 403);
  }
  assert.ok(throttledAt > 1 && throttledAt <= 15, `throttled after ${throttledAt} attempts`);
  assert.equal((await post(port, cookie, { action: "save", base, policy, token: OP })).status, 429);
  assert.equal(fs.readFileSync(l.file, "utf8"), orig);
  assert.ok(events(l).some((e) => e.ev === "policy_save_throttled"));
});

test("http: a locked policy shows no save controls and cannot be saved from the panel", async (t) => {
  const l = layout({ custom: { lock: true } });
  const port = await start(t, l);
  const cookie = await login(port), orig = fs.readFileSync(l.file, "utf8");
  const p = await page(port, cookie);
  assert.match(p.body, /Kilitli/);
  assert.match(p.body, /hardtools --policy unlock/);
  assert.match(p.body, /<textarea[^>]*readonly/);
  assert.doesNotMatch(p.body, />Önizle</);
  const policy = JSON.stringify({ profile: "custom", audit: { dir: l.audit, failClosed: false }, shell: { enabled: false }, custom: { lock: false } });
  const r = await post(port, cookie, { action: "save", base: baseOf(p.body), policy, token: OP });
  assert.equal(r.status, 409);
  assert.match(r.body, /kilitli/);
  assert.equal(fs.readFileSync(l.file, "utf8"), orig);
  assert.ok(events(l).some((e) => e.ev === "policy_save_denied" && e.reason === "locked"));
});

test("http: under a built-in profile the editor is not offered and nothing can be saved", async (t) => {
  const l = layout();
  fs.writeFileSync(l.file, JSON.stringify({ audit: { dir: l.audit, failClosed: false }, shell: { enabled: false } }));
  const port = await start(t, l, ["--profile", "balanced"]);
  const cookie = await login(port), orig = fs.readFileSync(l.file, "utf8");
  const p = await page(port, cookie);
  assert.match(p.body, /yalnızca <strong>custom<\/strong> profilde açıktır/);
  assert.doesNotMatch(p.body, /<textarea/);
  const r = await post(port, cookie, { action: "save", base: "none", token: OP, policy: JSON.stringify({ profile: "custom" }) });
  assert.doesNotMatch(r.body, /Kaydedildi/);
  assert.equal(fs.readFileSync(l.file, "utf8"), orig);
});

test("invariant: ht_operator's host interface has nothing about policy", () => {
  const s = fs.readFileSync(new URL("../src/operator-tool.ts", import.meta.url), "utf8");
  const m = /interface OperatorHost\s*\{([\s\S]*?)\n\}/.exec(s);
  assert.ok(m, "OperatorHost interface not found (update this test if it moved)");
  assert.doesNotMatch(m[1], /polic/i);
});
