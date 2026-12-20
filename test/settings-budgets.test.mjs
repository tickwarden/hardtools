// "Araç bütçeleri" (paylaşım süresi, kabuk çıktı bütçesi, zamanlama gecikmesi) gerçekten kaydedilmeli.
// Önceki sürümde bu alanlar Kaydet formunun DIŞINDA kalıyordu: tarayıcı hiç göndermiyor, kaydetme
// de eksik alanları 0/3600'e sıfırlıyordu. Bu test form yapısını ve kalıcılığı doğrular.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";

const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");
const TOKEN = "b".repeat(4) + "0123456789abcdef0123456789abcdef";
const tmp = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));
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

async function boot(t) {
  const root = tmp("ht-budget-root-");
  const audit = tmp("ht-budget-audit-");
  const cfg = path.join(audit, "config.json");
  fs.writeFileSync(cfg, JSON.stringify({ audit: { dir: audit, failClosed: false }, fs: { writeEnabled: true }, shell: { enabled: false } }));
  const stateDir = path.join(audit, "state");
  const baseEnv = { ...process.env, HARDTOOLS_ROOTS: root, HARDTOOLS_CONFIG: cfg, HARDTOOLS_STATE_DIR: stateDir };
  spawnSync(process.execPath, [entry, "--local-user", "add", "sahip", "--password", "Ilk-Parola-42x"], { env: baseEnv, encoding: "utf8", input: "" });
  const probe = http.createServer();
  await new Promise((r) => probe.listen(0, "127.0.0.1", r));
  const port = probe.address().port;
  await new Promise((r) => probe.close(r));
  const child = spawn(process.execPath, [entry, "--http", "--port", String(port), "--profile", "balanced"], {
    env: { ...baseEnv, HARDTOOLS_HTTP_TOKEN: TOKEN, HARDTOOLS_ALLOWED_HOSTS: `127.0.0.1:${port}`, HARDTOOLS_LOCAL_SIGNUP: "first", HARDTOOLS_OAUTH_GITHUB_CLIENT_ID: "", HARDTOOLS_OAUTH_ALLOWED_LOGINS: "" },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let err = ""; child.stderr.on("data", (d) => { err += d; });
  for (let i = 0; i < 100; i++) { if (/listening/.test(err) || child.exitCode !== null) break; await new Promise((r) => setTimeout(r, 100)); }
  t.after(() => { child.kill("SIGKILL"); fs.rmSync(root, { recursive: true, force: true }); });
  assert.match(err, /listening/, err);
  const login = await request(port, { method: "POST", target: "/local/login", headers: FORM, body: enc({ user: "sahip", password: "Ilk-Parola-42x" }) });
  assert.equal(login.status, 303);
  const cookie = login.headers["set-cookie"][0].split(";")[0];
  return { port, cookie };
}

const BUDGET_FIELDS = ["shareTtlMinutes", "shellMaxOutputBytes", "scheduleMaxS"];

test("araç bütçesi alanları Kaydet formunun içinde", async (t) => {
  const { port, cookie } = await boot(t);
  const page = await request(port, { target: "/settings", headers: { cookie } });
  assert.equal(page.status, 200);
  const formStart = page.body.indexOf('action="/settings/save" autocomplete="off"');
  assert.ok(formStart >= 0, "ana kaydetme formu olmalı");
  const formEnd = page.body.indexOf("</form>", formStart);
  for (const f of BUDGET_FIELDS) {
    const at = page.body.indexOf(`name="${f}"`);
    assert.ok(at > formStart && at < formEnd, `${f} alanı ana formun içinde olmalı`);
  }
});

test("araç bütçeleri kaydedilir, sınırlanır ve eksikken korunur", async (t) => {
  const { port, cookie } = await boot(t);
  const save = (extra) => request(port, { method: "POST", target: "/settings/save", headers: { ...FORM, cookie, accept: "text/html" },
    body: enc({ networkEnabled: "1", ...extra }) });

  let r = await save({ shareTtlMinutes: "7", shellMaxOutputBytes: "2048", scheduleMaxS: "120" });
  assert.equal(r.status, 303);
  let page = await request(port, { target: "/settings", headers: { cookie } });
  assert.match(page.body, /name="shareTtlMinutes"[^>]*value="7"/);
  assert.match(page.body, /name="shellMaxOutputBytes"[^>]*value="2048"/);
  assert.match(page.body, /name="scheduleMaxS"[^>]*value="120"/);

  // Üst sınırlar: paylaşım 60 dk, zamanlama 3600 sn.
  r = await save({ shareTtlMinutes: "999", shellMaxOutputBytes: "2048", scheduleMaxS: "99999" });
  assert.equal(r.status, 303);
  page = await request(port, { target: "/settings", headers: { cookie } });
  assert.match(page.body, /name="shareTtlMinutes"[^>]*value="60"/);
  assert.match(page.body, /name="scheduleMaxS"[^>]*value="3600"/);

  // Alanlar gönderilmeyen bir kaydetme (eski sayfa) mevcut değerleri silmemeli.
  r = await save({});
  assert.equal(r.status, 303);
  page = await request(port, { target: "/settings", headers: { cookie } });
  assert.match(page.body, /name="shellMaxOutputBytes"[^>]*value="2048"/, "eksik alan değeri korunmalı");
  assert.match(page.body, /name="shareTtlMinutes"[^>]*value="60"/, "eksik alan değeri korunmalı");
});
