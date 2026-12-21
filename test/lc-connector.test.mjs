// /lc bağlayıcı adresleri: Claude ile OAuth keşfi, resource tabanlı yetkilendirme,
// kimlik önceliği (anahtar > Bearer), healthz yönetici alanı ve stdio ht_operator.
// Kullanıcı raporu: "/lc adresi Claude'da bozuk, ChatGPT'de çalışıyordu" + "HARDTOOLS_OPERATOR_TOKEN
// olsa bile panel/araç çalışmıyor".
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";

const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");
const OP = "o".repeat(4) + "0123456789abcdef0123456789abcdef";
const STATIC = "s".repeat(4) + "0123456789abcdef0123456789abcdef";
const tmp = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));

function request(port, { method = "GET", target, headers = {}, body = null } = {}) {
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
const parse = (res) => {
  const line = res.body.split("\n").find((l) => l.startsWith("data: "));
  return line ? JSON.parse(line.slice(6)) : JSON.parse(res.body);
};
async function mcp(port, target, payload, headers = {}) {
  const res = await request(port, {
    method: "POST", target, body: JSON.stringify(payload),
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers },
  });
  return { status: res.status, json: parse(res) };
}
const callTool = async (port, target, name, args, headers = {}) => {
  const r = await mcp(port, target, { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, headers);
  return r.json;
};

function layout() {
  const root = tmp("ht-lc-root-");
  const audit = tmp("ht-lc-audit-");
  const stateDir = path.join(audit, "state");
  const cfg = path.join(audit, "config.json");
  fs.writeFileSync(cfg, JSON.stringify({ audit: { dir: audit, failClosed: false }, fs: { writeEnabled: true }, shell: { enabled: false } }));
  return { root, audit, cfg, stateDir };
}

async function start(t, l, env = {}) {
  const probe = http.createServer();
  await new Promise((r) => probe.listen(0, "127.0.0.1", r));
  const port = probe.address().port;
  await new Promise((r) => probe.close(r));
  const child = spawn(process.execPath, [entry, "--http", "--port", String(port), "--profile", "balanced"], {
    env: {
      ...process.env, HARDTOOLS_ROOTS: l.root, HARDTOOLS_CONFIG: l.cfg, HARDTOOLS_STATE_DIR: l.stateDir,
      HARDTOOLS_ALLOWED_HOSTS: `127.0.0.1:${port}`, HARDTOOLS_HTTP_TOKEN: STATIC, ...env,
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let err = ""; child.stderr.on("data", (d) => { err += d; });
  for (let i = 0; i < 120; i++) { if (/listening/.test(err) || child.exitCode !== null) break; await new Promise((r) => setTimeout(r, 100)); }
  t.after(() => child.kill("SIGKILL"));
  assert.match(err, /listening/, err);
  return { port, base: `http://127.0.0.1:${port}` };
}

/** Yerel hesap açar ve bağlayıcı (connector) anahtarını döndürür. */
function addUser(l, name) {
  const r = spawnSync(process.execPath, [entry, "--local-user", "add", name], {
    env: { ...process.env, HARDTOOLS_ROOTS: l.root, HARDTOOLS_CONFIG: l.cfg, HARDTOOLS_STATE_DIR: l.stateDir },
    encoding: "utf8",
  });
  assert.equal(r.status, 0, r.stderr);
  const store = JSON.parse(fs.readFileSync(path.join(l.stateDir, "local-accounts.json"), "utf8"));
  const item = store.items.find((i) => i.user === name);
  assert.ok(item?.connector, "bağlayıcı anahtarı olmalı");
  return item.connector;
}

test("RFC 9728 keşif: /lc ve /c son ekli belgeler adresin kendisini döndürür, kök belge /mcp", async (t) => {
  const l = layout();
  const { port, base } = await start(t, l, {});
  const key = "k".repeat(43);
  const lc = await request(port, { target: `/.well-known/oauth-protected-resource/lc/${key}` });
  assert.equal(lc.status, 200, lc.body);
  assert.equal(JSON.parse(lc.body).resource, `${base}/lc/${key}`, "resource adresle birebir eşleşmeli");
  const c = await request(port, { target: `/.well-known/oauth-protected-resource/c/${key}` });
  assert.equal(c.status, 200, c.body);
  assert.equal(JSON.parse(c.body).resource, `${base}/c/${key}`);
  const mcpSuf = await request(port, { target: "/.well-known/oauth-protected-resource/lc/" + key + "/mcp" });
  assert.equal(mcpSuf.status, 200, mcpSuf.body);
  assert.equal(JSON.parse(mcpSuf.body).resource, `${base}/lc/${key}/mcp`);
  const bad = await request(port, { target: "/.well-known/oauth-protected-resource/lc/kisa" });
  assert.equal(bad.status, 404, "geçersiz son ek 404 dönmeli");
  const root = await request(port, { target: "/.well-known/oauth-protected-resource" });
  assert.equal(JSON.parse(root.body).resource, `${base}/mcp`, "kök belge /mcp döner");
});

test("kayıtlı olmayan /lc adresi 401 döner; www-authenticate keşif adresini adresle eşler", async (t) => {
  const l = layout();
  const { port } = await start(t, l, {});
  const key = "z".repeat(43);
  const r = await request(port, { target: `/lc/${key}` });
  assert.equal(r.status, 401);
  const wa = String(r.headers["www-authenticate"] ?? "");
  assert.ok(wa.includes(`/.well-known/oauth-protected-resource/lc/${key}`), `başlık adresle eşleşmeli: ${wa}`);
});

test("authorize: resource=/lc/<key> girişsiz izin kodu verir; token /mcp'te çalışır", async (t) => {
  const l = layout();
  const { port, base } = await start(t, l, {});
  const key = addUser(l, "ali");
  const reg = await request(port, {
    method: "POST", target: "/register",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ client_name: "lc-test", redirect_uris: ["http://127.0.0.1:9/cb"] }),
  });
  assert.ok(reg.status === 200 || reg.status === 201, `kayıt 200/201 olmalı: ${reg.status} ${reg.body}`);
  const cid = JSON.parse(reg.body).client_id;
  const verifier = "v".repeat(43);
  const challenge = crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");
  const authz = await request(port, {
    target: `/authorize?response_type=code&client_id=${encodeURIComponent(cid)}`
      + `&redirect_uri=${encodeURIComponent("http://127.0.0.1:9/cb")}`
      + `&code_challenge=${challenge}&code_challenge_method=S256`
      + `&resource=${encodeURIComponent(`${base}/lc/${key}`)}`,
  });
  assert.equal(authz.status, 302, authz.body.slice(0, 300));
  const loc = new URL(authz.headers.location);
  const code = loc.searchParams.get("code");
  assert.ok(code, `izin kodu dönmeli: ${authz.headers.location}`);
  const tok = await request(port, {
    method: "POST", target: "/token",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ grant_type: "authorization_code", client_id: cid, code, redirect_uri: "http://127.0.0.1:9/cb", code_verifier: verifier }),
  });
  assert.equal(tok.status, 200, tok.body);
  const access = JSON.parse(tok.body).access_token;
  assert.ok(access, "erişim token'ı olmalı");
  const call = await callTool(port, "/mcp", "ht_status", {}, { authorization: `Bearer ${access}` });
  assert.equal(call.error, undefined, JSON.stringify(call));
  assert.ok(call.result && !call.result.isError, JSON.stringify(call.result));
});

test("/lc anahtarı statik Bearer'dan önce gelir: yazım yerel hesabın köküne gider", async (t) => {
  const l = layout();
  const { port } = await start(t, l, { HARDTOOLS_HTTP_TOKEN: STATIC, HARDTOOLS_HTTP_ALLOW_LOCAL_TOOLS: "1" });
  const key = addUser(l, "ali");
  const auth = { authorization: `Bearer ${STATIC}` };
  // Statik Bearer + /lc anahtarı: sahip yerel hesap olmalı (öncelik anahtarda).
  const w = await callTool(port, `/lc/${key}`, "ht_write", { path: "lcwin.txt", content: "LC-WIN-MARKER" }, auth);
  assert.ok(w.result && !w.result.isError, JSON.stringify(w));
  // Statik kimlik /mcp'te kendi kökünde okur: dosya orada DEĞİL (yerel hesaba yazıldı).
  const staticRead = await callTool(port, "/mcp", "ht_read", { path: "lcwin.txt" }, auth);
  const staticTxt = JSON.stringify(staticRead);
  assert.ok(!staticTxt.includes("LC-WIN-MARKER"),
    "statik Bearer /mcp'te yerel hesabın dosyasını görmemeli (anahtar önceliği): " + staticTxt.slice(0, 300));
  // Anahtarın kendisi (Bearer'sız) yerel kökte okur.
  const keyRead = await callTool(port, `/lc/${key}`, "ht_read", { path: "lcwin.txt" });
  assert.ok(JSON.stringify(keyRead).includes("LC-WIN-MARKER"),
    "bağlayıcı anahtarı kendi hesabının kökünü görmeli: " + JSON.stringify(keyRead).slice(0, 300));
});

test("healthz yönetici alanını raporlar: anahtar varsa on, yoksa off", async (t) => {
  const l = layout();
  const on = await start(t, l, { HARDTOOLS_OPERATOR_TOKEN: OP });
  const h1 = JSON.parse((await request(on.port, { target: "/healthz" })).body);
  assert.equal(h1.operator, "on", JSON.stringify(h1));
  const off = await start(t, l, { HARDTOOLS_OPERATOR_TOKEN: "" });
  const h2 = JSON.parse((await request(off.port, { target: "/healthz" })).body);
  assert.equal(h2.operator, "off", JSON.stringify(h2));
});

/** stdio MCP istemcisi: satır bazlı JSON-RPC. */
function stdioClient(t, env) {
  const child = spawn(process.execPath, [entry], {
    env: { ...process.env, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  t.after(() => child.kill("SIGKILL"));
  const lines = [];
  let buf = "";
  let err = "";
  child.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i); buf = buf.slice(i + 1);
      if (line.trim()) { try { lines.push(JSON.parse(line)); } catch { /* yoksay */ } }
    }
  });
  child.stderr.on("data", (d) => { err += d; });
  const send = (o) => child.stdin.write(JSON.stringify(o) + "\n");
  const waitFor = async (fn, ms = 8000) => {
    const t0 = Date.now();
    while (!fn()) {
      if (child.exitCode !== null) throw new Error(`stdio süreci çıktı: ${child.exitCode}\n${err}`);
      if (Date.now() - t0 > ms) throw new Error(`zaman aşımı; stderr:\n${err}`);
      await new Promise((r) => setTimeout(r, 50));
    }
  };
  const init = async () => {
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "lc", version: "1" } } });
    await waitFor(() => lines.some((l) => l.id === 1));
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
  };
  const rpc = async (id, method, params) => {
    send({ jsonrpc: "2.0", id, method, params });
    await waitFor(() => lines.some((l) => l.id === id));
    return lines.find((l) => l.id === id);
  };
  return { init, rpc };
}

test("stdio: HARDTOOLS_OPERATOR_TOKEN varsa ht_operator kayıtlıdır ve token alanıyla çalışır", async (t) => {
  const l = layout();
  addUser(l, "ali");
  const cli = stdioClient(t, {
    HARDTOOLS_ROOTS: l.root, HARDTOOLS_CONFIG: l.cfg, HARDTOOLS_STATE_DIR: l.stateDir,
    HARDTOOLS_OPERATOR_TOKEN: OP,
  });
  await cli.init();
  const list = await cli.rpc(2, "tools/list", {});
  assert.ok(JSON.stringify(list.result.tools).includes("ht_operator"),
    "stdio'da anahtar tanımlıysa araç kayıtlı olmalı");
  const call = await cli.rpc(3, "tools/call", { name: "ht_operator", arguments: { action: "get", token: OP } });
  const txt = call.result?.content?.[0]?.text ?? JSON.stringify(call);
  assert.ok(!txt.includes("HARDTOOLS_OPERATOR_TOKEN tanımlı değil"), "NOT_CONFIGURED dönmemeli: " + txt.slice(0, 200));
  assert.ok(txt.includes("hesap_sayisi"), "hesap listesi dönmeli: " + txt.slice(0, 300));
});

test("stdio: anahtar yoksa ht_operator hiç duyurulmaz", async (t) => {
  const l = layout();
  const cli = stdioClient(t, {
    HARDTOOLS_ROOTS: l.root, HARDTOOLS_CONFIG: l.cfg, HARDTOOLS_STATE_DIR: l.stateDir,
    HARDTOOLS_OPERATOR_TOKEN: "",
  });
  await cli.init();
  const list = await cli.rpc(2, "tools/list", {});
  assert.ok(!JSON.stringify(list.result.tools).includes("ht_operator"),
    "anahtarsız stdio'da araç duyurulmamalı");
});
