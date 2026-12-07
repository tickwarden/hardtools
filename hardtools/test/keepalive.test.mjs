// 0.5.1 — keepalive: sağlıklı sunucuda 0, ölü sunucuda 1, parametresiz 2.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { spawn } from "node:child_process";
import os from "node:os";

const require_tmpdir = () => os.tmpdir();

const script = path.resolve("scripts/keepalive.sh");
const hasSh = fs.existsSync("/bin/sh");

const run = (args, env = {}) => new Promise((resolve) => {
  const child = spawn("sh", [script, ...args], { env: { ...process.env, KEEPALIVE_GAP: "0", KEEPALIVE_TRIES: "1", ...env } });
  let out = ""; child.stdout.on("data", (d) => { out += d; }); child.stderr.on("data", (d) => { out += d; });
  child.on("close", (code) => resolve({ code, out }));
});

test("keepalive: healthy /healthz exits 0, dead endpoint exits 1, no argument exits 2", { skip: !hasSh }, async (t) => {
  const srv = http.createServer((req, res) => {
    if (req.url === "/healthz") { res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ ok: true, version: "test" })); return; }
    res.writeHead(404); res.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", () => r()));
  t.after(() => srv.close());
  const port = srv.address().port;

  const healthy = await run([`http://127.0.0.1:${port}`]);
  assert.equal(healthy.code, 0, healthy.out);
  assert.match(healthy.out, /sağlıklı/);

  const dead = await run([`http://127.0.0.1:${port + 1}`]);
  assert.equal(dead.code, 1, dead.out);

  const usage = await run([]);
  assert.equal(usage.code, 2, usage.out);
});

test("keepalive: bütün makineler silinmişse flyctl deploy ile yeniden dağıtır", { skip: !hasSh }, async (t) => {
  const dir = fs.mkdtempSync(path.join(require_tmpdir(), "ht-kl-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  // flyctl sahte: çağrıldığını kaydeder.
  const log = path.join(dir, "flyctl.log");
  fs.writeFileSync(path.join(dir, "flyctl"), `#!/bin/sh\necho "$@" >> "${log}"\nexit 0\n`, { mode: 0o755 });
  // fly.toml olan sahte depo.
  const repo = path.join(dir, "repo");
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, "fly.toml"), 'app = "test"\n');

  const dead = await run([`http://127.0.0.1:9`], {
    PATH: `${dir}:${process.env.PATH}`,
    FLY_API_TOKEN: "fake-token",
    FLY_APP: "test-app",
    KEEPALIVE_RECREATE: "auto",
    KEEPALIVE_REPO: repo,
    KEEPALIVE_RECREATE_WAIT: "0",
  });
  const calls = fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "";
  assert.match(calls, /deploy/, "makine yokken flyctl deploy çağrılmalı: " + calls);
  assert.match(calls, /--remote-only/);
  assert.match(dead.out, /yeniden dağıtım|onarılamadı/, dead.out);
  assert.equal(dead.code, 1, "sahte sunucu ayağa kalkmadığı için 1 dönmeli");
});

test("keepalive: yeniden dağıtım kapatılabilir (KEEPALIVE_RECREATE=0)", { skip: !hasSh, todo: false }, async (t) => {
  const dir = fs.mkdtempSync(path.join(require_tmpdir(), "ht-kl2-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const log = path.join(dir, "flyctl.log");
  fs.writeFileSync(path.join(dir, "flyctl"), `#!/bin/sh\necho "$@" >> "${log}"\nexit 0\n`, { mode: 0o755 });
  const repo = path.join(dir, "repo");
  fs.mkdirSync(repo);
  fs.writeFileSync(path.join(repo, "fly.toml"), 'app = "test"\n');
  await run([`http://127.0.0.1:9`], {
    PATH: `${dir}:${process.env.PATH}`, FLY_API_TOKEN: "fake-token", FLY_APP: "test-app",
    KEEPALIVE_RECREATE: "0", KEEPALIVE_REPO: repo, KEEPALIVE_RECREATE_WAIT: "0",
  });
  const calls = fs.existsSync(log) ? fs.readFileSync(log, "utf8") : "";
  assert.doesNotMatch(calls, /deploy/, "kapatıldığında dağıtım denenmemeli: " + calls);
});
