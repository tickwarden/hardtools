// AI-generated (Claude, Anthropic), 2026-12-20. Requires human security review before production use. See CREDITS.md.
// İnceleme hesabı: /authorize kullanıcı adı + parola ister; doğru girişte izin kodu üretir.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");
const TOKEN = crypto.randomBytes(32).toString("hex");
const USER = "reviewer";
const PASS = "review-pass-0123456789";
const CB = "https://chatgpt.com/connector/oauth/abc123";

async function start(extraEnv) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ht-rev-")));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const env = { ...process.env, HARDTOOLS_ROOTS: root, HARDTOOLS_HTTP_TOKEN: TOKEN,
    HARDTOOLS_ALLOWED_HOSTS: `127.0.0.1:${port}`, ...extraEnv };
  delete env.HARDTOOLS_CONFIG;
  delete env.HARDTOOLS_OAUTH_GITHUB_CLIENT_ID;
  const child = spawn(process.execPath, [entry, "--http", "--host", "127.0.0.1", "--port", String(port), "--profile", "balanced"],
    { env, stdio: ["ignore", "ignore", "pipe"] });
  let err = "";
  child.stderr.on("data", d => { err += d; });
  for (let i = 0; i < 80 && !/listening/.test(err) && child.exitCode === null; i++) await new Promise(r => setTimeout(r, 100));
  return { base: `http://127.0.0.1:${port}`, child, err: () => err };
}

async function authorizeParams(base) {
  const reg = await (await fetch(base + "/register", { method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [CB] }) })).json();
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: CB,
    code_challenge: challenge, code_challenge_method: "S256", state: "s1" });
}

test("review account: /authorize asks for username and password, not an access token", async () => {
  const s = await start({ HARDTOOLS_REVIEW_USER: USER, HARDTOOLS_REVIEW_PASSWORD: PASS });
  try {
    const q = await authorizeParams(s.base);
    const res = await fetch(`${s.base}/authorize?${q}`, { redirect: "manual" });
    const html = await res.text();
    assert.equal(res.status, 200);
    assert.match(html, /name="review_user"/);
    assert.match(html, /name="review_password"/);
    assert.doesNotMatch(html, /name="access_token"/, "inceleme modunda token formu gösterilmemeli");
  } finally { s.child.kill(); }
});

test("review account: wrong password is rejected, right password issues a code", async () => {
  const s = await start({ HARDTOOLS_REVIEW_USER: USER, HARDTOOLS_REVIEW_PASSWORD: PASS });
  try {
    const q = await authorizeParams(s.base);
    const post = (body, accept) => fetch(`${s.base}/authorize`, { method: "POST", redirect: "manual",
      headers: { "content-type": "application/x-www-form-urlencoded", accept },
      body: new URLSearchParams({ ...Object.fromEntries(q), ...body }).toString() });
    const bad = await post({ review_user: USER, review_password: "yanlis-parola-0000" }, "application/json");
    assert.equal(bad.status, 401);
    assert.equal(bad.headers.get("location"), null, "hatalı girişte kod/yönlendirme olmamalı");
    const ok = await post({ review_user: USER, review_password: PASS }, "application/json");
    assert.equal(ok.status, 302);
    const loc = new URL(ok.headers.get("location"));
    assert.equal(loc.origin + loc.pathname, CB);
    assert.ok(loc.searchParams.get("code"), "başarılı girişte izin kodu olmalı");
    assert.equal(loc.searchParams.get("state"), "s1");
  } finally { s.child.kill(); }
});

test("review account: partial configuration refuses to start", async () => {
  const s = await start({ HARDTOOLS_REVIEW_USER: USER });
  try {
    await new Promise(r => { if (s.child.exitCode !== null) r(); else s.child.on("exit", r); });
    assert.notEqual(s.child.exitCode, 0);
    assert.match(s.err(), /HARDTOOLS_REVIEW_PASSWORD/);
  } finally { s.child.kill(); }
});
