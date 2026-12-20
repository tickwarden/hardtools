// AI-generated (Claude, Anthropic), 2026-12-20. Requires human security review before production use. See CREDITS.md.
// ChatGPT Plugin Dizini alan doğrulama rotası: /.well-known/openai-apps-challenge
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");
const TOKEN = crypto.randomBytes(32).toString("hex");
const CHALLENGE = "openai-challenge-abcdefgh1234";

async function start(extraEnv) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ht-chal-")));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const env = { ...process.env, HARDTOOLS_ROOTS: root, HARDTOOLS_HTTP_TOKEN: TOKEN,
    HARDTOOLS_ALLOWED_HOSTS: `127.0.0.1:${port}`, ...extraEnv };
  delete env.HARDTOOLS_CONFIG;
  const child = spawn(process.execPath, [entry, "--http", "--host", "127.0.0.1", "--port", String(port), "--profile", "balanced"],
    { env, stdio: ["ignore", "ignore", "pipe"] });
  let err = "";
  child.stderr.on("data", d => { err += d; });
  for (let i = 0; i < 80 && !/listening/.test(err) && child.exitCode === null; i++) await new Promise(r => setTimeout(r, 100));
  return { base: `http://127.0.0.1:${port}`, child };
}

test("openai apps challenge: serves exactly the configured token as plain text", async () => {
  const s = await start({ HARDTOOLS_OPENAI_CHALLENGE: CHALLENGE });
  try {
    const res = await fetch(s.base + "/.well-known/openai-apps-challenge");
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type") ?? "", /^text\/plain/);
    assert.equal(await res.text(), CHALLENGE, "yalnızca token dönmeli (JSON veya liste değil)");
  } finally { s.child.kill(); }
});

test("openai apps challenge: 404 when no token is configured", async () => {
  const s = await start({ HARDTOOLS_OPENAI_CHALLENGE: "" });
  try {
    const res = await fetch(s.base + "/.well-known/openai-apps-challenge");
    assert.equal(res.status, 404);
  } finally { s.child.kill(); }
});
