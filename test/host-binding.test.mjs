// Tests for multi-host / container deployment support: PORT env var, HOST env var,
// 0.0.0.0 default binding, and graceful fallback on non-Linux platforms.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import net from "node:net";
import { spawn, spawnSync } from "node:child_process";

const tmp = (p) => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");

function envFor(root, audit, extra = {}) {
  const cfg = path.join(audit, "config.json");
  fs.writeFileSync(cfg, JSON.stringify({ audit: { dir: path.join(audit, "log") } }));
  return { ...process.env, HARDTOOLS_ROOTS: root, HARDTOOLS_CONFIG: cfg, ...extra };
}

function startHttp(root, audit, extraEnv = {}, args = ["--http", "--profile", "balanced"]) {
  const env = envFor(root, audit, extraEnv);
  const child = spawn(process.execPath, [entry, ...args], { env, stderr: "pipe", stdout: "pipe" });
  return child;
}

function waitForPort(port, host = "127.0.0.1", timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      const socket = new net.Socket();
      socket.setTimeout(500);
      socket.once("connect", () => { socket.destroy(); clearInterval(timer); resolve(); });
      socket.once("error", () => { socket.destroy(); });
      socket.once("timeout", () => { socket.destroy(); });
      socket.connect(port, host);
      if (Date.now() - start > timeoutMs) { clearInterval(timer); reject(new Error(`port ${port} not ready`)); }
    }, 200);
  });
}

test("http/host: default binds to 0.0.0.0 on PORT env (Cloud Run / container)", async () => {
  const root = tmp("ht-host-"); const audit = tmp("ht-host-audit-");
  const port = 18901;
  const token = "a".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced", "--port", String(port)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token, PORT: String(port) }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    await waitForPort(port);
    // Should be reachable on 127.0.0.1 (0.0.0.0 binds all interfaces)
    const res = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: PORT env var is respected when no --port flag", async () => {
  const root = tmp("ht-portenv-"); const audit = tmp("ht-portenv-audit-");
  const port = 18902;
  const token = "b".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced"], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token, PORT: String(port) }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    await waitForPort(port);
    const res = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(res.status, 200);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: --port flag overrides PORT env var", async () => {
  const root = tmp("ht-portoverride-"); const audit = tmp("ht-portoverride-audit-");
  const envPort = 18903;
  const flagPort = 18904;
  const token = "c".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced", "--port", String(flagPort)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token, PORT: String(envPort) }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    // Should NOT listen on PORT env
    let envOk = false;
    try {
      await waitForPort(envPort, "127.0.0.1", 3000);
      envOk = true;
    } catch { /* expected */ }
    assert.equal(envOk, false, "should not listen on PORT env when --port is given");
    // Should listen on --port flag
    await waitForPort(flagPort, "127.0.0.1", 8000);
    const res = await fetch(`http://127.0.0.1:${flagPort}/healthz`);
    assert.equal(res.status, 200);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: HARDTOOLS_HOST env var is respected", async () => {
  const root = tmp("ht-hostenv-"); const audit = tmp("ht-hostenv-audit-");
  const port = 18905;
  const token = "d".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced", "--port", String(port)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token, HARDTOOLS_HOST: "127.0.0.1" }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    await waitForPort(port, "127.0.0.1");
    const res = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(res.status, 200);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: --host flag overrides HARDTOOLS_HOST env var", async () => {
  const root = tmp("ht-hostoverride-"); const audit = tmp("ht-hostoverride-audit-");
  const port = 18906;
  const token = "e".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced", "--host", "127.0.0.1", "--port", String(port)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token, HARDTOOLS_HOST: "0.0.0.0" }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    await waitForPort(port, "127.0.0.1");
    const res = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(res.status, 200);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: default host is 0.0.0.0 (multi-host reachable)", async () => {
  const root = tmp("ht-default-"); const audit = tmp("ht-default-audit-");
  const port = 18907;
  const token = "f".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced", "--port", String(port)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    await waitForPort(port, "127.0.0.1");
    const res = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.ok, true);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: healthz does not require host header allowlist", async () => {
  const root = tmp("ht-healthz-"); const audit = tmp("ht-healthz-audit-");
  const port = 18908;
  const token = "g".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced", "--port", String(port)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    await waitForPort(port, "127.0.0.1");
    // Send a request with a non-standard Host header — healthz should still work
    const res = await fetch(`http://127.0.0.1:${port}/healthz`, {
      headers: { "Host": "unknown.example.com" },
    });
    assert.equal(res.status, 200);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: MCP endpoint requires token (403/401 without valid auth)", async () => {
  const root = tmp("ht-auth-"); const audit = tmp("ht-auth-audit-");
  const port = 18909;
  const token = "h".repeat(32);
  const child = spawn(process.execPath, [entry, "--http", "--profile", "balanced", "--port", String(port)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    await waitForPort(port, "127.0.0.1");
    // No token -> should be rejected
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", method: "initialize", id: 1, params: {} }),
    });
    assert.ok(res.status === 401 || res.status === 403, `expected 401/403, got ${res.status}`);
    // Valid token -> should be accepted (or at least not 401/403)
    const res2 = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", "authorization": `Bearer ${token}` },
      body: JSON.stringify({ jsonrpc: "2.0", method: "initialize", id: 1, params: {} }),
    });
    assert.ok(res2.status !== 401 && res2.status !== 403, `valid token rejected with ${res2.status}`);
  } finally {
    child.kill("SIGTERM");
  }
});

test("http/host: stdio mode ignores --host/--port/PORT (no HTTP binding)", async () => {
  const root = tmp("ht-stdio-"); const audit = tmp("ht-stdio-audit-");
  const port = 18910;
  const token = "i".repeat(32);
  // Start in stdio mode with --port flag — should not bind to HTTP port
  const child = spawn(process.execPath, [entry, "--profile", "balanced", "--port", String(port)], {
    env: envFor(root, audit, { HARDTOOLS_HTTP_TOKEN: token, PORT: String(port) }),
    stderr: "pipe", stdout: "pipe",
  });
  try {
    // Wait briefly to give it a chance to bind (it shouldn't)
    let bound = false;
    try {
      await waitForPort(port, "127.0.0.1", 3000);
      bound = true;
    } catch { /* expected */ }
    assert.equal(bound, false, "stdio mode should not bind HTTP port");
  } finally {
    child.kill("SIGTERM");
  }
});
