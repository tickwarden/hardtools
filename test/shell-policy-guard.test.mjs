import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { runShell } from "../dist/shell.js";

function fixture(shell) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "ht-shell-policy-"));
  const policy = {
    profile: "open", roots: [root], protectedDirs: [],
    fs: { writeEnabled: true, denyRead: [], allowRead: [], denyWrite: [], secretScan: "off", requireHashForOverwrite: false, maxReadBytes: 1 << 20 },
    shell: {
      enabled: true, allowShellSyntax: true, denyCommands: [], denyArgs: [], allowCommands: [], shellDenyPatterns: [],
      allowRelativeExecutables: true, confineArgPaths: false, sanitizePath: false,
      timeoutMs: 2000, maxTimeoutMs: 2000, maxOutputBytes: 4096, maxConcurrent: 1, envAllow: ["PATH"],
      ...shell,
    },
    net: { enabled: false, schemes: ["https"], ports: [], allowDomains: [], denyDomains: [], loopbackPorts: [], requireAllowDomains: false, maxBytes: 1024, timeoutMs: 1000, maxRedirects: 0, cacheTtlSec: 0 },
  };
  return { root, policy };
}

test("shell command syntax cannot bypass argv command/argument policies", async () => {
  for (const shell of [
    { allowCommands: ["echo"] },
    { denyCommands: ["^echo(?:\\s|$)"] },
    { denyArgs: ["danger"] },
  ]) {
    const { root, policy } = fixture(shell);
    try {
      await assert.rejects(runShell(policy, { command: "echo safe; touch should-not-exist" }), e => e.code === "shell_policy_requires_argv");
      assert.equal(fs.existsSync(path.join(root, "should-not-exist")), false);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  }
});

test("shell wildcard allowlist and argv allowlist retain their intended behavior", async () => {
  const a = fixture({ allowCommands: ["*"] });
  try {
    const result = await runShell(a.policy, { command: "echo shell-syntax-still-works" });
    assert.match(result.text, /shell-syntax-still-works/);
  } finally { fs.rmSync(a.root, { recursive: true, force: true }); }

  const b = fixture({ allowShellSyntax: false, allowCommands: ["echo"] });
  try {
    const result = await runShell(b.policy, { argv: ["echo", "argv-still-works"] });
    assert.match(result.text, /argv-still-works/);
  } finally { fs.rmSync(b.root, { recursive: true, force: true }); }
});

test("background shell output refuses a symlinked workspace directory", async () => {
  const { root, policy } = fixture({});
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "ht-bg-outside-"));
  try {
    fs.symlinkSync(outside, path.join(root, "home"), "dir");
    await assert.rejects(runShell(policy, { argv: ["echo", "must-not-write"], is_bg: true }), e => e.code === "unsafe_output_path");
    assert.deepEqual(fs.readdirSync(outside), []);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("background shell output does not follow a pre-created output symlink", async () => {
  const { root, policy } = fixture({});
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "ht-bg-target-"));
  const target = path.join(outside, "must-stay-unchanged.txt");
  try {
    fs.mkdirSync(path.join(root, "home", "tmp"), { recursive: true });
    fs.writeFileSync(target, "original");
    fs.symlinkSync(target, path.join(root, "home", "tmp", "hardtools-bg-out-fixed-1.txt"));
    const result = await runShell(policy, { argv: ["echo", "background-safe"], is_bg: true, session_id: "fixed" });
    const output = path.join(root, "home", "tmp", path.basename(JSON.parse(result.text).output_file));
    let contents = "";
    for (let i = 0; i < 50; i++) {
      if (fs.existsSync(output)) contents = fs.readFileSync(output, "utf8");
      if (contents.includes("# bitti:")) break;
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.match(contents, /background-safe/);
    assert.match(contents, /# bitti: exit=0/);
    assert.equal(fs.readFileSync(target, "utf8"), "original");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("background jobs count toward maxConcurrent and missing executables do not crash the host", async () => {
  const { root, policy } = fixture({ maxConcurrent: 1 });
  try {
    const started = await runShell(policy, { argv: ["node", "-e", "setTimeout(() => {}, 350)"], is_bg: true, session_id: "limit" });
    assert.equal(JSON.parse(started.text).status, "started");
    await assert.rejects(runShell(policy, { argv: ["echo", "over-limit"], is_bg: true }), e => e.code === "busy");
    const output = path.join(root, "home", "tmp", path.basename(JSON.parse(started.text).output_file));
    for (let i = 0; i < 60; i++) {
      if (fs.existsSync(output) && fs.readFileSync(output, "utf8").includes("# bitti:")) break;
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.match(fs.readFileSync(output, "utf8"), /# bitti: exit=0/);

    const missing = await runShell(policy, { argv: ["hardtools-command-that-does-not-exist"], is_bg: true, session_id: "missing" });
    const missingOutput = path.join(root, "home", "tmp", path.basename(JSON.parse(missing.text).output_file));
    let contents = "";
    for (let i = 0; i < 60; i++) {
      if (fs.existsSync(missingOutput)) contents = fs.readFileSync(missingOutput, "utf8");
      if (contents.includes("spawn_error=")) break;
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.match(contents, /spawn_error=/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
