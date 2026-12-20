import test from "node:test";
import assert from "node:assert/strict";
import { decideTerminal, applyTerminal } from "../dist/terminal-enforce.js";

const T = (level, network = {}) => ({
  level,
  network: { mode: "none", allowDomains: [], denyDomains: [], allowPorts: [], ...network },
  enforced: false,
});

test("matrix: normal is host on every platform (unchanged behaviour)", () => {
  for (const plat of ["linux", "win32", "darwin"]) assert.equal(decideTerminal(T("normal"), plat).mode, "host");
  assert.equal(decideTerminal(undefined, "win32").mode, "host");
});

test("matrix: custom/root are refused outside Linux (no silent host fallback)", () => {
  for (const level of ["custom", "root"]) for (const plat of ["win32", "darwin"]) {
    const d = decideTerminal(T(level, { mode: "allowlist", allowDomains: ["api.github.com"] }), plat);
    assert.equal(d.mode, "refused");
    assert.match(d.reason, /zorlanamaz/);
  }
});

test("matrix: linux custom/root isolated; network none unless domains are listed", () => {
  assert.deepEqual(decideTerminal(T("custom"), "linux"), { mode: "isolated", network: "none" });
  assert.deepEqual(decideTerminal(T("root", { mode: "allowlist" }), "linux"), { mode: "isolated", network: "none" });
  assert.deepEqual(decideTerminal(T("root", { mode: "allowlist", allowDomains: ["x.org"] }), "linux"), { mode: "isolated", network: "allowlist" });
  assert.deepEqual(decideTerminal(T("custom", { mode: "open" }), "linux"), { mode: "isolated", network: "open" });
});

test("matrix: allowPorts without 443 is refused (HTTPS proxy only)", () => {
  const d = decideTerminal(T("custom", { mode: "allowlist", allowDomains: ["x.org"], allowPorts: [8080] }), "linux");
  assert.equal(d.mode, "refused");
});

test("apply: refused disables shell; isolated sets workspace and derived network", () => {
  const base = { shell: { enabled: true }, workspaceHttps: false, net: { enabled: false, schemes: ["http"], ports: [], allowDomains: [], denyDomains: [], requireAllowDomains: false } };
  const t = T("root", { mode: "allowlist", allowDomains: ["api.github.com"], denyDomains: ["evil.example"] });
  const refused = applyTerminal(base, decideTerminal(T("custom"), "win32"), T("custom"));
  assert.equal(refused.shell.enabled, false);
  const iso = applyTerminal(base, decideTerminal(t, "linux"), t);
  assert.equal(iso.shellWorker, "workspace");
  assert.equal(iso.workspaceHttps, true);
  assert.deepEqual(iso.net.schemes, ["https"]);
  assert.deepEqual(iso.net.allowDomains, ["api.github.com"]);
  assert.deepEqual(iso.net.denyDomains, ["evil.example"]);
  assert.equal(iso.net.requireAllowDomains, true);
  const none = applyTerminal(base, decideTerminal(T("custom"), "linux"), T("custom"));
  assert.equal(none.workspaceHttps, false);
  assert.equal(none.net, base.net);
});

test("panel: preview rejects terminal.level root (root only via CLI/CI)", async () => {
  const { PolicyAdmin } = await import("../dist/panel-policy.js");
  const admin = new PolicyAdmin({ configPath: null, running: { profile: "custom", roots: [process.cwd()], custom: { extends: "open", lock: false } }, knownTools: [] });
  const r = admin.preview(JSON.stringify({ profile: "custom", custom: { extends: "open" }, terminal: { level: "root" } }));
  assert.equal(r.ok, false);
  assert.match(r.errors.join(" "), /panelden verilemez/);
});

test("apply: inherit keeps the policy network untouched (operator HTTPS preserved)", () => {
  const base = { shell: { enabled: true }, workspaceHttps: true, net: { enabled: true, schemes: ["https"], ports: [443], allowDomains: [], denyDomains: [], requireAllowDomains: false } };
  const d = decideTerminal(T("custom", { mode: "inherit" }), "linux");
  assert.deepEqual(d, { mode: "isolated", network: "inherit" });
  const out = applyTerminal(base, d, T("custom", { mode: "inherit" }));
  assert.equal(out.shellWorker, "workspace");
  assert.equal(out.workspaceHttps, true);
  assert.equal(out.net, base.net);
});
