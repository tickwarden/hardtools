import test from "node:test";
import assert from "node:assert/strict";
import { loadPolicy, resolveTerminal, terminalWarnings } from "../dist/config.js";
delete process.env.HARDTOOLS_TERMINAL_LEVEL; // test paketinin normal varsayılanını kaldır; burada seviyeler açıkça kurulur

const load = (override, profile) => loadPolicy({ override, configPath: null, profile, roots: [process.cwd()] });

test("terminal: balanced default is custom (limited), not enforced yet", () => {
  const p = load({}, "balanced");
  assert.equal(p.terminal.level, "custom");
  assert.equal(p.terminal.enforced, false);
});

test("terminal: open default is normal and warns about full access", () => {
  const p = load({}, "open");
  assert.equal(p.terminal.level, "normal");
  assert.ok(terminalWarnings(p.terminal).some(w => w.includes("TAM erişim")));
});

test("terminal: root is rejected outside open profile", () => {
  assert.throws(() => load({ terminal: { level: "root" } }, "balanced"), /yalnız "open"/);
  assert.throws(() => load({ terminal: { level: "root" } }, "strict"), /yalnız "open"/);
});

test("terminal: root in open defaults to closed network (allowlist empty)", () => {
  const p = load({ terminal: { level: "root" } }, "open");
  assert.equal(p.terminal.level, "root");
  assert.equal(p.terminal.network.mode, "none");
  assert.deepEqual(p.terminal.network.allowDomains, []);
});

test("terminal: custom keeps its own network settings regardless of level", () => {
  const p = load({ terminal: { level: "custom", network: { mode: "allowlist", allowDomains: ["api.github.com"] } } }, "open");
  assert.equal(p.terminal.level, "custom");
  assert.deepEqual(p.terminal.network.allowDomains, ["api.github.com"]);
});

test("terminal: unknown level and unknown keys are rejected", () => {
  assert.throws(() => load({ terminal: { level: "admin" } }, "open"));
  assert.throws(() => load({ terminal: { level: "custom", shell: true } }, "open"));
});

test("terminal: resolveTerminal without config uses profile defaults", () => {
  assert.equal(resolveTerminal("open", undefined).level, "normal");
  assert.equal(resolveTerminal("strict", undefined).level, "custom");
});

test("terminal: HARDTOOLS_TERMINAL_LEVEL overrides file; root still needs open", () => {
  const prev = process.env.HARDTOOLS_TERMINAL_LEVEL;
  try {
    process.env.HARDTOOLS_TERMINAL_LEVEL = "root";
    assert.throws(() => load({}, "balanced"), /yalnız "open"/);
    assert.equal(load({}, "open").terminal.level, "root");
    process.env.HARDTOOLS_TERMINAL_LEVEL = "admin";
    assert.throws(() => load({}, "open"), /geçersiz/);
  } finally {
    if (prev === undefined) delete process.env.HARDTOOLS_TERMINAL_LEVEL; else process.env.HARDTOOLS_TERMINAL_LEVEL = prev;
  }
});

test("terminal: HARDTOOLS_TERMINAL_ALLOW_DOMAINS feeds the network allowlist", () => {
  const prev = process.env.HARDTOOLS_TERMINAL_ALLOW_DOMAINS;
  try {
    process.env.HARDTOOLS_TERMINAL_ALLOW_DOMAINS = "api.github.com, registry.npmjs.org";
    assert.deepEqual(load({}, "open").terminal.network.allowDomains, ["api.github.com", "registry.npmjs.org"]);
  } finally {
    if (prev === undefined) delete process.env.HARDTOOLS_TERMINAL_ALLOW_DOMAINS; else process.env.HARDTOOLS_TERMINAL_ALLOW_DOMAINS = prev;
  }
});

test("terminal: custom without explicit network inherits the policy network (keeps operator HTTPS)", () => {
  assert.equal(load({}, "balanced").terminal.network.mode, "inherit");
  assert.equal(load({ terminal: { level: "custom" } }, "open").terminal.network.mode, "inherit");
});
