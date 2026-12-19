// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// The `custom` profile: base, extends, validation, per-tool rules, operator ceiling, lint, loosening, and the
// invariant that the model has no way to reach the policy editor.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadPolicy } from "../dist/config.js";
import { validateData } from "../dist/policy-store.js";
import { Audit } from "../dist/audit.js";
import { createServer } from "../dist/server.js";
import { ALL_TOOLS } from "../dist/settings.js";
import {
  ALWAYS_ON_TOOLS, ToolLimiter, assertKnownTools, diffOverrides, limiterFor, lintPolicy, loosening,
  narrowAllowCommands, narrowAllowDomains, toolDisabledByPolicy,
} from "../dist/custom-profile.js";

const tmp = () => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "ht-custom-")));
const root = tmp();
const custom = (override = {}, extra = {}) => loadPolicy({ roots: [root], configPath: null, override: { profile: "custom", ...override }, ...extra });
const builtin = (profile) => loadPolicy({ roots: [root], configPath: null, profile });
const src = (f) => fs.readFileSync(new URL(`../src/${f}`, import.meta.url), "utf8");

test("custom base: balanced ergonomics + strict write-protection + fail-closed audit", () => {
  const p = custom();
  assert.equal(p.profile, "custom");
  assert.equal(p.baseProfile, "balanced");
  assert.deepEqual(p.custom, { extends: null, lock: false, tools: {} });
  assert.deepEqual(p.fs.denyWrite, builtin("strict").fs.denyWrite);
  assert.equal(p.audit.failClosed, true);
  assert.equal(p.shell.allowShellSyntax, builtin("balanced").shell.allowShellSyntax);
  assert.deepEqual(p.net, builtin("balanced").net);
});

test("custom.extends starts from a built-in profile instead", () => {
  for (const base of ["strict", "balanced", "open"]) {
    const p = custom({ custom: { extends: base } }, base === "open" ? {} : {});
    assert.equal(p.baseProfile, base);
    assert.deepEqual(p.shell, builtin(base).shell, `${base} shell`);
    assert.deepEqual(p.net, builtin(base).net, `${base} net`);
  }
});

test("every override the built-in profiles accept also works under custom, on top of the base", () => {
  const p = custom({ shell: { timeoutMs: 1234, denyCommands: ["^rm "] }, fs: { denyRead: [".env"] }, audit: { keepSegments: 3 } });
  assert.equal(p.shell.timeoutMs, 1234);
  assert.deepEqual(p.shell.denyCommands, ["^rm "]);   // arrays replace, as for the built-in profiles
  assert.deepEqual(p.fs.denyRead, [".env"]);
  assert.equal(p.audit.keepSegments, 3);
  assert.equal(p.fs.denyWrite.includes(".git"), true); // untouched base value survives
});

test("validation: typos, a custom block without the custom profile, and management tools are rejected", () => {
  const bad = (override, re) => assert.throws(() => custom(override), re);
  bad({ custom: { lok: true } }, /invalid config/);
  bad({ custom: { extends: "dev" } }, /invalid config/);
  bad({ custom: { tools: { ht_shell: { enabled: false, maxCalls: 1 } } } }, /invalid config/);
  bad({ custom: { tools: { shell: { enabled: false } } } }, /invalid config/);
  bad({ custom: { tools: { ht_shell: { maxCallsPerMinute: 0 } } } }, /invalid config/);
  for (const t of ALWAYS_ON_TOOLS) bad({ custom: { tools: { [t]: { enabled: false } } } }, /cannot be disabled/);
  assert.throws(() => loadPolicy({ roots: [root], configPath: null, override: { profile: "balanced", custom: { lock: true } } }),
    /"custom" block but the active profile is "balanced"/);
  assert.throws(() => loadPolicy({ roots: [root], configPath: null, profile: "strict", override: { profile: "custom", custom: {} } }),
    /"custom" block but the active profile is "strict"/);
  assert.throws(() => loadPolicy({ roots: [root], configPath: null, profile: "toString" }), /unknown profile/);
});

test("custom always refuses a filesystem root or the bare home directory, even when it extends open", () => {
  for (const extendsFrom of [undefined, "open", "balanced"]) {
    const o = { profile: "custom", ...(extendsFrom ? { custom: { extends: extendsFrom } } : {}) };
    assert.throws(() => loadPolicy({ roots: ["/"], configPath: null, override: o }), /refusing filesystem root/);
    assert.throws(() => loadPolicy({ roots: [os.homedir()], configPath: null, override: o }), /refusing the home directory/);
  }
  assert.doesNotThrow(() => loadPolicy({ roots: ["/"], configPath: null, profile: "open" }));   // built-in open unchanged
});

test("the config directory is protected even before the file exists", () => {
  const dir = path.join(tmp(), "later", "created");
  const p = loadPolicy({ roots: [root], configPath: path.join(dir, "config.json") });
  assert.ok(p.protectedDirs.some((d) => d === path.join(fs.realpathSync(path.dirname(path.dirname(dir))), "later", "created")), p.protectedDirs.join(","));
});

test("policy source version is recorded so the panel can tell 'restart needed'", () => {
  const dir = tmp(), cfg = path.join(dir, "c.json");
  fs.writeFileSync(cfg, JSON.stringify({ profile: "custom" }));
  const p = loadPolicy({ roots: [root], configPath: cfg });
  assert.equal(p.source.file, fs.realpathSync(cfg));
  assert.match(p.source.version, /^[0-9a-f]{16}$/);
  assert.equal(loadPolicy({ roots: [root], configPath: null }).source.version, null);
});

test("unknown tool names are an error (a typo would leave that tool unrestricted)", () => {
  const p = custom({ custom: { tools: { ht_shel: { enabled: false } } } });
  assert.throws(() => assertKnownTools(p, ALL_TOOLS), /unknown tool\(s\): ht_shel/);
  assert.doesNotThrow(() => assertKnownTools(custom({ custom: { tools: { ht_shell: { enabled: false } } } }), ALL_TOOLS));
  const audit = new Audit(path.join(root, "a1"), true);
  assert.throws(() => createServer(p, audit), /unknown tool/);
});

test("ToolLimiter: sliding one-minute window, per tool, deterministic clock", () => {
  let now = 1_000_000;
  const l = new ToolLimiter({ ht_a: { maxCallsPerMinute: 2 }, ht_b: { enabled: true } }, () => now);
  l.check("ht_a"); l.check("ht_a");
  assert.throws(() => l.check("ht_a"), (e) => e.code === "rate_limited" && /2 call\(s\) per minute/.test(e.message));
  for (let i = 0; i < 50; i++) l.check("ht_b");   // a rule without a limit does not limit
  l.check("ht_unknown");
  now += 59_000; assert.throws(() => l.check("ht_a"));
  now += 2_000; l.check("ht_a");                   // the first call has left the window
});

test("limits are process-wide: Policy objects derived from the same custom block share one limiter", () => {
  const p = custom({ custom: { tools: { ht_search: { maxCallsPerMinute: 1 } } } });
  const derived = { ...p, shell: { ...p.shell } };   // what index.ts policyFor() does per authorization
  assert.equal(limiterFor(derived), limiterFor(p));
  limiterFor(p).check("ht_search");
  assert.throws(() => limiterFor(derived).check("ht_search"));
  assert.doesNotThrow(() => limiterFor(builtin("balanced")).check("ht_search"));   // no custom block → no limits
});

test("toolDisabledByPolicy never applies to the management tools", () => {
  const p = custom({ custom: { tools: { ht_fetch: { enabled: false } } } });
  assert.equal(toolDisabledByPolicy(p, "ht_fetch"), true);
  assert.equal(toolDisabledByPolicy(p, "ht_shell"), false);
  const handBuilt = { custom: { extends: null, lock: false, tools: { ht_manage_tool: { enabled: false } } } };
  assert.equal(toolDisabledByPolicy(handBuilt, "ht_manage_tool"), false);
  assert.equal(toolDisabledByPolicy(builtin("strict"), "ht_fetch"), false);
});

test("under custom, a user's own lists can only narrow the operator's", () => {
  assert.deepEqual(narrowAllowCommands([], ["git"]), ["git"]);                       // no operator list → user narrows freely
  assert.deepEqual(narrowAllowCommands(["git", "npm"], ["git", "rm"]), ["git"]);     // intersection
  assert.deepEqual(narrowAllowCommands(["git"], ["rm"]), ["git"]);                   // never widens, never empties
  assert.deepEqual(narrowAllowDomains([], ["a.com"]), ["a.com"]);
  assert.deepEqual(narrowAllowDomains(["github.com"], ["*"]), ["github.com"]);       // the bypass the built-in profiles still have
  assert.deepEqual(narrowAllowDomains(["github.com"], ["api.github.com", "evil.com", "*.com", "xgithub.com"]), ["api.github.com"]);
  assert.deepEqual(narrowAllowDomains(["*"], ["a.com", "*.b.com"]), ["a.com", "*.b.com"]);
});

test("the shipped custom example is a valid policy with only 'info' findings", () => {
  const ex = JSON.parse(fs.readFileSync(new URL("../hardtools.config.custom.example.json", import.meta.url), "utf8"));
  assert.deepEqual(validateData(ex, ALL_TOOLS), []);
  const p = loadPolicy({ roots: [root], configPath: null, override: ex });
  assert.equal(p.profile, "custom");
  assert.deepEqual(lintPolicy(p).filter((f) => f.level === "warn"), []);
  assert.deepEqual(p.custom.tools, { ht_fetch: { maxCallsPerMinute: 30 }, ht_image_search: { enabled: false } });
});

test("lint: envAllow \"*\" is described accurately (secret-looking names are still filtered by the shell)", () => {
  const f = lintPolicy(custom({ shell: { envAllow: ["*"] } })).find((x) => x.id === "shell-env-all");
  assert.match(f.message, /TOKEN\/SECRET\/PASSWORD\/API_KEY gibi görünenler hariç/);
});

test("lint: findings for a loose policy, none of 'warn' level for a hardened one", () => {
  const ids = (p) => lintPolicy(p).map((f) => f.id);
  const loose = custom({ net: { allowDomains: [], requireAllowDomains: false, denyDomains: [] }, shell: { envAllow: ["*"], confineArgPaths: false },
    fs: { secretScan: "off", denyRead: [], denyWrite: [] } });
  for (const id of ["net-open-egress", "net-metadata", "shell-env-all", "shell-unconfined", "fs-secret-scan-off", "fs-deny-read-empty", "fs-git-writable"]) {
    assert.ok(ids(loose).includes(id), `${id} in ${ids(loose)}`);
  }
  const hardened = custom({ custom: { lock: true }, net: { requireAllowDomains: true, allowDomains: ["github.com"], denyDomains: ["metadata.google.internal"] },
    shell: { allowCommands: ["git", "node"] } });
  assert.deepEqual(lintPolicy(hardened).filter((f) => f.level === "warn"), []);
  assert.ok(ids(custom()).includes("policy-unlocked"));
  assert.equal(ids(hardened).includes("policy-unlocked"), false);
  assert.equal(ids(builtin("balanced")).includes("policy-unlocked"), false);
});

test("loosening: tightening is silent; each way of weakening is reported", () => {
  const base = custom();
  assert.deepEqual(loosening(base, base), []);
  assert.deepEqual(loosening(base, custom({ shell: { timeoutMs: 1000 }, fs: { denyRead: [...base.fs.denyRead, "x"] }, custom: { lock: true } })), []);
  const l = (o) => loosening(base, custom(o));
  assert.match(l({ fs: { secretScan: "off" } })[0], /fs\.secretScan: block → off/);
  assert.match(l({ fs: { denyWrite: base.fs.denyWrite.filter((x) => x !== ".git") } })[0], /fs\.denyWrite: "\.git" kaldırıldı/);
  assert.match(l({ shell: { maxTimeoutMs: base.shell.maxTimeoutMs + 1 } })[0], /shell\.maxTimeoutMs/);
  assert.match(l({ shell: { confineArgPaths: false } })[0], /confineArgPaths: true → false/);
  assert.match(l({ audit: { failClosed: false } })[0], /audit\.failClosed/);
  assert.match(l({ audit: { keepSegments: 2 } })[0], /eski kanıt silinir/);
  const strictBase = custom({ custom: { extends: "strict" } });
  assert.deepEqual(strictBase.net.schemes, ["https"]);
  assert.match(loosening(strictBase, custom({ custom: { extends: "strict" }, net: { schemes: ["https", "http"] } })).join(), /net\.schemes: "http" eklendi/);
  const locked = custom({ custom: { lock: true, tools: { ht_fetch: { enabled: false }, ht_search: { maxCallsPerMinute: 5 } } } });
  assert.deepEqual(loosening(locked, custom({ custom: { lock: false, tools: { ht_fetch: { enabled: false }, ht_search: { maxCallsPerMinute: 5 } } } })), ["custom.lock: true → false"]);
  assert.match(loosening(locked, custom({ custom: { lock: true, tools: { ht_search: { maxCallsPerMinute: 5 } } } })).join(), /custom\.tools\.ht_fetch: yeniden etkin/);
  assert.match(loosening(locked, custom({ custom: { lock: true, tools: { ht_fetch: { enabled: false }, ht_search: { maxCallsPerMinute: 50 } } } })).join(), /ht_search\.maxCallsPerMinute: gevşetildi/);
  assert.match(loosening(locked, custom({ custom: { lock: true, tools: { ht_fetch: { enabled: false } } } })).join(), /ht_search\.maxCallsPerMinute: kaldırıldı/);
  const strictNet = custom({ custom: { extends: "strict" }, net: { allowDomains: ["a.com"], ports: [443] } });
  assert.match(loosening(strictNet, custom({ custom: { extends: "strict" }, net: { allowDomains: [], ports: [443] } })).join(), /allowDomains: izin listesi kaldırıldı/);
  assert.match(loosening(strictNet, custom({ custom: { extends: "strict" }, net: { allowDomains: ["a.com", "b.com"], ports: [443] } })).join(), /allowDomains: "b\.com" eklendi/);
});

test("diffOverrides: leaf-by-leaf, arrays as a whole, additions and removals", () => {
  const a = { profile: "custom", shell: { timeoutMs: 1, denyArgs: ["x"] }, gone: { deep: 1 } };
  const b = { profile: "custom", shell: { timeoutMs: 2, denyArgs: ["x"] }, fs: { secretScan: "off" } };
  assert.deepEqual(diffOverrides(a, b), [
    { path: "fs.secretScan", from: undefined, to: "off" },
    { path: "gone.deep", from: 1, to: undefined },
    { path: "shell.timeoutMs", from: 1, to: 2 },
  ]);
  assert.deepEqual(diffOverrides(a, a), []);
  assert.deepEqual(diffOverrides({ shell: { denyArgs: ["x"] } }, { shell: { denyArgs: ["x", "y"] } }).map((c) => c.path), ["shell.denyArgs"]);
});

async function connect(policy) {
  const audit = new Audit(path.join(tmp(), "audit"), true);
  const server = createServer(policy, audit);
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test", version: "1" });
  await Promise.all([server.connect(a), client.connect(b)]);
  return { client, audit, close: () => client.close() };
}

test("server: a tool disabled by policy is not advertised, and a rate-limited tool is refused and audited", async () => {
  const { client, audit, close } = await connect(custom({ custom: { tools: { ht_fetch: { enabled: false }, ht_search: { maxCallsPerMinute: 2 } } } }));
  try {
    const names = (await client.listTools()).tools.map((t) => t.name);
    assert.equal(names.includes("ht_fetch"), false);
    assert.equal(names.includes("ht_search"), true);
    for (const t of ALWAYS_ON_TOOLS) assert.ok(names.includes(t), `${t} must stay available`);
    const call = () => client.callTool({ name: "ht_search", arguments: { pattern: "zzz-nothing" } });
    assert.notEqual((await call()).isError, true);
    assert.notEqual((await call()).isError, true);
    const denied = await call();
    assert.equal(denied.isError, true);
    assert.match(denied.content[0].text, /rate_limited.*2 call\(s\) per minute/);
    const log = fs.readFileSync(audit.file, "utf8");
    assert.match(log, /"ev":"deny"[^\n]*rate_limited/);
    const status = JSON.parse((await client.callTool({ name: "ht_status", arguments: {} })).content[0].text);
    assert.equal(status.profile, "custom");
    assert.equal(status.baseProfile, "balanced");
    assert.deepEqual(status.custom.toolRules.sort(), ["ht_fetch", "ht_search"]);
  } finally { await close(); }
});

test("server: built-in profiles are unaffected (no limits, all tools)", async () => {
  const { client, close } = await connect(builtin("balanced"));
  try {
    const names = (await client.listTools()).tools.map((t) => t.name);
    assert.ok(names.includes("ht_fetch") && names.includes("ht_search"));
    for (let i = 0; i < 5; i++) assert.notEqual((await client.callTool({ name: "ht_search", arguments: { pattern: "zzz" } })).isError, true);
    assert.equal(JSON.parse((await client.callTool({ name: "ht_status", arguments: {} })).content[0].text).custom, undefined);
  } finally { await close(); }
});

test("invariant: no MCP-reachable module can read or write the policy file", () => {
  // The policy editor must stay terminal/panel-only. If one of these starts importing it, the model could loosen its own limits.
  for (const f of ["server.ts", "operator-tool.ts", "shell.ts", "fs-tools.ts", "workspace.ts"]) {
    if (!fs.existsSync(new URL(`../src/${f}`, import.meta.url))) continue;
    assert.doesNotMatch(src(f), /policy-store|policy-cli|panel-policy/, `${f} must not import the policy editor`);
  }
  assert.doesNotMatch(src("operator-tool.ts"), /writePolicyFile|PolicyAdmin|custom\.lock/, "ht_operator must not expose policy editing");
});
