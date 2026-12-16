// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// Documentation must not drift from the code: registered tools, the ALL_TOOLS catalog and the README table agree.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { checkDocs, parseCatalog, parseReadmeTools, parseRegistered } from "../scripts/check-docs.mjs";

const read = (f) => fs.readFileSync(new URL(`../${f}`, import.meta.url), "utf8");

const server = `register("ht_a", {}, x); register(\n  "ht_b",\n {}, y);`;
const settings = `export const ALL_TOOLS = [\n "ht_a", "ht_b",\n] as const;`;
const readme = (rows, status = "> **Durum:** kod AI") =>
  `# x\n\n${status}\n\n## Araçlar\n\n| Araç | Karşılık | Ne |\n|---|---|---|\n${rows}\n\n## Sonraki\n| \`ht_zzz\` | x | y |\n`;
const base = { serverSrc: server, settingsSrc: settings, pkgVersion: "1.2.3" };

test("the repository documentation matches the code", () => {
  const problems = checkDocs({
    serverSrc: read("src/server.ts"), settingsSrc: read("src/settings.ts"),
    readme: read("README.md"), pkgVersion: JSON.parse(read("package.json")).version,
  });
  assert.deepEqual(problems, []);
});

test("a registered tool missing from the README table is reported", () => {
  const p = checkDocs({ ...base, readme: readme("| `ht_a` | - | x |") });
  assert.deepEqual(p, ["tool ht_b is registered but missing from the README tool table"]);
});

test("a README row for a tool that does not exist is reported", () => {
  const p = checkDocs({ ...base, readme: readme("| `ht_a` | - | x |\n| `ht_b` | - | x |\n| `ht_ghost` | - | x |") });
  assert.deepEqual(p, ["README documents ht_ghost but it is not registered in src/server.ts"]);
});

test("one cell may document several tools, and rows after the section do not count", () => {
  const r = readme("| `ht_a` / `ht_b` | vars | x |");
  assert.deepEqual(parseReadmeTools(r), ["ht_a", "ht_b"]);
  assert.deepEqual(checkDocs({ ...base, readme: r }), []);
});

test("ALL_TOOLS drift is reported in both directions", () => {
  const r = readme("| `ht_a` | - | x |\n| `ht_b` | - | x |");
  const p = checkDocs({ ...base, settingsSrc: `export const ALL_TOOLS = ["ht_a", "ht_old"] as const;`, readme: r });
  assert.deepEqual(p, [
    "tool ht_b is registered but missing from ALL_TOOLS in src/settings.ts",
    "ALL_TOOLS lists ht_old but it is not registered in src/server.ts",
  ]);
});

test("a stale hard-coded version in the status line is reported; no version is fine", () => {
  const rows = "| `ht_a` | - | x |\n| `ht_b` | - | x |";
  assert.match(checkDocs({ ...base, readme: readme(rows, "> **Durum:** v1.0.0, kod AI") })[0], /says v1\.0\.0 but package\.json is 1\.2\.3/);
  assert.deepEqual(checkDocs({ ...base, readme: readme(rows, "> **Durum:** v1.2.3, kod AI") }), []);
  assert.deepEqual(checkDocs({ ...base, readme: readme(rows) }), []);
});

test("parsers are not silently empty on the real sources", () => {
  assert.ok(parseRegistered(read("src/server.ts")).length >= 30);
  assert.ok(parseCatalog(read("src/settings.ts")).length >= 30);
  assert.ok(parseReadmeTools(read("README.md")).length >= 30);
});
