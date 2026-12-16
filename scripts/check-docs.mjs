// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// Fails when the documentation drifts from the code:
//   - every tool registered in src/server.ts must be in the README "Araçlar" table, and vice versa
//   - src/settings.ts ALL_TOOLS (the on/off catalog) must list exactly the registered tools
//   - a version number in the README "Durum" line must equal package.json's
// Usage: node scripts/check-docs.mjs      (also exercised by test/docs-tools.test.mjs)
import fs from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";

const uniq = (a) => [...new Set(a)].sort();

export function parseRegistered(serverSrc) {
  return uniq([...serverSrc.matchAll(/register\(\s*"(ht_[a-z0-9_]+)"/g)].map((m) => m[1]));
}

export function parseCatalog(settingsSrc) {
  const m = /export const ALL_TOOLS = \[([\s\S]*?)\] as const/.exec(settingsSrc);
  return m ? uniq([...m[1].matchAll(/"(ht_[a-z0-9_]+)"/g)].map((x) => x[1])) : [];
}

/** Tool names from the first cell of each table row in the "## Araçlar" section. */
export function parseReadmeTools(readme) {
  const start = readme.search(/^## Araçlar\s*$/m);
  if (start < 0) return [];
  const rest = readme.slice(start).split("\n").slice(1);
  const end = rest.findIndex((l) => /^##\s/.test(l));
  const names = [];
  for (const line of end < 0 ? rest : rest.slice(0, end)) {
    if (!line.startsWith("|")) continue;
    const firstCell = line.split("|")[1] ?? "";
    for (const m of firstCell.matchAll(/`(ht_[a-z0-9_]+)`/g)) names.push(m[1]);
  }
  return uniq(names);
}

export function checkDocs({ serverSrc, settingsSrc, readme, pkgVersion }) {
  const problems = [];
  const reg = parseRegistered(serverSrc), cat = parseCatalog(settingsSrc), doc = parseReadmeTools(readme);
  if (!reg.length) problems.push("no tools found in src/server.ts (parser out of date?)");
  const diff = (a, b) => a.filter((x) => !b.includes(x));
  for (const t of diff(reg, doc)) problems.push(`tool ${t} is registered but missing from the README tool table`);
  for (const t of diff(doc, reg)) problems.push(`README documents ${t} but it is not registered in src/server.ts`);
  for (const t of diff(reg, cat)) problems.push(`tool ${t} is registered but missing from ALL_TOOLS in src/settings.ts`);
  for (const t of diff(cat, reg)) problems.push(`ALL_TOOLS lists ${t} but it is not registered in src/server.ts`);
  const v = /\*\*Durum:\*\*\s*v?(\d+\.\d+\.\d+)/.exec(readme);
  if (v && v[1] !== pkgVersion) problems.push(`README status line says v${v[1]} but package.json is ${pkgVersion} (drop the hard-coded version)`);
  return problems;
}

function main() {
  const root = fileURLToPath(new URL("..", import.meta.url));
  const read = (f) => fs.readFileSync(root + f, "utf8");
  const problems = checkDocs({
    serverSrc: read("src/server.ts"), settingsSrc: read("src/settings.ts"),
    readme: read("README.md"), pkgVersion: JSON.parse(read("package.json")).version,
  });
  if (problems.length) { console.error("docs drift:\n - " + problems.join("\n - ")); process.exit(1); }
  console.log("docs ok");
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
