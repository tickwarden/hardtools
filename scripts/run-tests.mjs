// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// Runs test/*.test.mjs on Node 20 and 22+. `node --test <directory>` works on Node 20 but is treated as a
// module path (and fails) on Node 22, and shell globs are not portable (Windows) — so list the files here.
//   node scripts/run-tests.mjs                 → all tests
//   node scripts/run-tests.mjs audit policy    → only files whose name contains one of the words
//   node scripts/run-tests.mjs --test-name-pattern=foo  → extra flags are passed to `node --test`
import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const flags = process.argv.slice(2).filter(a => a.startsWith("--"));
const words = process.argv.slice(2).filter(a => !a.startsWith("--"));
const files = readdirSync(new URL("../test/", import.meta.url))
  .filter(f => f.endsWith(".test.mjs") && (!words.length || words.some(w => f.includes(w))))
  .sort().map(f => `test/${f}`);
if (!files.length) { console.error(`no test files match: ${words.join(" ")}`); process.exit(1); }
const r = spawnSync(process.execPath, ["--test", "--test-concurrency=1", ...flags, ...files], { stdio: "inherit", cwd: root });
process.exit(r.status ?? 1);
