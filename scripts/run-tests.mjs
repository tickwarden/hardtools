// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// test/*.test.mjs dosyalarını Node 20 ve 22+ üzerinde çalıştırır. `node --test <directory>` Node 20'de çalışır ama
// Node 22'de bir modül yolu olarak ele alınır (ve başarısız olur); kabuk glob'ları da taşınabilir değildir (Windows) — bu yüzden dosyalar burada listelenir.
//   node scripts/run-tests.mjs                 → tüm testler
//   node scripts/run-tests.mjs audit policy    → yalnızca adında bu kelimelerden biri geçen dosyalar
//   node scripts/run-tests.mjs --test-name-pattern=foo  → ek bayraklar `node --test`'e iletilir
import { readdirSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const flags = process.argv.slice(2).filter(a => a.startsWith("--"));
const words = process.argv.slice(2).filter(a => !a.startsWith("--"));
const files = readdirSync(new URL("../test/", import.meta.url))
  .filter(f => f.endsWith(".test.mjs") && (!words.length || words.some(w => f.includes(w))))
  .sort().map(f => `test/${f}`);
if (!files.length) { console.error(`eşleşen test dosyası yok: ${words.join(" ")}`); process.exit(1); }
// Terminal yetkisi varsayılanı (custom, bwrap gerektirir) bu paketi bozmasın diye testler normal seviyede çalışır;
// terminal testleri kendi seviyesini açıkça kurar (bkz. test/terminal-*.test.mjs).
const env = { ...process.env, HARDTOOLS_TERMINAL_LEVEL: process.env.HARDTOOLS_TERMINAL_LEVEL ?? "normal" };
const r = spawnSync(process.execPath, ["--test", "--test-concurrency=1", ...flags, ...files], { stdio: "inherit", cwd: root, env });
process.exit(r.status ?? 1);
