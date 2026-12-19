// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
//
// Operatörün politika dosyasını (loadPolicy'nin okuduğu aynı dosya) okuma, doğrulama, farklılık çıkarma ve atomik yazma.
// Terminal CLI'si (policy-cli.ts) ve operatör paneli (panel-policy.ts) tarafından kullanılır. Bilerek HİÇBİR
// MCP aracından erişilebilir değildir: model, altında çalıştığı sınırları değiştirebilmemelidir.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { checkOverride, loadPolicy, textVersion, type Policy, type ProfileName } from "./config.js";
import { assertKnownTools } from "./custom-profile.js";

export class PolicyStoreError extends Error {
  constructor(public code: "conflict" | "not_regular_file" | "invalid" | "locked", message: string) { super(message); }
}

export interface PolicyFile {
  path: string;
  exists: boolean;
  /** Diskteki ham metin (dosya yoksa ""). */
  text: string;
  /** Dosya yoksa "none"; aksi halde kısa bir içerik özeti. */
  version: string;
  /** Ayrıştırılmış JSON nesnesi (yoksa {}). Dosya geçerli JSON değilse PolicyStoreError("invalid") fırlatır. */
  data: Record<string, unknown>;
}

const NONE = "none";
const BACKUPS_KEPT = 10;

export function readPolicyFile(file: string): PolicyFile {
  let text = "", exists = false;
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile()) throw new PolicyStoreError("not_regular_file", `${file} normal bir dosya değil (sembolik bağlantılar reddedilir)`);
    text = fs.readFileSync(file, "utf8"); exists = true;
  } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  const version = exists ? textVersion(text) : NONE;
  if (!exists || !text.trim()) return { path: file, exists, text, version, data: {} };
  const parsed = parseText(text);
  if (!parsed.ok) throw new PolicyStoreError("invalid", `${file}: ${parsed.errors.join("; ")}`);
  return { path: file, exists, text, version, data: parsed.data };
}

export function parseText(text: string): { ok: true; data: Record<string, unknown> } | { ok: false; errors: string[] } {
  let v: unknown;
  try { v = JSON.parse(text); } catch (e) { return { ok: false, errors: [`geçerli JSON değil: ${(e as Error).message}`] }; }
  if (!v || typeof v !== "object" || Array.isArray(v)) return { ok: false, errors: ["the policy file must be a JSON object"] };
  return { ok: true, data: v as Record<string, unknown> };
}

/** shell.denyCommands / denyArgs / shellDenyPatterns are compiled as case-insensitive regexes at call time, not at load. */
const REGEX_LISTS = [["shell", "denyCommands"], ["shell", "denyArgs"], ["shell", "shellDenyPatterns"]] as const;

/** Schema errors plus the cross-field rules loadPolicy enforces. */
export function validateData(data: Record<string, unknown>, knownTools?: readonly string[]): string[] {
  const errors = checkOverride(data);
  if (!errors.length) {
    for (const [section, key] of REGEX_LISTS) {
      const list = (data[section] as Record<string, unknown> | undefined)?.[key];
      if (!Array.isArray(list)) continue;
      list.forEach((rx, i) => {
        try { new RegExp(String(rx), "i"); }
        catch (e) { errors.push(`${section}.${key}[${i}]: not a valid regular expression (${(e as Error).message.replace(/^Invalid regular expression: /, "")})`); }
      });
    }
  }
  if (data.custom !== undefined && data.profile !== "custom") errors.push(`custom: a "custom" block requires "profile": "custom"`);
  if (!errors.length && knownTools) {
    try { assertKnownTools({ custom: { extends: null, lock: false, tools: ((data.custom as { tools?: never })?.tools ?? {}) } }, knownTools); }
    catch (e) { errors.push((e as Error).message.replace(/^hardtools: /, "")); }
  }
  return errors;
}

/** Bir veri nesnesinin üreteceği etkin politika. `roots` verilenlere varsayılan olur (geçerli, var olan bir küme). */
export function previewEffective(data: Record<string, unknown>, roots: string[]): Policy {
  // `profile` DOSYANIN söylediğine sabitlenir (kabuktaki bir HARDTOOLS_PROFILE önizlemeyi değiştirmemeli).
  return loadPolicy({ override: data, configPath: null, roots, profile: (data.profile as ProfileName | undefined) ?? "balanced" });
}

/** Canonical on-disk form: 2-space JSON + trailing newline. */
export function serialize(data: Record<string, unknown>): string { return JSON.stringify(data, null, 2) + "\n"; }

const BAD_SEGMENTS = new Set(["__proto__", "prototype", "constructor"]);
function segments(p: string): string[] {
  const parts = p.split(".");
  if (!p || parts.some((s) => !s || BAD_SEGMENTS.has(s) || !/^[A-Za-z0-9_-]+$/.test(s))) throw new PolicyStoreError("invalid", `bad key path: ${JSON.stringify(p)}`);
  return parts;
}
const clone = <T,>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

export function getByPath(data: unknown, p: string): unknown {
  let cur: unknown = data;
  for (const s of segments(p)) { if (!cur || typeof cur !== "object" || !Object.hasOwn(cur, s)) return undefined; cur = (cur as Record<string, unknown>)[s]; }
  return cur;
}
export function setByPath(data: Record<string, unknown>, p: string, value: unknown): Record<string, unknown> {
  const out = clone(data), parts = segments(p);
  let cur = out as Record<string, unknown>;
  for (const s of parts.slice(0, -1)) {
    const next = cur[s];
    if (next === undefined) cur[s] = {};
    else if (!next || typeof next !== "object" || Array.isArray(next)) throw new PolicyStoreError("invalid", `${s} bir nesne değil, ${p} ayarlanamaz`);
    cur = cur[s] as Record<string, unknown>;
  }
  cur[parts.at(-1)!] = value;
  return out;
}
export function unsetByPath(data: Record<string, unknown>, p: string): Record<string, unknown> {
  const out = clone(data), parts = segments(p), chain: Record<string, unknown>[] = [out];
  for (const s of parts.slice(0, -1)) {
    const next = (chain.at(-1)!)[s];
    if (!next || typeof next !== "object" || Array.isArray(next)) return out;
    chain.push(next as Record<string, unknown>);
  }
  delete chain.at(-1)![parts.at(-1)!];
  // drop objects that became empty
  for (let i = parts.length - 1; i > 0; i--) { if (Object.keys(chain[i]!).length === 0) delete chain[i - 1]![parts[i - 1]!]; else break; }
  return out;
}

export interface WriteResult { version: string; backup: string | null }

/**
 * Atomik değiştirme (geçici dosya + yeniden adlandırma, mod 0600); önceki içeriğin zaman damgalı bir yedeğiyle.
 * `expectedVersion` (readPolicyFile'dan) dosya bu arada değiştiyse "conflict" ile başarısız olmasını sağlar.
 */
export function writePolicyFile(file: string, text: string, expectedVersion?: string): WriteResult {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let current = "", exists = false;
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile()) throw new PolicyStoreError("not_regular_file", `${file} normal bir dosya değil (sembolik bağlantılar reddedilir)`);
    current = fs.readFileSync(file, "utf8"); exists = true;
  } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  const have = exists ? textVersion(current) : NONE;
  if (expectedVersion !== undefined && expectedVersion !== have) {
    throw new PolicyStoreError("conflict", "politika dosyası okunduktan sonra diskte değişti; yeniden yükle ve değişikliğini tekrar uygula");
  }
  let backup: string | null = null;
  if (exists) {
    // Zaman damgası + sıfırla doldurulmuş sayaç: aynı milisaniyedeki iki yazma çakışmamalı ve adlar kronolojik sıralanmalı.
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    for (let n = 0; ; n++) {
      if (n > 999) throw new Error("boş bir yedek adı seçilemedi");
      const candidate = `${file}.bak-${stamp}${n ? "-" + String(n).padStart(3, "0") : ""}`;
      try { fs.copyFileSync(file, candidate, fs.constants.COPYFILE_EXCL); backup = candidate; break; }
      catch (e) { if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e; }
    }
    fs.chmodSync(backup!, 0o600);
    pruneBackups(file);
  }
  const tmp = `${file}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  const fd = fs.openSync(tmp, "wx", 0o600);
  try { fs.writeFileSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  try { fs.renameSync(tmp, file); } catch (e) { try { fs.unlinkSync(tmp); } catch { /* best effort */ } throw e; }
  return { version: textVersion(text), backup };
}

/** `file` dosyasının yedekleri, en yeniden eskiye. */
export function listBackups(file: string): string[] {
  const dir = path.dirname(file), prefix = path.basename(file) + ".bak-";
  try { return fs.readdirSync(dir).filter((n) => n.startsWith(prefix)).sort().reverse().map((n) => path.join(dir, n)); } catch { return []; }
}
function pruneBackups(file: string): void {
  for (const old of listBackups(file).slice(BACKUPS_KEPT)) { try { fs.unlinkSync(old); } catch { /* best effort */ } }
}
