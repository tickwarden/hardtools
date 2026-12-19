// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
//
// `hardtools --policy <komut>`: operatörün politika dosyası için terminal düzenleyicisi (operatörün
// panelinin düzenlediği aynı dosya). Bir CLI'dir, MCP aracı değildir; model ona erişemez. Çıktısı local-cli.ts gibi Türkçedir.
//
// Çıkış kodları: 0 tamam · 1 hata / doğrulama başarısız · 2 kullanım · 3 değişiklik politikayı gevşettiği için reddedildi
// (onaylamak için --allow-loosen ile tekrarla).
import fs from "node:fs";
import os from "node:os";
import { diffOverrides, lintPolicy, loosening, type LintFinding } from "./custom-profile.js";
import type { Policy } from "./config.js";
import {
  PolicyStoreError, getByPath, listBackups, parseText, previewEffective, readPolicyFile, serialize,
  setByPath, unsetByPath, validateData, writePolicyFile,
} from "./policy-store.js";

export interface PolicyCliOptions {
  configPath: string;
  knownTools: readonly string[];
  io?: { out: (s: string) => void; err: (s: string) => void };
}

const USAGE = `hardtools --policy <komut>

  show                       Politika dosyasını olduğu gibi yazdır
  explain                    Etkin ayarlar ve nereden geldikleri (dosya | taban)
  get <yol>                  Etkin değeri yazdır, örn. shell.timeoutMs
  set <yol> <değer>          Değer ata (JSON veya düz metin)
  unset <yol>                Dosyadan kaldır (taban değere döner)
  add <yol> <değer>          Diziye ekle (etkin diziden başlar, tamamını yazar)
  remove <yol> <değer>       Diziden çıkar (etkin diziden başlar, tamamını yazar)
  validate                   Doğrula ve lint çalıştır
  diff [yedek-dosyası]       Dosyayı son yedekle karşılaştır
  init [--extends strict|balanced|open] [--force]
                             Başlangıç "custom" politikası yaz
  lock | unlock              custom.lock: yönetici paneli politikayı değiştiremesin

Bayrak: --allow-loosen  politikayı gevşeten değişikliği onayla (aksi halde reddedilir)
Değişiklikler sunucu yeniden başlayınca geçerli olur. Her yazımdan önce yedek alınır (<dosya>.bak-*).`;

const previewRoots = () => [fs.realpathSync(os.tmpdir())];   // ayarlar köklere bağlı değil; geçerli herhangi bir dizin olur

export function runPolicyCli(argv: string[], o: PolicyCliOptions): number {
  const out = o.io?.out ?? ((s: string) => console.log(s));
  const err = o.io?.err ?? ((s: string) => console.error(s));
  const flags = new Set<string>(), pos: string[] = [];
  let extendsArg: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--extends") extendsArg = argv[++i];
    else if (a.startsWith("--")) flags.add(a);
    else pos.push(a);
  }
  const [cmd, ...rest] = pos;
  const knownFlags = new Set(["--allow-loosen", "--force"]);
  const bad = [...flags].find((f) => !knownFlags.has(f));
  if (!cmd || cmd === "help" || bad) { (bad ? err : out)(bad ? `bilinmeyen bayrak: ${bad}\n\n${USAGE}` : USAGE); return bad ? 2 : cmd ? 0 : 2; }

  const effective = (data: Record<string, unknown>): Policy => previewEffective(data, previewRoots());
  const printLint = (fs_: LintFinding[]) => { for (const f of fs_) out(`  ${f.level === "warn" ? "UYARI" : "bilgi "}  ${f.message}`); };

  /** Validate → loosening gate → atomic write → report. */
  const apply = (before: ReturnType<typeof readPolicyFile>, next: Record<string, unknown>, what: string): number => {
    const errors = validateData(next, o.knownTools);
    if (errors.length) { err("Geçersiz politika, hiçbir şey yazılmadı:\n" + errors.map((e) => "  - " + e).join("\n")); return 1; }
    let eb: Policy | null = null, ea: Policy;
    try { ea = effective(next); } catch (e) { err(`Politika yüklenemedi: ${(e as Error).message}`); return 1; }
    // Zaten geçersiz bir dosya onarılabilir kalmalı: karşılaştırılacak geçerli bir şey yok.
    try { eb = effective(before.data); } catch { out("NOT: önceki dosya geçersizdi; gevşetme karşılaştırması yapılmadı."); }
    const loose = eb ? loosening(eb, ea) : [];
    if (loose.length && !flags.has("--allow-loosen")) {
      err("Bu değişiklik politikayı GEVŞETİYOR, hiçbir şey yazılmadı:\n" + loose.map((l) => "  - " + l).join("\n") + "\nOnaylıyorsan aynı komutu --allow-loosen ile tekrarla.");
      return 3;
    }
    try {
      const w = writePolicyFile(o.configPath, serialize(next), before.version);
      out(`${what}\n  dosya: ${o.configPath}${w.backup ? `\n  yedek: ${w.backup}` : ""}`);
    } catch (e) { err(`Yazılamadı: ${(e as Error).message}`); return 1; }
    if (loose.length) { out("Gevşetilenler (onaylandı):"); for (const l of loose) out("  - " + l); }
    const had = new Set(eb ? lintPolicy(eb).map((f) => f.id) : []);
    const fresh = lintPolicy(ea).filter((f) => !had.has(f.id));
    if (fresh.length) { out("Yeni uyarılar:"); printLint(fresh); }
    out("Sunucu yeniden başlayınca geçerli olur.");
    return 0;
  };

  try {
    const file = readPolicyFile(o.configPath);
    switch (cmd) {
      case "show":
        out(file.exists ? file.text.trimEnd() : `(${o.configPath} yok; tüm değerler profilin tabanından gelir)`);
        return 0;

      case "validate": {
        const errors = validateData(file.data, o.knownTools);
        if (errors.length) { err("Geçersiz:\n" + errors.map((e) => "  - " + e).join("\n")); return 1; }
        const eff = effective(file.data);
        out(`Geçerli (profil: ${eff.profile}${eff.custom?.extends ? `, taban: ${eff.custom.extends}` : ""}).`);
        const lint = lintPolicy(eff);
        if (lint.length) { out("Bulgular:"); printLint(lint); } else out("Lint bulgusu yok.");
        return 0;
      }

      case "explain": {
        const errors = validateData(file.data, o.knownTools);
        if (errors.length) { err("Geçersiz:\n" + errors.map((e) => "  - " + e).join("\n")); return 1; }
        const eff = effective(file.data);
        if (process.env.HARDTOOLS_PROFILE) out(`NOT: ortamda HARDTOOLS_PROFILE=${process.env.HARDTOOLS_PROFILE} var; sunucuda dosyadaki profilin üstüne geçer.`);
        out(`profil: ${eff.profile}${eff.custom ? ` (taban: ${eff.custom.extends ?? "custom geliştirici tabanı"})` : ""}   [${file.data.profile !== undefined ? "dosya" : "varsayılan"}]`);
        const view: Record<string, unknown> = { fs: eff.fs, shell: eff.shell, net: eff.net, search: eff.search, audit: eff.audit, ...(eff.custom ? { custom: eff.custom } : {}) };
        const walk = (v: unknown, p: string) => {
          if (v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).length) { for (const [k, x] of Object.entries(v)) walk(x, p ? `${p}.${k}` : k); return; }
          const src = getByPath(file.data, p) !== undefined ? "dosya" : "taban";
          const text = JSON.stringify(v);
          out(`  ${p} = ${text.length > 110 ? text.slice(0, 107) + "..." : text}   [${src}]`);
        };
        walk(view, "");
        out("(kökler çalışma zamanında verilir ve burada gösterilmez)");
        return 0;
      }

      case "get": {
        if (rest.length !== 1) { err("kullanım: --policy get <yol>"); return 2; }
        const eff = effective(file.data);
        const v = getByPath({ fs: eff.fs, shell: eff.shell, net: eff.net, search: eff.search, audit: eff.audit, custom: eff.custom }, rest[0]!);
        if (v === undefined) { err(`yol bulunamadı: ${rest[0]}`); return 1; }
        out(JSON.stringify(v, null, 2));
        out(`# kaynak: ${getByPath(file.data, rest[0]!) !== undefined ? "dosya" : "taban"}`);
        return 0;
      }

      case "set": {
        if (rest.length < 2) { err("kullanım: --policy set <yol> <değer>"); return 2; }
        const raw = rest.slice(1).join(" ");
        let value: unknown; try { value = JSON.parse(raw); } catch { value = raw; }
        return apply(file, setByPath(file.data, rest[0]!, value), `${rest[0]} = ${JSON.stringify(value)}`);
      }

      case "unset":
        if (rest.length !== 1) { err("kullanım: --policy unset <yol>"); return 2; }
        return apply(file, unsetByPath(file.data, rest[0]!), `${rest[0]} dosyadan kaldırıldı`);

      case "add": case "remove": {
        if (rest.length < 2) { err(`kullanım: --policy ${cmd} <yol> <değer>`); return 2; }
        const raw = rest.slice(1).join(" ");
        let item: unknown; try { item = JSON.parse(raw); } catch { item = raw; }
        const eff = effective(file.data);
        const current = getByPath({ fs: eff.fs, shell: eff.shell, net: eff.net, audit: eff.audit, search: eff.search }, rest[0]!);
        if (!Array.isArray(current)) { err(`${rest[0]} bir dizi değil (ya da yok)`); return 1; }
        const has = current.some((x) => JSON.stringify(x) === JSON.stringify(item));
        if (cmd === "add" && has) { out("zaten var, değişiklik yok"); return 0; }
        if (cmd === "remove" && !has) { err("dizide yok, değişiklik yok"); return 1; }
        const next = cmd === "add" ? [...current, item] : current.filter((x) => JSON.stringify(x) !== JSON.stringify(item));
        return apply(file, setByPath(file.data, rest[0]!, next), `${rest[0]}: ${JSON.stringify(item)} ${cmd === "add" ? "eklendi" : "çıkarıldı"} (dizinin tamamı dosyaya yazıldı)`);
      }

      case "lock": case "unlock": {
        if (file.data.profile !== "custom") { err('custom.lock yalnızca "profile": "custom" ile kullanılır (önce: --policy init)'); return 1; }
        return apply(file, setByPath(file.data, "custom.lock", cmd === "lock"), cmd === "lock" ? "kilitlendi: yönetici paneli politikayı değiştiremez" : "kilit kaldırıldı: yönetici paneli politikayı değiştirebilir");
      }

      case "diff": {
        const target = rest[0] ?? listBackups(o.configPath)[0];
        if (!target) { err("karşılaştırılacak yedek yok"); return 1; }
        const old = parseText(fs.readFileSync(target, "utf8"));
        if (!old.ok) { err(`${target}: ${old.errors.join("; ")}`); return 1; }
        const ch = diffOverrides(old.data, file.data);
        out(`${target}  →  ${o.configPath}`);
        if (!ch.length) out("fark yok");
        for (const c of ch) out(`  ${c.path}: ${JSON.stringify(c.from) ?? "(yok)"} → ${JSON.stringify(c.to) ?? "(yok)"}`);
        return 0;
      }

      case "init": {
        if (file.exists && !flags.has("--force")) { err(`${o.configPath} zaten var; üzerine yazmak için --force ver (eski dosya yedeklenir)`); return 1; }
        if (extendsArg !== undefined && !["strict", "balanced", "open"].includes(extendsArg)) { err("--extends strict, balanced veya open olmalı"); return 2; }
        const data: Record<string, unknown> = { profile: "custom", custom: { ...(extendsArg ? { extends: extendsArg } : {}), lock: false } };
        const code = apply({ ...file, data: file.exists ? file.data : {} }, data, "custom profil yazıldı");
        if (code === 0) out('İpucu: yönetici panelinden değişikliği kapatmak için "--policy lock".');
        return code;
      }

      default:
        err(`bilinmeyen komut: ${cmd}\n\n${USAGE}`);
        return 2;
    }
  } catch (e) {
    err(e instanceof PolicyStoreError || e instanceof Error ? `Hata: ${e.message}` : String(e));
    return 1;
  }
}
