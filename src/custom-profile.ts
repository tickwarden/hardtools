// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
//
// The `custom` profile: developer-oriented and fully configurable. It starts from a hardened developer base
// (balanced ergonomics + strict's write-protection and a fail-closed audit) or from `custom.extends`, accepts
// yerleşik profillerin kabul ettiği her geçersiz kılmayı kabul eder ve şunları ekler:
//   - custom.tools   per-tool on/off and a calls-per-minute limit (operator policy, not per-user)
//   - custom.lock    bu değer true iken yönetici paneli politika dosyasını değiştiremez
//   - lintPolicy / loosening / diffOverrides  terminal CLI ve yönetici paneli tarafından kullanılan yardımcılar
//
// Politika operatörün yapılandırma dosyasında tutulur ve yalnızca terminalden veya operatör
// panelinden değiştirilir — asla bir MCP aracıyla; böylece model kendi sınırlarını gevşetemez.
import "./schema-runtime.js";
import * as z from "zod/v4";
import { PolicyError } from "./guard.js";
import type { BuiltinProfile, Policy } from "./config.js";

/** Asla kapatılamayan araçlar (kullanıcı neyin açık olduğunu her zaman görebilmeli ve yönetebilmeli). */
export const ALWAYS_ON_TOOLS = ["ht_list_all_tools", "ht_manage_tool", "ht_status"] as const;

const ToolRuleSchema = z.object({
  enabled: z.boolean(),
  maxCallsPerMinute: z.number().int().positive().max(100_000),
}).strict().partial();
export type ToolRule = z.infer<typeof ToolRuleSchema>;

export const CustomSchema = z.object({
  extends: z.enum(["strict", "balanced", "open"]),
  lock: z.boolean(),
  tools: z.record(z.string().regex(/^ht_[a-z0-9_]{1,60}$/), ToolRuleSchema),
}).strict().partial().superRefine((c, ctx) => {
  for (const [name, rule] of Object.entries(c.tools ?? {})) {
    if (rule.enabled === false && (ALWAYS_ON_TOOLS as readonly string[]).includes(name)) {
      ctx.addIssue({ code: "custom", path: ["tools", name, "enabled"], message: `${name} kapatılamaz (yönetim aracı)` });
    }
  }
});

export interface CustomPolicy {
  /** null = özel profilin kendi geliştirici tabanı. */
  extends: BuiltinProfile | null;
  lock: boolean;
  tools: Record<string, ToolRule>;
}

export function resolveCustom(c: z.infer<typeof CustomSchema> | undefined): CustomPolicy {
  return { extends: c?.extends ?? null, lock: c?.lock ?? false, tools: { ...(c?.tools ?? {}) } };
}

// ---- per-tool rules ----------------------------------------------------------------------------

export function toolDisabledByPolicy(p: Pick<Policy, "custom">, tool: string): boolean {
  return p.custom?.tools[tool]?.enabled === false && !(ALWAYS_ON_TOOLS as readonly string[]).includes(tool);
}

/** Yazım hatalı bir araç adı o aracı sessizce sınırsız bırakırdı; bu yüzden bilinmeyen adlar hatadır. */
export function assertKnownTools(p: Pick<Policy, "custom">, known: readonly string[]): void {
  const unknown = Object.keys(p.custom?.tools ?? {}).filter((n) => !known.includes(n));
  if (unknown.length) throw new Error(`hardtools: custom.tools names unknown tool(s): ${unknown.join(", ")}`);
}

/** Sliding one-minute window per tool, process-wide (the policy is the operator's, not a session's). */
export class ToolLimiter {
  private hits = new Map<string, number[]>();
  constructor(private rules: Record<string, ToolRule>, private now: () => number = Date.now) {}
  check(tool: string): void {
    const max = this.rules[tool]?.maxCallsPerMinute;
    if (!max) return;
    const t = this.now(), q = (this.hits.get(tool) ?? []).filter((x) => t - x < 60_000);
    if (q.length >= max) {
      this.hits.set(tool, q);
      const wait = Math.max(1, Math.ceil((60_000 - (t - q[0]!)) / 1000));
      throw new PolicyError("rate_limited", `${tool}: the custom policy allows ${max} call(s) per minute; retry in about ${wait}s`);
    }
    q.push(t); this.hits.set(tool, q);
  }
}
// Keyed by the custom block, not the Policy object: index.ts derives a fresh Policy per authorization
// (aynı `custom` nesnesini yayarak) ve sınır hepsi arasında paylaşılmalı.
const limiters = new WeakMap<CustomPolicy, ToolLimiter>();
const NO_LIMITS = new ToolLimiter({});
export function limiterFor(p: Pick<Policy, "custom">): ToolLimiter {
  const c = p.custom;
  if (!c) return NO_LIMITS;
  let l = limiters.get(c);
  if (!l) { l = new ToolLimiter(c.tools); limiters.set(c, l); }
  return l;
}

// ---- kullanıcıya özel listeler için üst sınır operatör politikasıdır ---------------------------------------------------
// The built-in profiles let a user's own command/URL list REPLACE the operator's (src/index.ts policyFor).
// Under `custom` a user list may only narrow what the operator allows.

/** Empty operator list = no restriction, so the user's list narrows freely. Otherwise: intersection, never empty. */
export function narrowAllowCommands(operator: string[], user: string[]): string[] {
  if (!operator.length) return user;
  const kept = user.filter((c) => operator.includes(c));
  return kept.length ? kept : operator;
}

/** Bir kullanıcı alan adı yalnızca bir operatör girdisi onu kapsıyorsa kalır (eşit, alt alan veya operatör "*"). */
export function narrowAllowDomains(operator: string[], user: string[]): string[] {
  if (!operator.length) return user;
  if (operator.includes("*")) return user;
  const covered = (d: string) => !/[*?]/.test(d) && operator.some((o) => d === o || d.endsWith("." + o));
  const kept = user.filter(covered);
  return kept.length ? kept : operator;
}

// ---- lint ---------------------------------------------------------------------------------------

export interface LintFinding { id: string; level: "warn" | "info"; message: string }

/** Findings about an *effective* policy. They are advice, never a hard stop: `custom` may be as loose as the operator wants. */
export function lintPolicy(p: Policy): LintFinding[] {
  const out: LintFinding[] = [];
  const add = (cond: boolean, id: string, level: "warn" | "info", message: string) => { if (cond) out.push({ id, level, message }); };
  const sh = p.shell, fs = p.fs, net = p.net;
  add(net.enabled && net.allowDomains.length === 0 && !net.requireAllowDomains, "net-open-egress", "warn",
    "net.allowDomains boş: model bir URL'nin sorgu dizesiyle veri dışarı taşıyabilir. Bir izin listesi ver veya requireAllowDomains aç.");
  add(net.enabled && !net.denyDomains.some((d) => d.includes("metadata")), "net-metadata", "warn",
    "net.denyDomains bulut metadata adresini içermiyor (SSRF ile kimlik bilgisi okunabilir).");
  add(net.schemes.includes("http"), "net-http", "info", "net.schemes düz http'ye izin veriyor.");
  add(net.loopbackPorts.length > 0, "net-loopback", "info", "net.loopbackPorts yerel servislere erişim açıyor.");
  add(sh.enabled && sh.allowShellSyntax && sh.denyCommands.length === 0 && sh.allowCommands.length === 0, "shell-unrestricted", "warn",
    "Kabuk sözdizimi açık ve ne denyCommands ne allowCommands var: boru, yönlendirme ve komut zincirleri serbest.");
  add(sh.enabled && sh.envAllow.includes("*"), "shell-env-all", "warn",
    "shell.envAllow \"*\" içeriyor: adı TOKEN/SECRET/PASSWORD/API_KEY gibi görünenler hariç tüm ortam değişkenleri komutlara geçer; farklı adlandırılmış sırlar sızabilir.");
  add(sh.enabled && !sh.confineArgPaths, "shell-unconfined", "warn", "shell.confineArgPaths kapalı: argüman yolları köklerle sınırlanmaz.");
  add(sh.enabled && sh.allowRelativeExecutables, "shell-relative-exec", "warn", "shell.allowRelativeExecutables açık: çalışma alanındaki ikililer çalıştırılabilir.");
  add(sh.enabled && !sh.sanitizePath, "shell-path", "info", "shell.sanitizePath kapalı: PATH olduğu gibi kullanılır.");
  add(sh.maxTimeoutMs > 600_000, "shell-long-timeout", "info", "shell.maxTimeoutMs 10 dakikadan uzun.");
  add(fs.secretScan === "off", "fs-secret-scan-off", "warn", "fs.secretScan kapalı: gizli anahtarlar dosyalara yazılırken taranmaz.");
  add(fs.secretScan === "warn", "fs-secret-scan-warn", "info", "fs.secretScan yalnızca uyarıyor, engellemiyor.");
  add(fs.denyRead.length === 0, "fs-deny-read-empty", "warn", "fs.denyRead boş: .env, anahtar ve kimlik bilgisi dosyaları okunabilir.");
  add(fs.writeEnabled && !fs.denyWrite.some((g) => g === ".git" || g.startsWith(".git/")), "fs-git-writable", "warn",
    ".git yazmaya kapalı değil: git hook'ları aracılığıyla kod çalıştırılabilir.");
  add(fs.writeEnabled && !fs.denyWrite.some((g) => g.includes(".github/workflows")), "fs-workflows-writable", "info",
    "CI iş akışları (.github/workflows) yazmaya açık.");
  add(fs.writeEnabled && !fs.requireHashForOverwrite, "fs-overwrite-unchecked", "info", "fs.requireHashForOverwrite kapalı: üzerine yazma if_hash istemez.");
  add(!p.audit.failClosed, "audit-fail-open", "info", "audit.failClosed kapalı: günlük yazılamazsa işlem yine de sürer.");
  add(p.audit.maxSegmentBytes === 0, "audit-no-rotation", "info", "audit.maxSegmentBytes 0: günlük hiç bölünmez, tek dosya büyür.");
  add(p.audit.keepSegments > 0, "audit-retention", "info", `audit.keepSegments=${p.audit.keepSegments}: daha eski günlük segmentleri silinir.`);
  add(p.profile === "custom" && !p.custom?.lock, "policy-unlocked", "info",
    "custom.lock kapalı: yönetici paneli politika dosyasını değiştirebilir. Yalnızca terminalden yönetmek için custom.lock aç.");
  return out;
}

// ---- change classification ------------------------------------------------------------------------

/**
 * What a change makes *looser*, comparing two effective policies. Used so the terminal and the panel can ask
 * bir şeyi zayıflatmadan önce açık onay için. Sıkılaştırmalar hiçbir zaman listelenmez.
 */
export function loosening(before: Policy, after: Policy): string[] {
  const out: string[] = [];
  const bool = (name: string, b: boolean, a: boolean, looseWhen: boolean) => { if (b !== a && a === looseWhen) out.push(`${name}: ${b} → ${a}`); };
  const num = (name: string, b: number, a: number) => { if (a > b) out.push(`${name}: ${b} → ${a}`); };
  const removed = (name: string, b: string[], a: string[]) => { for (const x of b) if (!a.includes(x)) out.push(`${name}: "${x}" kaldırıldı`); };
  const added = (name: string, b: unknown[], a: unknown[]) => { for (const x of a) if (!b.includes(x)) out.push(`${name}: "${x}" eklendi`); };
  /** Bir izin listesi: boşaltmak kısıtlamayı kaldırır; büyütmek genişletir. */
  const allow = (name: string, b: unknown[], a: unknown[]) => {
    if (b.length > 0 && a.length === 0) out.push(`${name}: izin listesi kaldırıldı (kısıt yok)`);
    else if (b.length > 0) added(name, b, a);
  };

  for (const k of ["enabled", "allowShellSyntax", "allowRelativeExecutables"] as const) bool(`shell.${k}`, before.shell[k], after.shell[k], true);
  for (const k of ["confineArgPaths", "sanitizePath"] as const) bool(`shell.${k}`, before.shell[k], after.shell[k], false);
  bool("net.enabled", before.net.enabled, after.net.enabled, true);
  bool("net.requireAllowDomains", before.net.requireAllowDomains, after.net.requireAllowDomains, false);
  bool("fs.writeEnabled", before.fs.writeEnabled, after.fs.writeEnabled, true);
  bool("fs.requireHashForOverwrite", before.fs.requireHashForOverwrite, after.fs.requireHashForOverwrite, false);
  bool("audit.failClosed", before.audit.failClosed, after.audit.failClosed, false);
  const rank = { block: 2, warn: 1, off: 0 } as const;
  if (rank[after.fs.secretScan] < rank[before.fs.secretScan]) out.push(`fs.secretScan: ${before.fs.secretScan} → ${after.fs.secretScan}`);
  for (const k of ["timeoutMs", "maxTimeoutMs", "maxOutputBytes", "maxConcurrent"] as const) num(`shell.${k}`, before.shell[k], after.shell[k]);
  for (const k of ["maxReadBytes", "maxWriteBytes", "maxEditFiles"] as const) num(`fs.${k}`, before.fs[k], after.fs[k]);
  for (const k of ["maxBytes", "timeoutMs", "maxRedirects"] as const) num(`net.${k}`, before.net[k], after.net[k]);
  for (const k of ["denyRead", "denyWrite"] as const) removed(`fs.${k}`, before.fs[k], after.fs[k]);
  added("fs.allowRead", before.fs.allowRead, after.fs.allowRead);
  for (const k of ["denyCommands", "denyArgs", "shellDenyPatterns"] as const) removed(`shell.${k}`, before.shell[k], after.shell[k]);
  allow("shell.allowCommands", before.shell.allowCommands, after.shell.allowCommands);
  added("shell.envAllow", before.shell.envAllow, after.shell.envAllow);
  removed("net.denyDomains", before.net.denyDomains, after.net.denyDomains);
  allow("net.allowDomains", before.net.allowDomains, after.net.allowDomains);
  allow("net.ports", before.net.ports, after.net.ports);
  added("net.schemes", before.net.schemes, after.net.schemes);
  added("net.loopbackPorts", before.net.loopbackPorts, after.net.loopbackPorts);
  // Saklama süresi kanıtı siler: açmak veya daha az segment tutmak zayıflatmadır.
  const kb = before.audit.keepSegments, ka = after.audit.keepSegments;
  if ((kb === 0 && ka > 0) || (kb > 0 && ka > 0 && ka < kb)) out.push(`audit.keepSegments: ${kb} → ${ka} (eski kanıt silinir)`);
  const cb = before.custom, ca = after.custom;
  if (cb?.lock && ca && !ca.lock) out.push("custom.lock: true → false");
  for (const [tool, rule] of Object.entries(ca?.tools ?? {})) {
    const prev = cb?.tools[tool];
    if (prev?.enabled === false && rule.enabled !== false) out.push(`custom.tools.${tool}: yeniden etkin`);
    if (prev?.maxCallsPerMinute && (!rule.maxCallsPerMinute || rule.maxCallsPerMinute > prev.maxCallsPerMinute)) out.push(`custom.tools.${tool}.maxCallsPerMinute: gevşetildi`);
  }
  for (const [tool, prev] of Object.entries(cb?.tools ?? {})) {
    if (!ca?.tools[tool]) {
      if (prev.enabled === false) out.push(`custom.tools.${tool}: yeniden etkin`);
      if (prev.maxCallsPerMinute) out.push(`custom.tools.${tool}.maxCallsPerMinute: kaldırıldı`);
    }
  }
  return [...new Set(out)];
}

// ---- iki politika dosyasının farkı ------------------------------------------------------------------------

export interface Change { path: string; from: unknown; to: unknown }

/** Leaf-by-leaf comparison of two override objects; arrays are compared as a whole. */
export function diffOverrides(a: unknown, b: unknown): Change[] {
  const flat = (v: unknown, pre = "", out = new Map<string, unknown>()): Map<string, unknown> => {
    if (v && typeof v === "object" && !Array.isArray(v)) {
      const entries = Object.entries(v as Record<string, unknown>);
      if (!entries.length && pre) out.set(pre, {});
      for (const [k, x] of entries) flat(x, pre ? `${pre}.${k}` : k, out);
    } else if (pre) out.set(pre, v);
    return out;
  };
  const fa = flat(a), fb = flat(b), changes: Change[] = [];
  for (const k of [...new Set([...fa.keys(), ...fb.keys()])].sort()) {
    if (JSON.stringify(fa.get(k)) !== JSON.stringify(fb.get(k))) changes.push({ path: k, from: fa.get(k), to: fb.get(k) });
  }
  return changes;
}
