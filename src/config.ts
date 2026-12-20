// AI-generated (Claude, Anthropic), 2026-11-12. Requires human security review before production use.
import "./schema-runtime.js";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as z from "zod/v4";
import { CustomSchema, resolveCustom, type CustomPolicy } from "./custom-profile.js";

export type BuiltinProfile = "strict" | "balanced" | "open";
/** `custom` is the operator-defined developer profile (see custom-profile.ts). */
export type ProfileName = BuiltinProfile | "custom";

const FsSchema = z.object({
  writeEnabled: z.boolean(),
  maxReadBytes: z.number().int().positive(),
  maxWriteBytes: z.number().int().positive(),
  maxEditFiles: z.number().int().positive(),
  denyRead: z.array(z.string()),
  allowRead: z.array(z.string()),
  denyWrite: z.array(z.string()),
  secretScan: z.enum(["block", "warn", "off"]),
  requireHashForOverwrite: z.boolean(),
}).strict();

const ShellSchema = z.object({
  enabled: z.boolean(),
  denyCommands: z.array(z.string()),   // regex, normalised "name args" satırına karşı (blocklist)
  /** Dolu ise yalnızca bu komut adları çalışır (allowlist). Boş = allowlist yok. */
  allowCommands: z.array(z.string()),
  denyArgs: z.array(z.string()),
  allowShellSyntax: z.boolean(),
  shellDenyPatterns: z.array(z.string()),
  allowRelativeExecutables: z.boolean(),
  confineArgPaths: z.boolean(),
  sanitizePath: z.boolean(),
  timeoutMs: z.number().int().positive(),
  maxTimeoutMs: z.number().int().positive(),
  maxOutputBytes: z.number().int().positive(),
  maxConcurrent: z.number().int().positive(),
  envAllow: z.array(z.string()),
}).strict();

const NetSchema = z.object({
  enabled: z.boolean(),
  schemes: z.array(z.enum(["http", "https"])),
  ports: z.array(z.number().int()),          // empty = any port
  allowDomains: z.array(z.string()),         // suffix match; empty = any public host (strict requires non-empty)
  denyDomains: z.array(z.string()),
  loopbackPorts: z.array(z.number().int()),  // explicit localhost exceptions
  requireAllowDomains: z.boolean(),
  maxBytes: z.number().int().positive(),
  timeoutMs: z.number().int().positive(),
  maxRedirects: z.number().int().nonnegative(),
  cacheTtlSec: z.number().int().nonnegative(),
}).strict();

const SearchSchema = z.object({
  maxFileBytes: z.number().int().positive(),
  maxResults: z.number().int().positive(),
  timeBudgetMs: z.number().int().positive(),
}).strict();

const AuditSchema = z.object({
  dir: z.string().nullable(),
  failClosed: z.boolean(),
  /** Start a new hash-linked segment once the log file reaches this many bytes. 0 = never rotate. */
  maxSegmentBytes: z.number().int().nonnegative(),
  /** Bir günlük zincirinin yalnızca en yeni N segmentini tut (eski dosyaları siler). 0 = hepsini tut. */
  keepSegments: z.number().int().nonnegative(),
}).strict();

/** Terminal yetkisi (PR-1: yalnız şema ve seviye kuralları; kabuk ve ağ davranışını henüz değiştirmez). */
const TerminalNetSchema = z.object({
  /** inherit: kabuk ağı mevcut politikayı aynen kullanır (açık bir terminal ağ kuralı yoksa varsayılan). */
  mode: z.enum(["open", "allowlist", "none", "inherit"]),
  allowDomains: z.array(z.string()),
  denyDomains: z.array(z.string()),
  allowPorts: z.array(z.number().int().positive()),
}).strict();

/** Yalnız custom: çalışma alanı içindeki yollar (göreli). write = kabukta yazılabilir dizinler; noDelete = silinemez/değiştirilemez dosyalar. */
const TerminalFilesSchema = z.object({
  write: z.array(z.string()),
  noDelete: z.array(z.string()),
}).strict();

const TerminalSchema = z.object({
  level: z.enum(["normal", "root", "custom"]),
  network: TerminalNetSchema.partial(),
  files: TerminalFilesSchema.partial(),
}).strict();

export type TerminalLevel = "normal" | "root" | "custom";
export interface ResolvedTerminal {
  level: TerminalLevel;
  network: { mode: "open" | "allowlist" | "none" | "inherit"; allowDomains: string[]; denyDomains: string[]; allowPorts: number[] };
  files: { write: string[]; noDelete: string[] };
  /** PR-1'de false: ayar kaydedilir ama henüz işletim sistemi düzeyinde zorlanmaz. */
  enforced: boolean;
}

const OverrideSchema = z.object({
  profile: z.enum(["strict", "balanced", "open", "custom"]),
  roots: z.array(z.string()),
  fs: FsSchema.partial(),
  shell: ShellSchema.partial(),
  net: NetSchema.partial(),
  search: SearchSchema.partial(),
  audit: AuditSchema.partial(),
  terminal: TerminalSchema.partial(),
  custom: CustomSchema,
}).strict().partial();

export interface Policy {
  /** Yalnızca çalışma zamanı. Etkin bir HTTP kabuğu yalıtılmış olmalı; politika JSON'u bir ana makine başlatıcısı seçemez. */
  shellWorker?: "workspace";
  /** Yalnızca operatör başlatma seçeneği; politika JSON'unda veya MCP isteklerinde kabul edilmez. */
  workspaceHttps?: boolean;
  profile: ProfileName;
  /** Kodun profile göre dallandığı yerlerde geçerli olan yerleşik profil (= `profile` veya `custom.extends`, varsayılan balanced). */
  baseProfile?: BuiltinProfile;
  /** Yalnızca "custom" profili için mevcut. */
  custom?: CustomPolicy;
  /** Yalnızca çalışma zamanı: bu politika hangi yapılandırma dosyasından (ve hangi içerik sürümünden) yüklendi. */
  source?: { file: string | null; version: string | null };
  roots: string[];
  protectedDirs: string[];
  fs: z.infer<typeof FsSchema>;
  shell: z.infer<typeof ShellSchema>;
  net: z.infer<typeof NetSchema>;
  search: z.infer<typeof SearchSchema>;
  audit: z.infer<typeof AuditSchema>;
  /** Çözümlenmiş terminal yetkisi. Yalnız yükleme sırasında doldurulur. */
  terminal?: ResolvedTerminal;
  /** Yalnız çalışma zamanı: izole kabuk için türetilmiş yazma ve koruma kuralları (applyTerminal). */
  shellWritable?: boolean;
  shellWritePaths?: string[];
  shellNoDelete?: string[];
  /** Yalnız çalışma zamanı: kabuk terminal nedeniyle kapandıysa kısa açıklama (ht_status ve hata mesajı). */
  terminalNote?: string;
}

const SENSITIVE = [
  ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx",
  "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*",
  ".npmrc", ".netrc", ".pypirc", ".git-credentials",
  "**/.ssh/**", "**/.aws/**", "**/.gnupg/**", "**/.kube/config", "**/.docker/config.json",
];
const ENV_EXAMPLES = [".env.example", ".env.sample", ".env.template", ".env.dist"];

const DENY_ARGS: string[] = [];

// BLOCKLIST (allowlist yok): eşleşen argv reddedilir, geri kalan her şey çalışır.
// Her girdi bir regex'tir ve "komutAdı arg1 arg2 ..." satırına karşı test edilir (komut adı basename'dir, /bin/rm -> rm).
// UYARI: blocklist bir güvenlik sınırı değildir; listede olmayan her şey serbesttir ve sarmalayıcılarla atlatılabilir.
const DENY_BYPASS: string[] = [];
const DENY_DESTRUCTIVE: string[] = [];
const DENY_GIT: string[] = [];
const DENY_NET: string[] = [];

const BASE = {
  search: { maxFileBytes: 2 * 1024 * 1024, maxResults: 200, timeBudgetMs: 10_000 },
  audit: { dir: null as string | null, failClosed: false, maxSegmentBytes: 64 << 20, keepSegments: 0 },
};

const PROFILES: Record<BuiltinProfile, Omit<Policy, "profile" | "roots" | "protectedDirs">> = {
  strict: {
    fs: {
      writeEnabled: true, maxReadBytes: 1 << 20, maxWriteBytes: 512 << 10, maxEditFiles: 10,
      denyRead: SENSITIVE, allowRead: ENV_EXAMPLES,
      denyWrite: [".git", ".git/**", ".claude/**", ".mcp.json", ".github/workflows/**", ".husky/**",
        "**/.vscode/tasks.json", "**/.vscode/settings.json", "**/.devcontainer/**", ".gitmodules"],
      secretScan: "block", requireHashForOverwrite: true,
    },
    shell: {
      enabled: true, denyCommands: [...DENY_BYPASS, ...DENY_DESTRUCTIVE, ...DENY_GIT, ...DENY_NET], allowCommands: [], denyArgs: DENY_ARGS, allowShellSyntax: false,
      shellDenyPatterns: [], allowRelativeExecutables: false, confineArgPaths: true, sanitizePath: true,
      timeoutMs: 20_000, maxTimeoutMs: 60_000, maxOutputBytes: 64 << 10, maxConcurrent: 2,
      envAllow: ["PATH", "LANG", "LC_ALL", "TERM"],
    },
    net: {
      enabled: true, schemes: ["https"], ports: [443], allowDomains: [], denyDomains: ["metadata.google.internal"],
      loopbackPorts: [], requireAllowDomains: true, maxBytes: 1 << 20, timeoutMs: 15_000, maxRedirects: 3, cacheTtlSec: 300,
    },
    search: { ...BASE.search, maxFileBytes: 1 << 20, timeBudgetMs: 8_000 },
    audit: { ...BASE.audit, failClosed: true },
  },
  balanced: {
    fs: {
      writeEnabled: true, maxReadBytes: 2 << 20, maxWriteBytes: 1 << 20, maxEditFiles: 25,
      denyRead: SENSITIVE, allowRead: ENV_EXAMPLES,
      denyWrite: [".git", ".git/**", ".claude/**", ".mcp.json", ".husky/**", ".gitmodules"],
      secretScan: "block", requireHashForOverwrite: true,
    },
    shell: {
      enabled: true,
      denyCommands: [...DENY_BYPASS, ...DENY_DESTRUCTIVE, ...DENY_GIT], allowCommands: [],
      denyArgs: DENY_ARGS, allowShellSyntax: true, shellDenyPatterns: [], allowRelativeExecutables: false,
      confineArgPaths: true, sanitizePath: true,
      timeoutMs: 60_000, maxTimeoutMs: 300_000, maxOutputBytes: 128 << 10, maxConcurrent: 3,
      envAllow: ["PATH", "LANG", "LC_ALL", "TERM", "HOME", "USER", "TMPDIR", "CI", "NODE_ENV"],
    },
    net: {
      enabled: true, schemes: ["https", "http"], ports: [80, 443, 8080, 8443], allowDomains: [],
      denyDomains: ["metadata.google.internal"], loopbackPorts: [], requireAllowDomains: false,
      maxBytes: 2 << 20, timeoutMs: 20_000, maxRedirects: 5, cacheTtlSec: 300,
    },
    search: { ...BASE.search },
    audit: { ...BASE.audit },
  },
  open: {
    fs: {
      writeEnabled: true, maxReadBytes: 8 << 20, maxWriteBytes: 4 << 20, maxEditFiles: 100,
      denyRead: ["**/.ssh/**", "**/.aws/**", "**/.gnupg/**", "id_rsa*", "id_ed25519*", "id_ecdsa*"],
      allowRead: [], denyWrite: [".git", ".git/**"], secretScan: "warn", requireHashForOverwrite: false,
    },
    shell: {
      enabled: true, denyCommands: [...DENY_DESTRUCTIVE, ...DENY_GIT], allowCommands: [], denyArgs: [], allowShellSyntax: true,
      shellDenyPatterns: [],
      allowRelativeExecutables: true, confineArgPaths: false, sanitizePath: false,
      timeoutMs: 120_000, maxTimeoutMs: 900_000, maxOutputBytes: 256 << 10, maxConcurrent: 4,
      envAllow: ["*"],
    },
    net: {
      enabled: true, schemes: ["https", "http"], ports: [], allowDomains: [], denyDomains: ["metadata.google.internal"],
      loopbackPorts: [], requireAllowDomains: false, maxBytes: 5 << 20, timeoutMs: 30_000, maxRedirects: 8, cacheTtlSec: 300,
    },
    search: { ...BASE.search, maxFileBytes: 4 << 20, timeBudgetMs: 20_000 },
    audit: { ...BASE.audit },
  },
};

export function defaultConfigPath(): string {
  return process.env.HARDTOOLS_CONFIG ?? path.join(os.homedir(), ".hardtools", "config.json");
}

/** The custom profile's own base: balanced ergonomics for daily development, plus strict's write-protection and a fail-closed audit. */
const CUSTOM_BASE: Omit<Policy, "profile" | "roots" | "protectedDirs"> = {
  ...PROFILES.balanced,
  fs: { ...PROFILES.balanced.fs, denyWrite: [...PROFILES.strict.fs.denyWrite] },
  audit: { ...PROFILES.balanced.audit, failClosed: true },
};

/** Bir politika dosyasının kısa içerik sürümü (iyimser eşzamanlılık ve "yeniden başlatma gerekli" için kullanılır). */
export function textVersion(text: string): string {
  return crypto.createHash("sha256").update(text).digest("hex").slice(0, 16);
}

/** Schema problems of a policy-file object, as readable strings (empty = valid). */
export function checkOverride(data: unknown): string[] {
  const r = OverrideSchema.safeParse(data);
  return r.success ? [] : r.error.issues.map((i) => `${i.path.join(".") || "(root)"}: ${i.message}`);
}

export interface LoadOptions {
  profile?: ProfileName;
  roots?: string[];
  configPath?: string | null;
  override?: unknown;
  cwd?: string;
}

/**
 * Terminal seviyesi ve ağ varsayılanları. Kurallar:
 *  - root yalnız open tabanlı profilde olabilir (panel/CI dahil; başka profilde yükleme hatası).
 *  - Varsayılan seviye: open → normal (serbest), diğerleri → custom (sınırlı).
 *  - root'ta ağ varsayılanı kapalıdır (allowlist boşsa hiçbir alan adına çıkılmaz).
 */
export function resolveTerminal(baseProfile: BuiltinProfile, raw: Partial<z.infer<typeof TerminalSchema>> | undefined): ResolvedTerminal {
  const level: TerminalLevel = raw?.level ?? (baseProfile === "open" ? "normal" : "custom");
  if (level === "root" && baseProfile !== "open") {
    throw new Error(`hardtools: terminal.level "root" yalnız "open" profilinde kullanılabilir (etkin taban: ${baseProfile})`);
  }
  // custom varsayılanı inherit: açık bir ağ kuralı yoksa politikanın mevcut ağ davranışı korunur.
  const defaultMode = level === "normal" ? "open" : level === "root" ? "none" : "inherit";
  const n = raw?.network ?? {};
  return {
    level,
    network: {
      mode: n.mode ?? defaultMode,
      allowDomains: n.allowDomains ?? [],
      denyDomains: n.denyDomains ?? [],
      allowPorts: n.allowPorts ?? [],
    },
    files: { write: raw?.files?.write ?? [], noDelete: raw?.files?.noDelete ?? [] },
    enforced: false,
  };
}

/** Uyarılar: normal tam erişimdir; root tam yetkidir. Başlangıçta ve ht_status'ta gösterilir. */
export function terminalWarnings(t: ResolvedTerminal | undefined): string[] {
  if (!t) return [];
  const out: string[] = [];
  if (t.level === "normal") out.push("uyarı: terminal 'normal' — komutlar işletim sistemi kullanıcısının TAM erişimiyle çalışır.");
  if (t.level === "root") out.push("uyarı: terminal 'root' — tam yetki; ağ yalnızca izinli alan adlarına açıktır.");
  return out;
}

/**
 * Politika YALNIZCA açık bir ortam değişkeninden / kullanıcının ana dizininden yüklenir — çalışma alanından asla,
 * otherwise a malicious repository could ship its own permissive policy.
 */
export function loadPolicy(opts: LoadOptions = {}): Policy {
  let file: unknown = {};
  const cfgPath = opts.configPath === undefined ? defaultConfigPath() : opts.configPath;
  let usedConfig: string | null = null, usedVersion: string | null = null;
  if (opts.override !== undefined) {
    file = opts.override;
  } else if (cfgPath && fs.existsSync(cfgPath)) {
    try { const text = fs.readFileSync(cfgPath, "utf8"); file = JSON.parse(text); usedConfig = fs.realpathSync(cfgPath); usedVersion = textVersion(text); }
    catch (e) { throw new Error(`hardtools: cannot parse config ${cfgPath}: ${(e as Error).message}`); }
  }
  const parsed = OverrideSchema.safeParse(file);
  if (!parsed.success) {
    throw new Error(`hardtools: invalid config (unknown/typo'd keys are rejected on purpose): ${parsed.error.issues.map(i => i.path.join(".") + ": " + i.message).join("; ")}`);
  }
  const o = parsed.data;
  const profile: ProfileName = opts.profile ?? (process.env.HARDTOOLS_PROFILE as ProfileName | undefined) ?? o.profile ?? "balanced";
  if (profile !== "custom" && !Object.hasOwn(PROFILES, profile)) throw new Error(`hardtools: unknown profile "${profile}"`);
  if (o.custom && profile !== "custom") {
    throw new Error(`hardtools: yapılandırmada bir "custom" bloğu var ama etkin profil "${profile}". "profile": "custom" yap (veya bloğu kaldır).`);
  }
  const custom = profile === "custom" ? resolveCustom(o.custom) : undefined;
  const baseProfile: BuiltinProfile = custom ? (custom.extends ?? "balanced") : (profile as BuiltinProfile);
  // PR-2: CI/ortam üzerinden seviye ve alan adı listesi (dosya değerlerini geçersiz kılar).
  let termRaw: Partial<z.infer<typeof TerminalSchema>> | undefined = o.terminal;
  const termLevel = (process.env.HARDTOOLS_TERMINAL_LEVEL ?? "").trim();
  if (termLevel) {
    if (!["normal", "root", "custom"].includes(termLevel)) throw new Error(`hardtools: HARDTOOLS_TERMINAL_LEVEL geçersiz: ${termLevel}`);
    termRaw = { ...(termRaw ?? {}), level: termLevel as TerminalLevel };
  }
  const termDomains = (process.env.HARDTOOLS_TERMINAL_ALLOW_DOMAINS ?? "").split(",").map(d => d.trim()).filter(Boolean);
  if (termDomains.length) termRaw = { ...(termRaw ?? {}), network: { ...(termRaw?.network ?? {}), allowDomains: termDomains } };
  const terminal = resolveTerminal(baseProfile, termRaw);
  const base = custom ? (custom.extends ? PROFILES[custom.extends] : CUSTOM_BASE) : PROFILES[profile as BuiltinProfile];

  const rootsIn = opts.roots ?? o.roots ?? (process.env.HARDTOOLS_ROOTS ? process.env.HARDTOOLS_ROOTS.split(path.delimiter).filter(Boolean) : [opts.cwd ?? process.cwd()]);
  // `custom` always applies strict's root rules (no filesystem root, no bare home directory), whatever it extends.
  const roots = validateRoots(rootsIn, profile === "custom" ? "strict" : profile);

  const auditDir = path.resolve(o.audit?.dir ?? base.audit.dir ?? path.join(os.homedir(), ".hardtools", "audit"));
  const protectedDirs = [auditDir, path.join(os.homedir(), ".hardtools")];
  if (usedConfig) protectedDirs.push(path.dirname(usedConfig));
  // Dosya henüz yoksa da: panel/CLI onu sonradan oluşturabilir ve model oraya yazamamalı.
  if (cfgPath) protectedDirs.push(path.dirname(path.resolve(cfgPath)));

  const policy: Policy = {
    profile, baseProfile, ...(custom ? { custom } : {}), terminal, source: { file: usedConfig, version: usedVersion }, roots,
    protectedDirs: [...new Set(protectedDirs.map(d => safeReal(d)))],
    fs: { ...base.fs, ...(o.fs ?? {}) },
    // Existing balanced configs with argv-specific rules keep their previous semantics
    // unless the operator also explicitly opts into shell syntax.
    shell: { ...base.shell, ...(profile === "balanced" && (o.shell?.denyCommands?.length || o.shell?.denyArgs?.length) ? { allowShellSyntax: false } : {}), ...(o.shell ?? {}) },
    net: { ...base.net, ...(o.net ?? {}) },
    search: { ...base.search, ...(o.search ?? {}) },
    audit: { ...base.audit, ...(o.audit ?? {}), dir: auditDir },
  };
  // Eklentinin `allow_local_tools` kullanıcı seçeneği HARDTOOLS_ALLOW_LOCAL_TOOLS'a bağlıdır.
  // Yalnızca açık bir "off" değeri bir şeyi değiştirir: varsayılan, profilin karar verdiği gibi kalır,
  // so a plain `node bundle/index.js` behaves exactly as before.
  if (localToolsDisabled()) {
    return { ...policy, fs: { ...policy.fs, writeEnabled: false }, shell: { ...policy.shell, enabled: false } };
  }
  return policy;
}

/** Yalnızca açık yanlış (false) yazımları için doğrudur; ayarlanmamış veya true profil varsayılanlarını korur. */
export function localToolsDisabled(): boolean {
  const raw = (process.env.HARDTOOLS_ALLOW_LOCAL_TOOLS ?? "").trim().toLowerCase();
  return raw === "0" || raw === "false" || raw === "no" || raw === "off";
}

/** Önceki gibi "1"i, ayrıca bir eklenti boolean seçeneğinin ürettiği "true"/"yes"/"on" yazımlarını kabul eder. */
export function envFlag(name: string): boolean {
  const raw = (process.env[name] ?? "").trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes" || raw === "on";
}

function safeReal(p: string): string {
  let probe = path.resolve(p); const rest: string[] = [];
  for (;;) {
    try { return path.join(fs.realpathSync.native(probe), ...rest); }
    catch { const parent = path.dirname(probe); if (parent === probe) return path.resolve(p); rest.unshift(path.basename(probe)); probe = parent; }
  }
}

export function validateRoots(input: string[], profile: ProfileName): string[] {
  if (!input.length) throw new Error("hardtools: at least one root is required");
  const out: string[] = [];
  for (const r of input) {
    let real: string;
    try { real = fs.realpathSync.native(path.resolve(r)); }
    catch { throw new Error(`hardtools: kök yok: ${r}`); }
    if (!fs.statSync(real).isDirectory()) throw new Error(`hardtools: kök bir dizin değil: ${r}`);
    if (profile !== "open") {
      if (path.parse(real).root === real) throw new Error(`hardtools: refusing filesystem root as a root (${real}). Set HARDTOOLS_ROOTS to your project directory.`);
      if (real === safeReal(os.homedir())) throw new Error(`hardtools: refusing the home directory itself as a root (${real}). Use a project directory.`);
    }
    out.push(real);
  }
  return [...new Set(out)];
}
