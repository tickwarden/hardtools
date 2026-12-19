// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
//
// Operator-panel policy editor: the logic (PolicyAdmin) and the page body (renderPolicyBody). settings.ts adds only
// the thin HTTP glue (session, same-origin check, operator-token step-up, throttling).
//
// Safety properties:
//   - Opt-in: only offered when the RUNNING profile is "custom" (built-in profiles get no new attack surface).
//   - Locked: while the file or the running policy says custom.lock=true, saving is refused. The panel cannot unlock;
//     that is a terminal action (`hardtools --policy unlock`).
//   - Nothing from a preview is trusted: save re-parses, re-validates and re-computes what it loosens.
//   - A change that loosens the policy needs an explicit confirmation; every save is audited (paths, not values).
//   - Optimistic concurrency: saving over a file that changed since the page was loaded is refused.
//   - Reachable only from the browser panel — never through an MCP tool (see test/custom-profile.test.mjs).
import path from "node:path";
import { diffOverrides, lintPolicy, loosening, type Change, type LintFinding } from "./custom-profile.js";
import type { Policy } from "./config.js";
import { PolicyStoreError, parseText, previewEffective, readPolicyFile, serialize, validateData, writePolicyFile } from "./policy-store.js";
import { esc, heading } from "./ui.js";

export const MAX_POLICY_TEXT = 40_000;

export interface PolicyAdminOptions {
  configPath: string;
  /** The policy this process is running with. */
  running: Policy;
  knownTools: readonly string[];
  audit?: (ev: Record<string, unknown>) => void;
}

export interface PolicyView {
  enabled: boolean;
  path: string;
  exists: boolean;
  version: string;
  /** File text, or what the editor should start with when there is no file yet. */
  text: string;
  locked: boolean;
  runningProfile: string;
  fileProfile: string | null;
  restartNeeded: boolean;
  lint: LintFinding[];
  /** Set when the file on disk cannot be read/parsed; the editor then shows the raw text so it can be repaired. */
  error?: string;
}

export interface PreviewResult {
  ok: boolean;
  errors: string[];
  changes: Change[];
  loosens: string[];
  newWarnings: LintFinding[];
  /** Canonical text that save would write. */
  text: string;
}

export type SaveResult =
  | { ok: true; version: string; backup: string | null; changes: Change[]; loosens: string[] }
  | { ok: false; error: string; loosens?: string[] };

export class PolicyAdmin {
  constructor(private o: PolicyAdminOptions) {}

  get enabled(): boolean { return this.o.running.profile === "custom"; }

  private current(): { file: ReturnType<typeof readPolicyFile> | null; error?: string; raw?: string } {
    try { return { file: readPolicyFile(this.o.configPath) }; }
    catch (e) { return { file: null, error: (e as Error).message }; }
  }

  view(): PolicyView {
    const { file, error } = this.current();
    const data = file?.data ?? {};
    const effective = (() => { try { return previewEffective(data, this.o.running.roots); } catch { return null; } })();
    const fileLocked = (data.custom as { lock?: unknown } | undefined)?.lock === true;
    return {
      enabled: this.enabled,
      path: this.o.configPath,
      exists: file?.exists ?? false,
      version: file?.version ?? "none",
      text: file ? (file.exists ? file.text : serialize({ profile: "custom", custom: { lock: false } })) : "",
      locked: fileLocked || this.o.running.custom?.lock === true,
      runningProfile: this.o.running.profile,
      fileProfile: typeof data.profile === "string" ? data.profile : null,
      restartNeeded: (this.o.running.source?.version ?? null) !== (file?.exists ? file.version : null),
      lint: effective ? lintPolicy(effective) : [],
      ...(error ? { error } : {}),
    };
  }

  /** Validate a submitted text and describe what saving it would do. Writes nothing. */
  preview(text: string): PreviewResult {
    const bad = (errors: string[]): PreviewResult => ({ ok: false, errors, changes: [], loosens: [], newWarnings: [], text });
    if (text.length > MAX_POLICY_TEXT) return bad([`politika en fazla ${MAX_POLICY_TEXT} karakter olabilir`]);
    const parsed = parseText(text);
    if (!parsed.ok) return bad(parsed.errors);
    const errors = validateData(parsed.data, this.o.knownTools);
    if (errors.length) return bad(errors);
    let after: Policy;
    try { after = previewEffective(parsed.data, this.o.running.roots); } catch (e) { return bad([(e as Error).message.replace(/^hardtools: /, "")]); }
    const { file } = this.current();
    let before: Policy | null = null;
    try { before = file ? previewEffective(file.data, this.o.running.roots) : null; } catch { before = null; }
    const had = new Set(before ? lintPolicy(before).map((f) => f.id) : []);
    return {
      ok: true, errors: [],
      changes: diffOverrides(file?.data ?? {}, parsed.data),
      loosens: before ? loosening(before, after) : [],
      newWarnings: lintPolicy(after).filter((f) => !had.has(f.id)),
      text: serialize(parsed.data),
    };
  }

  /** `base` is the file version the editor was loaded with. */
  save(text: string, base: string, confirmLoosen: boolean): SaveResult {
    const deny = (reason: string, error: string, extra: Record<string, unknown> = {}): SaveResult => {
      this.o.audit?.({ ev: "policy_save_denied", via: "operator_panel", reason, ...extra });
      return { ok: false, error };
    };
    if (!this.enabled) return deny("not_custom", "Politika düzenleme yalnızca custom profilde açıktır.");
    const view = this.view();
    if (view.locked) return deny("locked", "Politika kilitli (custom.lock). Yalnızca terminalden değiştirilebilir: hardtools --policy unlock");
    // A stale editor's preview (and its loosening list) describe a file that no longer exists: say so first.
    if (view.version !== base) return deny("conflict", "Dosya sen düzenlerken değişti. Sayfayı yenile ve değişikliğini yeniden uygula.");
    const pv = this.preview(text);
    if (!pv.ok) return deny("invalid", `Geçersiz politika: ${pv.errors.join("; ")}`);
    if (pv.loosens.length && !confirmLoosen) {
      this.o.audit?.({ ev: "policy_save_denied", via: "operator_panel", reason: "loosening_unconfirmed", loosens: pv.loosens.length });
      return { ok: false, error: "Bu değişiklik politikayı gevşetiyor; onay kutusunu işaretlemeden kaydedilmez.", loosens: pv.loosens };
    }
    try {
      const w = writePolicyFile(this.o.configPath, pv.text, base);
      this.o.audit?.({
        ev: "policy_changed", via: "operator_panel", from_version: base, to_version: w.version,
        backup: w.backup ? path.basename(w.backup) : null,
        changed_paths: pv.changes.map((c) => c.path), loosened: pv.loosens.length, loosens_confirmed: pv.loosens.length > 0,
      });
      return { ok: true, version: w.version, backup: w.backup, changes: pv.changes, loosens: pv.loosens };
    } catch (e) {
      if (e instanceof PolicyStoreError && e.code === "conflict") return deny("conflict", "Dosya sen düzenlerken değişti. Sayfayı yenile ve değişikliğini yeniden uygula.");
      return deny("write_failed", `Yazılamadı: ${(e as Error).message}`);
    }
  }
}

// ---- page body -----------------------------------------------------------------------------------------------

const fmt = (v: unknown): string => {
  if (v === undefined) return "(yok)";
  const t = JSON.stringify(v);
  return t.length > 90 ? t.slice(0, 87) + "..." : t;
};

export interface PolicyPageState {
  view: PolicyView;
  /** Text currently in the editor (after a preview it is what the person typed). */
  text?: string;
  preview?: PreviewResult;
  notice?: string;
  kind?: "ok" | "err";
}

/** In-page contents for the wide layout; "Önizleme" only exists while a preview is shown. */
export function policyToc(s: PolicyPageState): { id: string; label: string }[] {
  if (!s.view.enabled) return [];
  return [
    { id: "durum", label: "Durum" },
    ...(s.view.lint.length ? [{ id: "bulgular", label: "Bulgular" }] : []),
    { id: "politika", label: "Politika dosyası" },
    ...(s.preview ? [{ id: "onizleme", label: "Önizleme" }] : []),
  ];
}

/** Unified-diff style rows: a "−" line for the old value and a "+" line for the new one; "gevşetir" marks what weakens the policy. */
function diffRows(changes: Change[], loosens: string[]): string {
  const loosening = (path: string) => loosens.some((l) => {
    const lp = l.split(/[:\s]/)[0]!;
    return lp === path || path.startsWith(lp + ".") || lp.startsWith(path + ".");
  });
  const row = (cls: "add" | "del", c: Change, value: unknown, tag: boolean) =>
    `<div class="diff-row ${cls}"><span class="diff-sign" aria-hidden="true">${cls === "add" ? "+" : "−"}</span><div class="diff-body"><span class="sr">${cls === "add" ? "eklendi" : "kaldırıldı"}: </span><code>${esc(c.path)}</code> = <code>${esc(fmt(value))}</code>${tag ? `<span class="tag loosen">gevşetir</span>` : ""}</div></div>`;
  const rows = changes.flatMap((c) => {
    const loose = loosening(c.path), out: string[] = [];
    if (c.from !== undefined) out.push(row("del", c, c.from, loose && c.to === undefined));
    if (c.to !== undefined) out.push(row("add", c, c.to, loose));
    return out;
  });
  return `<div class="diff" role="group" aria-label="Değişiklikler">${rows.join("")}</div>`;
}

export function renderPolicyBody(s: PolicyPageState): string {
  const v = s.view;
  const notice = s.notice ? `<div class="notice ${s.kind === "err" ? "e" : "ok"}" role="${s.kind === "err" ? "alert" : "status"}">${esc(s.notice)}</div>` : "";
  const head = heading("Politika", "Sunucunun güvenlik politikası. Yalnızca yönetici düzenler.");
  const back = `<p class="muted"><a href="/operator">Yönetici paneline dön</a></p>`;
  if (!v.enabled) {
    return `${head}${notice}<div class="card"><p>Politika düzenleme yalnızca <strong>custom</strong> profilde açıktır (çalışan profil: <code>${esc(v.runningProfile)}</code>).</p>
<p class="muted">Terminalde <code>hardtools --policy init</code> çalıştır, sonra sunucuyu <code>--profile custom</code> ile başlat.</p></div>${back}`;
  }
  const status = `<section id="durum"><h2>Durum</h2><div class="card">
<dl class="kv">
<dt>Dosya</dt><dd><code>${esc(v.path)}</code>${v.exists ? "" : " (henüz yok)"}</dd>
<dt>Sürüm</dt><dd>${v.exists ? `<code>${esc(v.version)}</code>` : "yok"}</dd>
<dt>Çalışan profil</dt><dd><code>${esc(v.runningProfile)}</code></dd>
<dt>Dosyadaki profil</dt><dd><code>${esc(v.fileProfile ?? "(yok)")}</code></dd>
<dt>Dosya ve sunucu</dt><dd>${v.restartNeeded ? "Farklı" : "Dosya çalışan politikayla aynı."}</dd>
<dt>Kilit</dt><dd>${v.locked ? "Açık" : "Kapalı"}</dd>
</dl></div>
${v.restartNeeded ? `<div class="notice warn"><b>Yeniden başlatma gerekli.</b> Dosya, çalışan sunucunun yüklediğinden farklı; değişiklik sunucu yeniden başlayınca geçerli olur.</div>` : ""}
${v.locked ? `<div class="notice warn"><b>Kilitli (custom.lock).</b> Panelden kaydedilemez. Terminalden aç: <code>hardtools --policy unlock</code></div>` : ""}
${v.error ? `<div class="notice e" role="alert"><b>Dosya okunamadı.</b> ${esc(v.error)} Terminalden onar: <code>hardtools --policy validate</code></div>` : ""}</section>`;
  const lint = v.lint.length
    ? `<section id="bulgular"><h2>Bulgular</h2><div class="card"><ul class="clean">${v.lint.map((f) => `<li><span class="tag ${f.level === "warn" ? "loosen" : ""}">${f.level === "warn" ? "Uyarı" : "Bilgi"}</span><span>${esc(f.message)}</span></li>`).join("")}</ul></div></section>` : "";
  const text = s.text ?? v.text;
  const editor = `<section id="politika"><h2>Politika dosyası</h2>
<form method="post" action="/operator/policy" autocomplete="off">
<input type="hidden" name="action" value="preview"><input type="hidden" name="base" value="${esc(v.version)}">
<label for="policy-text">JSON</label>
<textarea id="policy-text" class="mono" name="policy" rows="22" spellcheck="false"${v.locked ? " readonly" : ""}>${esc("\n" + text)}</textarea>
${v.locked ? "" : `<p class="row mt"><button${s.preview?.ok && s.preview.changes.length ? "" : ' class="primary"'} type="submit">Önizle</button><span class="muted">Önizleme hiçbir şey yazmaz.</span></p>`}
</form></section>`;
  let preview = "";
  const p = s.preview;
  if (p) {
    if (!p.ok) {
      preview = `<section id="onizleme"><h2>Önizleme</h2><div class="notice e" role="alert"><b>Geçersiz politika.</b><ul>${p.errors.map((e) => `<li>${esc(e)}</li>`).join("")}</ul></div></section>`;
    } else {
      preview = `<section id="onizleme"><h2>Önizleme</h2>
${p.changes.length ? diffRows(p.changes, p.loosens) : `<p class="muted">Dosyada değişiklik yok.</p>`}
${p.loosens.length ? `<div class="notice e"><b>Politikayı gevşetiyor:</b><ul>${p.loosens.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></div>` : ""}
${p.newWarnings.length ? `<div class="notice warn"><b>Yeni bulgular:</b><ul>${p.newWarnings.map((f) => `<li>${esc(f.message)}</li>`).join("")}</ul></div>` : ""}
${p.changes.length && !v.locked ? `<form method="post" action="/operator/policy" autocomplete="off">
<input type="hidden" name="action" value="save"><input type="hidden" name="base" value="${esc(v.version)}">
<textarea name="policy" hidden>${esc("\n" + p.text)}</textarea>
${p.loosens.length ? `<label class="check"><input type="checkbox" name="confirm_loosen" value="1"><span>Yukarıdaki gevşetmeleri anladım ve onaylıyorum</span></label>` : ""}
<label for="policy-token">Yönetici anahtarı (her kayıtta yeniden istenir)</label>
<input id="policy-token" type="password" name="token" required autocomplete="off">
<p class="row mt"><button class="primary" type="submit" data-once>Kaydet</button><span class="muted">Önceki dosya yedeklenir.</span></p>
</form>` : ""}</section>`;
    }
  }
  const help = `<p class="muted">Aynı dosya terminalden de yönetilir: <code>hardtools --policy explain</code>, <code>set</code>, <code>add</code>, <code>validate</code>, <code>lock</code>. Politika hiçbir MCP aracından değiştirilemez.</p>`;
  return `${head}${notice}${status}${lint}${editor}${preview}${help}${back}`;
}
