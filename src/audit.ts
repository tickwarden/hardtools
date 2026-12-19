// Append-only, hash-linked JSONL. Original implementation AI-assisted; see CREDITS.md.
// Döndürme (yapay zekâ yazımı, Claude, Anthropic, 2026-12-16): bir dosya `maxBytes` boyutuna ulaştığında bir
// `segment_end` kaydıyla kapatılır; günlük `<base>.s<n>.jsonl` içinde sürer ve ilk kaydı `segment_start` taşır
// the sealed segment's last hash and entry count. Every segment is still an ordinary chain that starts at
// seq 0 / prev ZERO, so verifyAuditText/verifyAuditFile work on a single segment exactly as before and
// verifyAuditChain follows the links across segments.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { PolicyError, redact } from "./guard.js";

const ZERO = "0".repeat(64), CHUNK = 128 * 1024;
const sha = (s: string) => crypto.createHash("sha256").update(s).digest("hex");
export interface VerifyResult { ok: boolean; entries: number; brokenAt?: number; reason?: string }
interface Snapshot { id: string; size: number; head: string; entries: number; expires: number }
/** maxBytes 0 = never rotate. keep 0 = keep every segment (nothing is ever deleted). */
export interface AuditRotation { maxBytes: number; keep: number }
export interface ChainResult extends VerifyResult { segments?: number; file?: string; anchoredAtSegment?: number }
const SEGMENT_NAME = /^[A-Za-z0-9._-]{1,200}\.s(\d{1,6})\.jsonl$/;

// Host events remain in the process log. HTTP exports use a second, real, grant-specific
// zincir; süreç genelindeki hash zincirini sonradan filtrelemek veya gizlemek onu bozar.
export class Audit {
  private cur: string;
  /** ".jsonl" olmayan dosya adı; segmentler `${base}.s${n}.jsonl`. */
  private readonly base: string;
  private segIdx = 0;
  private bytes = 0;
  private rotateRetryAt = 0;
  private prev = ZERO;
  private seq = 0;
  private identity: fs.Stats;
  private grants = new Map<string, { chain: Audit; lastUse: number }>();
  private snapshots = new Map<string, Snapshot>();
  /** The segment currently being written. */
  get file(): string { return this.cur; }
  constructor(private dir: string, private failClosed: boolean, private parent?: Audit,
              private rotation: AuditRotation = { maxBytes: 0, keep: 0 }) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    try { fs.chmodSync(dir, 0o700); } catch { /* best effort (Windows) */ }
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    this.base = `${stamp}-${process.pid}-${crypto.randomUUID()}`;
    this.cur = path.join(dir, `${this.base}.jsonl`);
    const fd = fs.openSync(this.cur, "wx", 0o600);
    try { this.identity = fs.fstatSync(fd); } finally { fs.closeSync(fd); }
  }
  private open(flags: number): number {
    const fd = fs.openSync(this.cur, flags | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.nlink !== 1 || st.ino !== this.identity.ino || st.dev !== this.identity.dev)
        throw new PolicyError("audit_changed", "audit file identity changed");
      return fd;
    } catch (e) { fs.closeSync(fd); throw e; }
  }
  get scope() { return this.parent ? "authorization" : "process"; }
  forGrant(owner: string): Audit {
    const now = Date.now();
    // Same lifetime as other in-memory authorization state. Never evict another live
    // grant to service a new one, nor switch a full/failed grant to the host log.
    for (const [id, grant] of this.grants) if (now - grant.lastUse > 12 * 60 * 60_000) this.grants.delete(id);
    const hit = this.grants.get(owner);
    if (hit) { hit.lastUse = now; return hit.chain; }
    if (this.grants.size >= 256) throw new PolicyError("audit_capacity", "too many active audit scopes");
    const child = new Audit(this.dir, this.failClosed, this, this.rotation);
    child.write({ ev: "scope_start", scope: "authorization" });
    this.grants.set(owner, { chain: child, lastUse: now });
    return child;
  }
  write(entry: Record<string, unknown>): void {
    if (this.rotation.maxBytes > 0 && this.bytes >= this.rotation.maxBytes && Date.now() >= this.rotateRetryAt) {
      try { this.rotate(); } catch (e) {
        // Başarısız bir döndürme kayıt kaybetmez (aşağıdaki ekleme yine geçerli dosyaya yazar), ama
        // fail-closed deployments refuse the call, exactly like any other audit failure.
        if (this.failClosed) throw new Error(`audit log rotation failed (fail-closed): ${(e as Error).message}`);
        this.rotateRetryAt = Date.now() + 60_000;
        console.error("[hardtools] audit rotation failed:", (e as Error).message);
      }
    }
    this.parent?.write({ ...entry, segment: path.basename(this.cur) });
    try { this.appendRaw(entry); } catch (e) {
      if (this.failClosed) throw new Error(`audit log write failed (fail-closed): ${(e as Error).message}`);
      console.error("[hardtools] audit write failed:", (e as Error).message);
    }
  }
  /** One chained record; throws on any I/O problem. */
  private appendRaw(entry: Record<string, unknown>): void {
    const rec = { ts: new Date().toISOString(), seq: this.seq, ...entry, prev: this.prev };
    const hash = sha(JSON.stringify(rec));
    const line = JSON.stringify({ ...rec, hash }) + "\n";
    const fd = this.open(fs.constants.O_WRONLY | fs.constants.O_APPEND);
    try { fs.writeFileSync(fd, line); } finally { fs.closeSync(fd); }
    this.seq++; this.prev = hash; this.bytes += Buffer.byteLength(line);
  }
  private rotate(): void {
    const oldName = path.basename(this.cur), idx = this.segIdx + 1;
    const nextName = `${this.base}.s${idx}.jsonl`, next = path.join(this.dir, nextName);
    const nfd = fs.openSync(next, "wx", 0o600);   // exclusive: never adopt a pre-existing file
    let nextId: fs.Stats;
    try { nextId = fs.fstatSync(nfd); } finally { fs.closeSync(nfd); }
    try { this.appendRaw({ ev: "segment_end", index: this.segIdx, next: nextName }); }
    catch (e) { try { fs.unlinkSync(next); } catch { /* best effort */ } throw e; }
    const sealedHead = this.prev, sealedEntries = this.seq;
    this.cur = next; this.identity = nextId; this.segIdx = idx; this.bytes = 0; this.seq = 0; this.prev = ZERO;
    this.snapshots.clear();   // dışa aktarma anlık görüntüleri, az önce kapatılan dosyadaki bayt konumlarıdır
    this.appendRaw({ ev: "segment_start", index: idx, prev_segment: oldName, prev_head: sealedHead, prev_entries: sealedEntries });
    this.parent?.write({ ev: "segment_rotated", from: oldName, to: nextName, segment: nextName });
    this.prune();
  }
  /** Opt-in retention: delete this chain's segments older than the newest `keep`. Default keeps everything. */
  private prune(): void {
    if (this.rotation.keep <= 0) return;
    const removed: string[] = [];
    for (let i = 0; i <= this.segIdx - this.rotation.keep; i++) {
      const name = i === 0 ? `${this.base}.jsonl` : `${this.base}.s${i}.jsonl`;
      try { fs.unlinkSync(path.join(this.dir, name)); removed.push(name); } catch { /* already gone */ }
    }
    if (removed.length) { try { this.appendRaw({ ev: "segments_pruned", files: removed }); } catch { /* non-critical */ } }
  }
  verify(): VerifyResult {
    const fd = this.open(fs.constants.O_RDONLY);
    try { return verifyAuditText(fs.readFileSync(fd, "utf8"), this.prev); } finally { fs.closeSync(fd); }
  }
  /** Sonuç olayı kaydedilmeden önce bir öneki sabitle. Sonraki MCP çağrıları ekler, ama sonunu asla taşımaz. */
  exportPage(id?: string, offset = 0) {
    const now = Date.now();
    for (const [k, v] of this.snapshots) if (v.expires <= now) this.snapshots.delete(k);
    const fd = this.open(fs.constants.O_RDONLY);
    try {
      const size = fs.fstatSync(fd).size;
      let s: Snapshot;
      if (id !== undefined) {
        const existing = this.snapshots.get(id);
        if (!existing) throw new PolicyError("audit_snapshot", "bu yetkilendirme için bilinmeyen veya süresi dolmuş anlık görüntü");
        s = existing;
      } else {
        if (offset !== 0) throw new PolicyError("audit_offset", "begin an export at offset zero");
        s = { id: crypto.randomUUID(), size, head: this.prev, entries: this.seq, expires: now + 15 * 60_000 };
        if (this.snapshots.size >= 4) this.snapshots.delete(this.snapshots.keys().next().value!);
        this.snapshots.set(s.id, s);
      }
      if (!Number.isSafeInteger(offset) || offset < 0 || offset > s.size) throw new PolicyError("audit_offset", "invalid byte offset");
      if (size < s.size) throw new PolicyError("audit_changed", "audit prefix was truncated; discard this export");
      const buf = Buffer.alloc(Math.min(CHUNK, s.size - offset));
      for (let n = 0; n < buf.length;) {
        const got = fs.readSync(fd, buf, n, buf.length - n, offset + n);
        if (!got) throw new PolicyError("audit_changed", "denetim dosyasının beklenmeyen sonu");
        n += got;
      }
      const next = offset + buf.length;
      const filename = s.size <= CHUNK ? "hardtools-audit.jsonl" : `hardtools-audit.part-${String(offset).padStart(12, "0")}`;
      return {
        info: { scope: this.scope, filename, snapshot: s.id, total_bytes: s.size, entries: s.entries,
          expected_head: s.head, offset, next_offset: next < s.size ? next : null, expires_at: new Date(s.expires).toISOString() },
        resource: { uri: `hardtools-audit://local/${s.id}/${filename}`, mimeType: s.size <= CHUNK ? "application/x-ndjson" : "application/octet-stream", blob: buf.toString("base64") },
      };
    } finally { fs.closeSync(fd); }
  }
}

export function verifyAuditText(text: string, expectedHead?: string): VerifyResult {
  const lines = text.split("\n"); if (lines.at(-1) === "") lines.pop();
  let prev = ZERO;
  for (let i = 0; i < lines.length; i++) {
    const bad = (reason: string) => ({ ok: false, entries: i, brokenAt: i, reason });
    let obj; try { obj = JSON.parse(lines[i]); } catch { return bad("unparseable line"); }
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) return bad("invalid record");
    const { hash, ...rest } = obj;
    if (rest.seq !== i || rest.prev !== prev) return bad("sequence or prev-hash mismatch");
    if (sha(JSON.stringify(rest)) !== hash) return bad("entry content modified");
    prev = hash;
  }
  if (expectedHead !== undefined && prev !== expectedHead) return { ok: false, entries: lines.length, reason: "beklenen baş eşleşmiyor (yanlış anlık görüntü veya eksik kuyruk)" };
  return { ok: true, entries: lines.length };
}
export function verifyAuditFile(file: string, expectedHead?: string): VerifyResult {
  return verifyAuditText(fs.readFileSync(file, "utf8"), expectedHead);
}
/**
 * Verify a segment and every segment it links to (via `segment_end.next`). Starting at a later segment is
 * izinli (eski olanlar budanmış olabilir) ve `anchoredAtSegment` olarak bildirilir. `expectedHead` uygulanır
 * to the last segment. A single plain file returns exactly what verifyAuditFile returns.
 */
export function verifyAuditChain(first: string, expectedHead?: string): ChainResult {
  const dir = path.dirname(first);
  type Rec = { ev?: string; hash: string; index?: number; next?: unknown; prev_segment?: unknown; prev_head?: unknown; prev_entries?: unknown };
  let file = first, total = 0, segments = 0, anchored: number | undefined, prevInfo: { name: string; head: string; entries: number; index: number } | null = null;
  const seen = new Set<string>();
  for (;;) {
    const name = path.basename(file);
    const fail = (reason: string, extra: Partial<ChainResult> = {}): ChainResult =>
      ({ ok: false, entries: total, reason, ...(segments > 1 && { segments }), ...(segments > 1 && { file: name }), ...extra });
    if (seen.has(file) || seen.size > 100_000) return fail("segment links form a loop");
    seen.add(file); segments++;
    let text: string;
    try { text = fs.readFileSync(file, "utf8"); } catch { return fail("segment file missing or unreadable"); }
    const lines = text.split("\n"); if (lines.at(-1) === "") lines.pop();
    const recs: Rec[] = []; for (const l of lines) { try { recs.push(JSON.parse(l)); } catch { /* verifyAuditText reports it */ } }
    const last = recs.length === lines.length ? recs.at(-1) : undefined;
    const next = last?.ev === "segment_end" && typeof last.next === "string" ? last.next : null;
    const r = verifyAuditText(text, next ? undefined : expectedHead);
    if (!r.ok) { total += r.entries; return fail(r.reason ?? "verification failed", { entries: total, ...(r.brokenAt !== undefined && { brokenAt: r.brokenAt }) }); }
    const head = recs.at(-1)?.hash ?? ZERO, firstRec = recs[0];
    const idx: number = firstRec?.ev === "segment_start" && Number.isInteger(firstRec.index) ? firstRec.index! : (prevInfo ? prevInfo.index + 1 : 0);
    if (segments === 1) { if (firstRec?.ev === "segment_start") anchored = firstRec.index; }
    else if (recs.length) {   // an empty next segment = the process ended right after sealing; nothing to link yet
      const p = prevInfo!;
      if (firstRec?.ev !== "segment_start" || firstRec.prev_segment !== p.name || firstRec.prev_head !== p.head
        || firstRec.prev_entries !== p.entries || firstRec.index !== p.index + 1) {
        total += r.entries; return fail("segment önceki segmenti sürdürmüyor", { entries: total, brokenAt: 0 });
      }
    }
    total += r.entries;
    if (!next) break;
    if (!SEGMENT_NAME.test(next) || path.basename(next) !== next) return fail("segment_end points outside the log directory");
    prevInfo = { name, head, entries: r.entries, index: idx };
    file = path.join(dir, next);
  }
  return { ok: true, entries: total, ...(segments > 1 && { segments }), ...(anchored !== undefined && { anchoredAtSegment: anchored }) };
}
export function summarize(v: unknown, max = 400): unknown {
  if (typeof v === "string") { const r = redact(v); return r.length > max ? r.slice(0, max) + `…(+${r.length - max})` : r; }
  if (Array.isArray(v)) return v.slice(0, 50).map(x => summarize(x, max));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v as Record<string, unknown>).map(([k, x]) => [k, summarize(x, max)]));
  return v;
}
