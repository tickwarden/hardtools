// AI-generated (Claude, Anthropic), 2026-12-16. Requires human security review before production use. See CREDITS.md.
// Audit log rotation: size-based segments that stay hash-linked, tamper/deletion detection across segments,
// opt-in retention, fail-closed behaviour, export snapshots and the --verify CLI.
import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { Audit, verifyAuditChain, verifyAuditFile, verifyAuditText } from "../dist/audit.js";
import { loadPolicy } from "../dist/config.js";

const entry = path.resolve(process.env.HT_ENTRY ?? "dist/index.js");
const tmp = (p = "ht-rot-") => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), p)));
const ZERO = "0".repeat(64);
const sha = (s) => crypto.createHash("sha256").update(s).digest("hex");
/** A log's segment files in chain order (base file first). */
const segs = (dir, a) => {
  const base = path.basename(a.file).replace(/(\.s\d+)?\.jsonl$/, "");
  const n = (f) => Number(/\.s(\d+)\.jsonl$/.exec(f)?.[1] ?? 0);
  return fs.readdirSync(dir).filter((f) => f.startsWith(base) && f.endsWith(".jsonl")).sort((x, y) => n(x) - n(y)).map((f) => path.join(dir, f));
};
const fill = (a, n, tag = "t") => { for (let i = 0; i < n; i++) a.write({ ev: "call", tool: `${tag}${i}` }); };
const lastHash = (file) => JSON.parse(fs.readFileSync(file, "utf8").trim().split("\n").at(-1)).hash;
/** Build a syntactically valid hash chain for hand-made (malicious) fixtures. */
const chain = (entries) => { let prev = ZERO; return entries.map((e, i) => { const rec = { ts: "t", seq: i, ...e, prev }; const hash = sha(JSON.stringify(rec)); prev = hash; return JSON.stringify({ ...rec, hash }); }).join("\n") + "\n"; };

test("rotation: the log splits into segments and every segment, and the whole chain, verifies", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 });
  fill(a, 40);
  const files = segs(dir, a);
  assert.ok(files.length >= 4, `expected several segments, got ${files.length}`);
  for (const f of files) assert.equal(verifyAuditFile(f).ok, true, f);       // each is an ordinary chain
  const r = verifyAuditChain(files[0]);
  assert.equal(r.ok, true);
  assert.equal(r.segments, files.length);
  assert.equal(r.entries, 40 + 2 * (files.length - 1));                      // + segment_end/segment_start per rotation
  assert.equal(a.verify().ok, true);                                         // live instance still verifies its segment
  assert.equal(a.file, files.at(-1));
});

test("rotation is off by default and a single file verifies exactly as before", () => {
  const dir = tmp(), a = new Audit(dir, true);
  fill(a, 40);
  assert.equal(segs(dir, a).length, 1);
  assert.deepEqual(verifyAuditChain(a.file), { ok: true, entries: 40 });
  assert.deepEqual(a.verify(), { ok: true, entries: 40 });
});

test("rotation: editing a record in a middle segment is detected and the segment is named", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 });
  fill(a, 40);
  const files = segs(dir, a);
  fs.writeFileSync(files[2], fs.readFileSync(files[2], "utf8").replace(/"tool":"t(\d+)"/, '"tool":"tX$1"'));
  const r = verifyAuditChain(files[0]);
  assert.equal(r.ok, false);
  assert.equal(r.file, path.basename(files[2]));
  assert.match(r.reason, /modified|mismatch/);
});

test("rotation: deleting a middle segment is detected", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 });
  fill(a, 40);
  const files = segs(dir, a);
  fs.unlinkSync(files[2]);
  const r = verifyAuditChain(files[0]);
  assert.equal(r.ok, false);
  assert.equal(r.reason, "segment file missing or unreadable");
  assert.equal(r.file, path.basename(files[2]));
});

test("rotation: substituting another valid segment is detected (links are bound to name, hash and count)", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 });
  fill(a, 40);
  const files = segs(dir, a);
  fs.copyFileSync(files[3], files[2]);   // a perfectly valid chain, but not the one that was sealed
  const r = verifyAuditChain(files[0]);
  assert.equal(r.ok, false);
  assert.equal(r.reason, "segment önceki segmenti sürdürmüyor");
});

test("rotation: --expect-head applies to the last segment (truncated tails are caught)", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 });
  fill(a, 40);
  const files = segs(dir, a);
  assert.equal(verifyAuditChain(files[0], lastHash(files.at(-1))).ok, true);
  const bad = verifyAuditChain(files[0], ZERO);
  assert.equal(bad.ok, false);
  assert.match(bad.reason, /beklenen baş/);
});

test("retention: keep=N deletes only older segments of this chain, and the rest still verifies", () => {
  const dir = tmp(), other = path.join(dir, "unrelated.jsonl");
  fs.writeFileSync(other, "keep me\n");
  const a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 2 });
  fill(a, 40);
  const mine = segs(dir, a);
  assert.equal(mine.length, 2);
  assert.equal(fs.readFileSync(other, "utf8"), "keep me\n");                  // never touches other files
  const r = verifyAuditChain(mine[0]);
  assert.equal(r.ok, true);
  assert.ok(r.anchoredAtSegment >= 1, "starting at a later segment is reported, not hidden");
  assert.equal(r.segments, 2);
  assert.ok(mine.some((f) => fs.readFileSync(f, "utf8").includes('"ev":"segments_pruned"')), "pruning is itself logged");
});

test("retention: keep=0 (default) never deletes", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 });
  fill(a, 80);
  const files = segs(dir, a);
  assert.ok(files.length >= 8);
  assert.equal(verifyAuditChain(files[0]).segments, files.length);
});

test("rotation failure: fail-closed refuses the call, otherwise it is logged and no record is lost", (t) => {
  t.mock.method(console, "error", () => {});
  for (const failClosed of [true, false]) {
    const dir = tmp(), a = new Audit(dir, failClosed, undefined, { maxBytes: 700, keep: 0 });
    fs.writeFileSync(a.file.replace(/\.jsonl$/, ".s1.jsonl"), "");            // the next segment name is taken
    let threw = false;
    try { fill(a, 12); } catch (e) { threw = true; assert.match(e.message, /rotation failed \(fail-closed\)/); }
    assert.equal(threw, failClosed);
    assert.equal(verifyAuditFile(a.file).ok, true);                            // the current file is intact either way
    assert.equal(a.file.endsWith(".jsonl") && !/\.s\d+\.jsonl$/.test(a.file), true); // never adopted the pre-existing file
  }
});

test("rotation invalidates open export snapshots; a fresh export covers the current segment", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 3000, keep: 0 });
  fill(a, 3);
  const id = a.exportPage(undefined, 0).info.snapshot;
  fill(a, 30);
  assert.ok(segs(dir, a).length >= 2);
  assert.throws(() => a.exportPage(id, 0), /bilinmeyen veya süresi dolmuş anlık görüntü/);
  const e = a.exportPage(undefined, 0);
  assert.equal(e.info.expected_head, lastHash(a.file));
  assert.equal(verifyAuditText(Buffer.from(e.resource.blob, "base64").toString("utf8"), e.info.expected_head).ok, true);
});

test("per-authorization audit chains rotate on their own and the process log records it", () => {
  const dir = tmp(), root = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 }), g = root.forGrant("owner-1");
  const gFirst = g.file;
  fill(g, 30);
  const gSegs = segs(dir, g);
  assert.ok(gSegs.length >= 3);
  assert.equal(gSegs[0], gFirst);
  assert.equal(verifyAuditChain(gSegs[0]).ok, true);
  const rootText = segs(dir, root).map((f) => fs.readFileSync(f, "utf8")).join("");
  assert.match(rootText, /"ev":"segment_rotated"/);
  assert.equal(verifyAuditChain(segs(dir, root)[0]).ok, true);
});

test("verifier: segment_end may not point outside the log directory, and loops are rejected", () => {
  const dir = tmp();
  const escape = path.join(dir, "x.jsonl");
  fs.writeFileSync(escape, chain([{ ev: "start" }, { ev: "segment_end", index: 0, next: "../outside.s1.jsonl" }]));
  assert.match(verifyAuditChain(escape).reason, /outside the log directory/);
  const abs = path.join(dir, "y.jsonl");
  fs.writeFileSync(abs, chain([{ ev: "start" }, { ev: "segment_end", index: 0, next: "/etc/passwd" }]));
  assert.match(verifyAuditChain(abs).reason, /outside the log directory/);
  const loop = path.join(dir, "loop.s1.jsonl");
  fs.writeFileSync(loop, chain([{ ev: "start" }, { ev: "segment_end", index: 0, next: "loop.s1.jsonl" }]));
  assert.match(verifyAuditChain(loop).reason, /loop/);
});

test("CLI: --verify follows segments and exits 2 on tampering", () => {
  const dir = tmp(), a = new Audit(dir, true, undefined, { maxBytes: 700, keep: 0 });
  fill(a, 40);
  const files = segs(dir, a);
  const ok = spawnSync(process.execPath, [entry, "--verify", files[0]], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.equal(JSON.parse(ok.stdout).segments, files.length);
  fs.writeFileSync(files[1], fs.readFileSync(files[1], "utf8").replace(/"tool":"t(\d+)"/, '"tool":"tX$1"'));
  assert.equal(spawnSync(process.execPath, [entry, "--verify", files[0]], { encoding: "utf8" }).status, 2);
});

test("policy: rotation defaults, overrides and validation", () => {
  const root = tmp();
  const base = loadPolicy({ roots: [root], configPath: null });
  assert.equal(base.audit.maxSegmentBytes, 64 << 20);
  assert.equal(base.audit.keepSegments, 0);
  const o = loadPolicy({ roots: [root], configPath: null, override: { audit: { maxSegmentBytes: 1000, keepSegments: 3 } } });
  assert.deepEqual([o.audit.maxSegmentBytes, o.audit.keepSegments], [1000, 3]);
  assert.throws(() => loadPolicy({ roots: [root], configPath: null, override: { audit: { maxSegmentBytes: -1 } } }), /invalid config/);
  assert.throws(() => loadPolicy({ roots: [root], configPath: null, override: { audit: { keepSegmentz: 1 } } }), /invalid config/);
  assert.equal(loadPolicy({ roots: [root], configPath: null, profile: "strict" }).audit.failClosed, true);
});
