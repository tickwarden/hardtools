// Çalışma alanının dışındaki bir dosyayı (yükleme dizini, Claude'un kendi ana dizini) kopyala
// kum havuzuna. Yalnızca açık bir kaynak dizin listesi okunabilir; yalnızca normal
// dosyalar kopyalanır ve hedef yine normal kök sınırlandırmasından geçer.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Policy } from "./config.js";
import { isInside, PolicyError, resolveSafe } from "./guard.js";

/** İstemcinin konteynerinde bulunan (uzak bir ana makinede değil) yükleme/ana dizinleri. */
export const DEFAULT_SOURCES = ["/home/claude", "/mnt/user-data/uploads", "/mnt/user-data", "/data/uploads"];
const MAX_TRANSFER = 64 << 20;

export function transferSources(): string[] {
  const raw = (process.env.HARDTOOLS_TRANSFER_SOURCES ?? "").trim();
  const list = raw ? raw.split(/[,:]/).map(s => s.trim()).filter(Boolean) : DEFAULT_SOURCES;
  const seen = new Set<string>();
  for (const p of list) { try { seen.add(fs.realpathSync(p)); } catch { seen.add(path.resolve(p)); } }
  return [...seen];
}

export interface TransferArgs {
  action?: "copy" | "sources";
  source_path?: string; dest_path?: string; overwrite?: boolean; max_bytes?: number;
}

function realpathOrNull(p: string): string | null {
  try { return fs.realpathSync(p); } catch { return null; }
}

export function htTransferFile(policy: Policy, a: TransferArgs): string {
  const sources = transferSources();
  if ((a.action ?? "copy") === "sources") {
    return JSON.stringify({
      sources: sources.map(dir => ({ dir, exists: fs.existsSync(dir) })),
      hint: "Daha fazlasını eklemek için HARDTOOLS_TRANSFER_SOURCES (virgülle ayrılmış) ayarla. Uzak bir ana makinede yalnızca o ana makinede var olan yollar okunabilir.",
    }, null, 2);
  }
  if (!a.source_path || !a.dest_path) throw new PolicyError("bad_input", "source_path and dest_path are required");
  if (!path.isAbsolute(a.source_path)) throw new PolicyError("bad_input", "source_path mutlak olmalı ve yapılandırılmış bir kaynak dizininin içinde olmalı");

  const source = realpathOrNull(a.source_path);
  if (!source) throw new PolicyError("not_found", `kaynak bu ana makinede yok: ${a.source_path}`);
  const owner = sources.find(dir => isInside(dir, source));
  if (!owner) throw new PolicyError("source_denied", `source is outside the transfer sources (${sources.join(", ")})`);

  let st: fs.Stats;
  try { st = fs.statSync(source); } catch { throw new PolicyError("not_found", "kaynak okunamıyor"); }
  if (!st.isFile()) throw new PolicyError("not_a_file", "yalnızca normal dosyalar aktarılabilir");
  const limit = Math.min(MAX_TRANSFER, Math.max(1, a.max_bytes ?? MAX_TRANSFER));
  if (st.size > limit) throw new PolicyError("too_large", `source is ${st.size} bytes; limit is ${limit}`);

  const dest = resolveSafe(policy, a.dest_path, "write");
  if (dest.exists && !a.overwrite) throw new PolicyError("exists", `destination exists: ${a.dest_path} (pass overwrite=true to replace it)`);

  const data = fs.readFileSync(source, { flag: "r" });
  if (data.length > limit) throw new PolicyError("too_large", `source grew past the limit while reading (${data.length} bytes)`);
  const sha256 = crypto.createHash("sha256").update(data).digest("hex");

  fs.mkdirSync(path.dirname(dest.abs), { recursive: true });
  const tmp = `${dest.abs}.ht-transfer-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, data, { mode: 0o600, flag: "wx" });
    if (dest.exists) fs.renameSync(tmp, dest.abs); // explicit overwrite is an atomic replacement
    else {
      fs.linkSync(tmp, dest.abs); // atomic no-clobber: a concurrent creator must never be overwritten
      fs.unlinkSync(tmp);
    }
  } finally {
    try { fs.unlinkSync(tmp); } catch (e: any) { if (e.code !== "ENOENT") throw e; }
  }

  return JSON.stringify({
    action: "copy", from: source, into: dest.abs, source_dir: owner,
    bytes: data.length, sha256, created: !dest.exists,
    external: !isInside(policy.roots[0], source),
  }, null, 2);
}
