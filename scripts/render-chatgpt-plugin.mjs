// AI-generated (Claude, Anthropic), 2026-12-20. Requires human review before production use. See CREDITS.md.
// ChatGPT plugin paketini şablonlardan üretir. Adresler canlı sunucunun
// /.well-known/oauth-authorization-server keşif belgesinden alınır; listeleme bilgileri ortam değişkenlerinden.
//   HARDTOOLS_PUBLIC_URL=https://mcp.ornek.com node scripts/render-chatgpt-plugin.mjs [çıktı-klasörü]
// Eksik bir değer varsa paket üretilmez; yer tutucu bırakılmaz.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const templateDir = path.join(root, "chatgpt-plugin");

/** Ortam değişkeni → şablon alanı. Bu bilgiler sunucudan okunamaz; sahibi girer. */
export const LISTING_ENV = {
  DEVELOPER_NAME: "HARDTOOLS_CHATGPT_DEVELOPER",
  CATEGORY: "HARDTOOLS_CHATGPT_CATEGORY",
  SUPPORT_URL: "HARDTOOLS_CHATGPT_SUPPORT_URL",
  PRIVACY_POLICY_URL: "HARDTOOLS_CHATGPT_PRIVACY_URL",
  TERMS_URL: "HARDTOOLS_CHATGPT_TERMS_URL",
  DEMO_VIDEO_URL: "HARDTOOLS_CHATGPT_DEMO_URL",
};
const HTTPS_FIELDS = ["SUPPORT_URL", "PRIVACY_POLICY_URL", "TERMS_URL", "DEMO_VIDEO_URL"];

/** Yalnızca kalıcı HTTPS kökünü kabul eder; geçici tünel adreslerini yalnızca HARDTOOLS_ALLOW_TUNNEL=1 iken kabul eder. */
export function parsePublicOrigin(raw) {
  let u;
  try { u = new URL(String(raw ?? "").trim()); } catch { throw new Error("HARDTOOLS_PUBLIC_URL geçerli bir URL değil"); }
  if (u.protocol !== "https:") throw new Error("HARDTOOLS_PUBLIC_URL https olmalı");
  if (u.search || u.hash || u.username || u.password) throw new Error("HARDTOOLS_PUBLIC_URL yalnızca kök adres olmalı (sorgu, parça veya kimlik bilgisi yok)");
  if (u.pathname !== "/") throw new Error("HARDTOOLS_PUBLIC_URL yol içermemeli; örnek: https://mcp.ornek.com");
  if (u.hostname.endsWith(".trycloudflare.com") && process.env.HARDTOOLS_ALLOW_TUNNEL !== "1") throw new Error("Geçici tünel adresi kullanılamaz; kalıcı bir alan adı verin (yalnızca serve job'u HARDTOOLS_ALLOW_TUNNEL=1 ile kabul eder)");
  return u.origin;
}

/** Keşif belgesinden uç noktaları alır; uç noktalar aynı kökte olmalı. */
export async function discover(origin, fetchImpl = fetch) {
  const res = await fetchImpl(`${origin}/.well-known/oauth-authorization-server`, { redirect: "error" });
  if (!res.ok) throw new Error(`OAuth keşfi başarısız: HTTP ${res.status}`);
  const meta = await res.json();
  for (const key of ["authorization_endpoint", "token_endpoint"]) {
    if (typeof meta[key] !== "string" || new URL(meta[key]).origin !== origin) {
      throw new Error(`${key} keşif belgesinde yok ya da beklenen kökle eşleşmiyor`);
    }
  }
  return {
    PUBLIC_MCP_URL: `${origin}/mcp`,
    AUTHORIZATION_URL: meta.authorization_endpoint,
    TOKEN_URL: meta.token_endpoint,
  };
}

/** {{KEY}} alanlarını değerlerle doldurur; JSON dizgisi içine güvenle yazar, eksik alanda hata verir. */
export function render(template, values) {
  const missing = new Set();
  const out = template.replace(/\{\{([A-Z_]+)\}\}/g, (_, key) => {
    if (!(key in values) || values[key] === undefined || values[key] === "") { missing.add(key); return ""; }
    return JSON.stringify(String(values[key])).slice(1, -1);
  });
  if (missing.size) throw new Error(`şablonda değeri olmayan alanlar: ${[...missing].join(", ")}`);
  return out;
}

export function listingValues(env) {
  const values = {}; const missing = [];
  for (const [key, envName] of Object.entries(LISTING_ENV)) {
    const v = (env[envName] ?? "").trim();
    if (!v) missing.push(envName); else values[key] = v;
  }
  if (missing.length) throw new Error(`eksik ortam değişkenleri: ${missing.join(", ")}`);
  for (const key of HTTPS_FIELDS) {
    if (!/^https:\/\/[^\s]+$/.test(values[key])) throw new Error(`${LISTING_ENV[key]} https:// ile başlamalı`);
  }
  return values;
}

async function main() {
  const origin = parsePublicOrigin(process.env.HARDTOOLS_PUBLIC_URL);
  const listing = listingValues(process.env);
  const endpoints = await discover(origin);
  const version = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")).version;
  const values = {
    ...listing, ...endpoints, VERSION: version,
    WEBSITE_URL: "https://github.com/tickwarden/hardtools",
    CLIENT_MODE: (process.env.HARDTOOLS_CHATGPT_CLIENT_MODE ?? "dcr").trim(),
  };
  const outDir = path.resolve(process.argv[2] ?? path.join(root, "build", "chatgpt-plugin"));
  mkdirSync(outDir, { recursive: true });
  for (const [tpl, out] of [["plugin.json.tpl", "plugin.json"], ["mcp.json.tpl", "mcp.json"]]) {
    const rendered = render(readFileSync(path.join(templateDir, tpl), "utf8"), values);
    JSON.parse(rendered); // çıktı geçerli JSON olmalı
    writeFileSync(path.join(outDir, out), rendered + "\n");
  }
  console.log(`ChatGPT paketi üretildi: ${outDir} (sunucu: ${origin})`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(e => { console.error(`[render-chatgpt-plugin] ${e.message}`); process.exit(1); });
}
