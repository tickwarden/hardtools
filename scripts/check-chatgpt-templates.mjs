// CI: ChatGPT paket şablonlarını (chatgpt-plugin/*.tpl) örnek değerlerle derler ve doğrular.
// Ağ çağrısı yapmaz; gerçek paket serve job'unda render-chatgpt-plugin.mjs ile üretilir.
// Kontrol: her şablon geçerli JSON'a dönüşür, {{...}} yer tutucusu kalmaz, zorunlu alanlar doludur.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { render, listingValues, LISTING_ENV } from "./render-chatgpt-plugin.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
// Listeleme URL'leri sabit yazılmaz; CI'da GitHub secret'larından ortama geçirilir.
const env = {
  HARDTOOLS_CHATGPT_DEVELOPER: "tickwarden",
  HARDTOOLS_CHATGPT_CATEGORY: "Productivity",
  HARDTOOLS_CHATGPT_SUPPORT_URL: process.env.HARDTOOLS_CHATGPT_SUPPORT_URL,
  HARDTOOLS_CHATGPT_PRIVACY_URL: process.env.HARDTOOLS_CHATGPT_PRIVACY_URL,
  HARDTOOLS_CHATGPT_TERMS_URL: process.env.HARDTOOLS_CHATGPT_TERMS_URL,
  HARDTOOLS_CHATGPT_DEMO_URL: process.env.HARDTOOLS_CHATGPT_DEMO_URL,
};
const origin = "https://mcp.ornek.com";
const pkg = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"));
const values = {
  ...listingValues(env),
  PUBLIC_MCP_URL: `${origin}/mcp`,
  AUTHORIZATION_URL: `${origin}/authorize`,
  TOKEN_URL: `${origin}/token`,
  VERSION: pkg.version,
  WEBSITE_URL: "https://github.com/tickwarden/hardtools",
  CLIENT_MODE: "dcr",
};
if (Object.keys(LISTING_ENV).some(k => !(k in values))) throw new Error("listing alanları eksik");

const failures = [];
for (const tpl of ["plugin.json.tpl", "mcp.json.tpl"]) {
  const src = readFileSync(path.join(root, "chatgpt-plugin", tpl), "utf8");
  let out;
  try { out = render(src, values); } catch (e) { failures.push(`${tpl}: ${e.message}`); continue; }
  if (/\{\{[A-Z_]+\}\}/.test(out)) failures.push(`${tpl}: yer tutucu kaldı`);
  try { JSON.parse(out); } catch (e) { failures.push(`${tpl}: geçersiz JSON (${e.message})`); }
  console.log(`ok  ${tpl} (${out.length} bayt)`);
}
if (failures.length) { console.error(failures.join("\n")); process.exit(1); }
console.log(`ChatGPT şablonları derlendi (sürüm ${pkg.version}).`);
