// AI-generated (Claude, Anthropic), 2026-11-13. Requires human security review before production use.
// Çevrimdışı bağlantı kartı, tek kullanımlık daveti ve statik token'ı şifreli olarak iletir.
//
// Uzak (--http) kipi için minimal, durumsuz OAuth 2.1 yetkilendirme sunucusu.
//
// Neden var: claude.ai "özel bağlayıcı" penceresinde özel bir
// `Authorization` başlığı alanı yoktur. URL'yi anonim olarak yoklar ve ardından ya bir
// girişsiz sunucu ya da bir OAuth akışı bekler (RFC 9728 korumalı kaynak meta verisi, RFC 8414
// authorization-server metadata, RFC 7591 dynamic client registration, PKCE). A bare
// `401 {"error":"unauthorized"}` pencerenin "could not add connector" hatasıyla başarısız olmasına neden olur.
//
// Security model:
//   - HARDTOOLS_HTTP_TOKEN ana sırdır; yalnızca yetkili alıcıya açıklanır.
//   - Davet kodları ana sırdan türetilmiş, HMAC ile imzalanmış verilerdir.
//     Her kod tek kullanımlıktır (jti bellekte izlenir) ve 24 saat sonra sona erer.
//   - Visiting /invite/<code> pre-authorizes that browser session via a short-lived
//     oturum çerezi; onay sayfası token istemek yerine bu çerezi tüketir.
//   - Invite redemption and browser sessions are tracked per process.
import crypto from "node:crypto";
import { esc as uiEsc, page as uiPage, heading, PAGE_CSP } from "./ui.js";
import type http from "node:http";
import { equalSecret } from "./credentials.js";

/** GitHub token değişimi hata kodları için kullanıcıya gösterilen, kısa ve eyleme dönük açıklamalar. */
const GITHUB_EXCHANGE_HINTS: Record<string, string> = {
  bad_verification_code: "Yetkilendirme kodu tek kullanımlıktır ve kısa sürelidir; sayfayı yenilemek yerine girişi baştan başlat.",
  incorrect_client_credentials: "Sunucudaki Client Secret bu Client ID'ye ait değil ya da yanlış. OAuth App'ten yeni secret üret ve repo secret'ını güncelle.",
  incorrect_client_secret: "Sunucudaki Client Secret bu Client ID'ye ait değil ya da yanlış. OAuth App'ten yeni secret üret ve repo secret'ını güncelle.",
  redirect_uri_mismatch: "GitHub OAuth App'teki Callback URL, bu sunucunun /oauth/github/callback adresiyle aynı olmalı.",
  network: "GitHub'a ulaşılamadı. Birkaç saniye sonra girişi yeniden dene.",
};

const B64 = (b: Buffer | string) => Buffer.from(b).toString("base64url");
// RFC 7636 S256: challenge, ASCII doğrulayıcının SHA-256 değeridir; parola doğrulayıcı değildir.
const pkceS256 = (verifier: string) => crypto.createHash("sha256").update(verifier, "ascii").digest("base64url");

const ACCESS_TTL_S  = 60 * 60;           // 1 h
// Refresh token ömrü: uzun süre kullanılmazsa MCP bağlantısı düşer.
// HARDTOOLS_REFRESH_TTL_HOURS ile ayarlanabilir (varsayılan 30 gün).
const REFRESH_TTL_S = (() => {
  const v = Number(process.env.HARDTOOLS_REFRESH_TTL_HOURS);
  return Number.isFinite(v) && v >= 1 ? Math.min(Math.floor(v), 365) * 3600 : 30 * 24 * 3600;
})();
const CODE_TTL_S    = 60;
const CLIENT_TTL_S  = 7 * 24 * 60 * 60;
const INVITE_TTL_S  = 24 * 60 * 60;      // 24 h — invite link validity
const SESSION_TTL_S = 10 * 60;           // 10 dk — davet bağlantısını ziyaret ettikten sonra OAuth'u tamamlama süresi
const MAX_BODY      = 16_384;

/**
 * Redirect URIs a client may register: Claude's callbacks, ChatGPT's connector callbacks, and loopback
 * (native clients, MCP inspector). ChatGPT uses either the stable `connector_platform_oauth_redirect`
 * (yalnızca sunucu RFC 9207 `iss` döndürdüğünde — bu sunucu döndürmez — veya bağlantı başına
 * `connector/oauth/{callback_id}`; kimliği ChatGPT seçer, bu yüzden yalnızca karakter kümesi denetlenir.
 */
const CHATGPT_CALLBACK_ID = /^[A-Za-z0-9_-]{1,128}$/;
function redirectAllowed(uri: string, extra: Set<string>): boolean {
  if (extra.has(uri)) return true;
  let u: URL; try { u = new URL(uri); } catch { return false; }
  if (u.hash || u.username || u.password) return false;
  if (u.protocol === "https:" && (u.host === "claude.ai" || u.host === "claude.com") && u.pathname === "/api/mcp/auth_callback") return true;
  if (u.protocol === "https:" && u.host === "chatgpt.com" && u.search === "") {
    if (u.pathname === "/connector_platform_oauth_redirect") return true;
    const m = /^\/connector\/oauth\/([^/]+)$/.exec(u.pathname);
    if (m && CHATGPT_CALLBACK_ID.test(m[1])) return true;
  }
  if (u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]")) return true;
  return false;
}

export interface GithubIdp {
  clientId: string;
  /**
   * OAuth App istemci sırrı. Verilirse tarayıcı yönlendirmeli (authorization code) akış kullanılır.
   * Verilmezse GitHub **device flow** kullanılır: sır gerekmez, kullanıcı github.com/login/device
   * adresine tek kullanımlık kod girer. Sır hiçbir yerde saklanmak zorunda kalmaz.
   */
  clientSecret?: string;
  /** GitHub kullanıcı adları (küçük/büyük harf farkı yok). Boş liste: yalnız e-posta eşleşmesi. */
  allowedLogins: string[];
  /** true ise allowlist uygulanmaz: GitHub'ın doğruladığı her hesap kabul edilir. */
  allowAny?: boolean;
  /** Doğrulanmış birincil e-postalar; logins boşsa kullanılır. */
  allowedEmails: string[];
  /** Testler/self-host için uç nokta tabanları. Varsayılan: https://github.com ve https://api.github.com */
  webBase?: string;
  apiBase?: string;
}

interface GhPending {
  deviceCode: string;
  userCode: string;
  verifyUri: string;
  intervalS: number;
  exp: number;
  cid: string;
  ru: string;
  cc: string;
  st: string;
  nextPoll: number;
  /** Yerel hesap yolundan dönülecek /authorize adresi (giriş sonrası OAuth akışı devam etsin). */
  returnTo?: string;
}

export interface OAuthOptions {
  token: string;
  audit?: (entry: Record<string, unknown>) => void;
  extraRedirectUris?: string[];
  /** Verilirse /authorize, token formu yerine GitHub girişine yönlendirir. */
  github?: GithubIdp;
  /** Yeni bir izin (grant) verildiğinde çağrılır: grant -> GitHub login eşlemesi (ayarlar için). */
  onGrant?: (grant: string, login: string) => void;
  /** Yerel hesap oturumu (çerez) varsa kullanıcı adı: /authorize GitHub'a gitmeden tamamlanır. */
  localUser?: (req: http.IncomingMessage) => string | null;
  /** Çıkış yapılmış grant'lar reddedilir: bağlantı anında düşer. */
  grantRevoked?: (grant: string) => boolean;
  /**
   * RFC 8707 `resource` parametresi (veya token formundaki yapıştırılan anahtar) bir /lc
   * bağlayıcı adresini tanımlıyorsa sahip yerel kullanıcı adı. Bağlayıcı adresi OAuth
   * passcodu olarak kullanılır (Claude/ChatGPT "resource" gönderir; istemci göndermezse
   * kullanıcı anahtarı yapıştırabilir): GitHub/GitHub yok, doğrudan kod verilir.
   */
  localConnectorUser?: (key: string) => string | null;
}

/** Bağlayıcı anahtarı deseni: /lc/<key> ve /c/<key> (16–128 base64url). */
const CONNECTOR_KEY = /^[A-Za-z0-9_-]{16,128}$/;
/** Bir istemcinin girdiği URL/anahtardan geçerli /lc anahtarını sök; yoksa null. */
export function connectorKeyOf(value: string): string | null {
  const s = String(value ?? "").trim();
  if (!s) return null;
  try {
    const u = new URL(s);
    const m = /^\/lc\/([A-Za-z0-9_-]{16,128})(?:\/mcp)?$/.exec(u.pathname);
    return m && CONNECTOR_KEY.test(m[1]) ? m[1] : null;
  } catch {
    // Ham anahtar (URL değil): yapıştırılan geçici parola alanı.
    return CONNECTOR_KEY.test(s) ? s : null;
  }
}

export class OAuth {
  private key: Buffer;
  private usedCodes    = new Map<string, number>(); // jti -> exp (authorization code single-use)
  private usedInvites  = new Map<string, number>(); // jti -> exp (invite single-use)
  private sessions     = new Map<string, number>(); // sessionId -> exp (invite → consent bridge)
  private failures: number[] = [];
  private extra: Set<string>;
  private github?: GithubIdp;
  private ghPending = new Map<string, GhPending>(); // device-flow ticket -> bekleyen giriş
  // RFC 8628: bu sunucuya bağlanan MCP istemcileri için kendi cihaz akışımız.
  private devices = new Map<string, { uc: string; cid: string; exp: number; interval: number; approved: boolean; grant?: string; polls: number; lastPoll: number }>();

  constructor(private o: OAuthOptions) {
    // Existing v1 HMAC key schedule for a random per-run master key. Keeping it preserves signed grants on restart.
    this.key = crypto.createHash("sha256").update("hardtools-oauth-v1\0" + o.token).digest();
    this.extra = new Set(o.extraRedirectUris ?? []);
    this.github = o.github;
  }

  // ---- signed blobs ---------------------------------------------------------------------
  private sign(p: Record<string, unknown>): string {
    const body = B64(JSON.stringify(p));
    return `${body}.${B64(crypto.createHmac("sha256", this.key).update(body).digest())}`;
  }
  private verify(blob: unknown, type: string): Record<string, any> | null {
    if (typeof blob !== "string" || blob.length > 4096) return null;
    const [body, mac, extra] = blob.split(".");
    if (!body || !mac || extra !== undefined) return null;
    const want = B64(crypto.createHmac("sha256", this.key).update(body).digest());
    if (!equalSecret(mac, want)) return null;
    let p: any; try { p = JSON.parse(Buffer.from(body, "base64url").toString("utf8")); } catch { return null; }
    if (!p || p.t !== type || typeof p.exp !== "number" || p.exp < Date.now() / 1000) return null;
    return p;
  }
  private now() { return Math.floor(Date.now() / 1000); }

  /** `bearer` bu sunucu tarafından üretilmiş bir erişim token'ıysa true döner. */
  accessScope(bearer: string): string | null {
    const at = this.verify(bearer.startsWith("hta.") ? bearer.slice(4) : "", "at");
    if (!at) return null;
    // One grant, not one public client_id. Preserve state across refreshes without storing bearer tokens.
    return typeof at.grant === "string" ? `grant:${at.grant}` : `legacy:${crypto.createHmac("sha256", this.key).update("scope\0").update(bearer).digest("base64url")}`;
  }
  isAccessToken(bearer: string): boolean { return this.accessScope(bearer) !== null; }

  // ---- invite codes ---------------------------------------------------------------------

  /**
   * 24 saat geçerli tek kullanımlık bir davet kodu üretir.
   * Şifreli bağlantı kartının tek kullanımlık URL'sini döndürür.
   */
  mintInvite(origin: string): string {
    const jti = crypto.randomBytes(12).toString("base64url");
    const code = this.sign({ t: "inv", jti, exp: this.now() + INVITE_TTL_S });
    return `${origin}/invite/${encodeURIComponent(code)}`;
  }

  /**
   * Bir davet kodunu doğrular ve tüketir.
   * Başarıda kısa ömürlü bir oturum token'ı, başarısızlıkta null döndürür.
   */
  private redeemInvite(code: string): string | null {
    const p = this.verify(code, "inv");
    if (!p) return null;
    const nowS = this.now();
    // Purge expired entries
    for (const [k, e] of this.usedInvites) if (e < nowS) this.usedInvites.delete(k);
    if (this.usedInvites.has(p.jti)) return null; // already used
    this.usedInvites.set(p.jti, p.exp);
    // Mint a short-lived session id
    const sessionId = crypto.randomBytes(24).toString("base64url");
    this.sessions.set(sessionId, nowS + SESSION_TTL_S);
    this.o.audit?.({ ev: "invite_redeemed" });
    return sessionId;
  }

  /** Oturum çerezinin hâlâ geçerli olup olmadığını denetler (tüketmeden). */
  private hasValidSession(req: http.IncomingMessage): boolean {
    const sid = this.parseCookie(req, "ht_session");
    if (!sid) return false;
    const exp = this.sessions.get(sid);
    if (!exp || exp < this.now()) { this.sessions.delete(sid ?? ""); return false; }
    return true;
  }

  /** Yetkilendirme kodu verildikten sonra oturumu tüketir (geçersiz kılar). */
  private consumeSession(req: http.IncomingMessage): void {
    const sid = this.parseCookie(req, "ht_session");
    if (sid) this.sessions.delete(sid);
  }

  private parseCookie(req: http.IncomingMessage, name: string): string | null {
    const header = req.headers.cookie ?? "";
    for (const part of header.split(";")) {
      const [k, ...rest] = part.trim().split("=");
      if (k.trim() === name) return decodeURIComponent(rest.join("=").trim());
    }
    return null;
  }

  // ---- helpers --------------------------------------------------------------------------
  /** Genel origin. Host başlığı çağıran taraf tarafından HARDTOOLS_ALLOWED_HOSTS ile zaten doğrulandı. */
  origin(req: http.IncomingMessage): string {
    const fixed = (process.env.PUBLIC_BASE_URL ?? "").trim().replace(/[/]+$/, "");
    if (fixed) return fixed;
    const host = String(req.headers.host ?? "");
    const local = /^(127\.0\.0\.1|localhost|\[::1\])(:|$)/i.test(host);
    return `${local ? "http" : "https"}://${host}`;
  }
  resourceMetadataUrl(req: http.IncomingMessage) { return `${this.origin(req)}/.well-known/oauth-protected-resource`; }

  private json(res: http.ServerResponse, code: number, body: unknown, extra: Record<string, string> = {}) {
    res.writeHead(code, { "content-type": "application/json", "cache-control": "no-store", pragma: "no-cache", ...extra });
    res.end(JSON.stringify(body));
  }
  private oerr(res: http.ServerResponse, code: number, error: string, description: string) {
    this.json(res, code, { error, error_description: description });
  }
  private async readBody(req: http.IncomingMessage): Promise<Buffer | null> {
    const chunks: Buffer[] = []; let size = 0;
    for await (const c of req) { size += (c as Buffer).length; if (size > MAX_BODY) return null; chunks.push(c as Buffer); }
    return Buffer.concat(chunks);
  }
  private async readParams(req: http.IncomingMessage): Promise<Record<string, string> | null> {
    const raw = await this.readBody(req); if (!raw) return null;
    const ct = String(req.headers["content-type"] ?? "").toLowerCase();
    const out: Record<string, string> = {};
    if (ct.includes("application/json")) {
      let j: any; try { j = JSON.parse(raw.toString("utf8")); } catch { return null; }
      if (!j || typeof j !== "object" || Array.isArray(j)) return null;
      for (const [k, v] of Object.entries(j)) if (typeof v === "string") out[k] = v;
    } else {
      for (const [k, v] of new URLSearchParams(raw.toString("utf8"))) out[k] = v;
    }
    return out;
  }

  // ---- routing --------------------------------------------------------------------------
  /** İstek bir OAuth/keşif/davet rotasıysa ve tamamen işlendiyse true döndürür. */
  async handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<boolean> {
    const path = (req.url ?? "").split("?")[0];
    const method = req.method ?? "GET";
    const origin = this.origin(req);

    if (path === "/.well-known/oauth-protected-resource" || path === "/.well-known/oauth-protected-resource/mcp") {
      if (method !== "GET") { this.oerr(res, 405, "invalid_request", "GET only"); return true; }
      this.json(res, 200, { resource: `${origin}/mcp`, authorization_servers: [origin], bearer_methods_supported: ["header"] });
      return true;
    }
    // Claude, kaydedilen adresin TAM yolu için keşif yapar: /lc/<key> veya /c/<key> son ekli
    // belge ister ve `resource` alanının adresle BİREBİR eşleşmesini şart koşar. Kök belge
    // yalnız /mcp döndürdüğü için /lc adresi Claude'da "OAuth zorunlu" hatalarına düşerdi
    // (ChatGPT kök belgeyle yetinir — bu yüzden ChatGPT'de çalışıyordu).
    const prSuffix = /^\/\.well-known\/oauth-protected-resource\/(.+)$/.exec(path)?.[1];
    if (prSuffix) {
      if (method !== "GET") { this.oerr(res, 405, "invalid_request", "GET only"); return true; }
      // Sadece bilinen MCP adres son ekleri: mcp, lc/<anahtar>, c/<anahtar> (+ opsiyonel /mcp).
      if (!/^(?:mcp|lc\/[A-Za-z0-9_-]{16,128}|c\/[A-Za-z0-9_-]{16,128})(?:\/mcp)?$/.test(prSuffix)) {
        this.json(res, 404, { error: "not_found" }); return true;
      }
      this.json(res, 200, { resource: `${origin}/${prSuffix}`, authorization_servers: [origin], bearer_methods_supported: ["header"] });
      return true;
    }
    if (path === "/.well-known/oauth-authorization-server" || path === "/.well-known/oauth-authorization-server/mcp") {
      if (method !== "GET") { this.oerr(res, 405, "invalid_request", "GET only"); return true; }
      this.json(res, 200, {
        issuer: origin,
        authorization_endpoint: `${origin}/authorize`,
        token_endpoint: `${origin}/token`,
        registration_endpoint: `${origin}/register`,
        device_authorization_endpoint: `${origin}/device/authorize`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
      });
      return true;
    }
    if (path === "/register")           { await this.register(req, res); return true; }
    if (path === "/authorize")          { await this.authorize(req, res, origin); return true; }
    if (path === "/oauth/github/callback") { await this.githubCallback(req, res, origin); return true; }
    if (path === "/oauth/github/poll")     { await this.githubPoll(req, res, origin); return true; }
    if (path === "/device/authorize")   { await this.deviceAuthorize(req, res, origin); return true; }
    if (path === "/device")             { await this.devicePage(req, res, origin); return true; }
    if (path === "/token")              { await this.tokenEndpoint(req, res); return true; }
    if (path.startsWith("/invite/"))    { await this.handleInvite(req, res, path, origin); return true; }
    return false;
  }

  // ---- /invite/<code> -------------------------------------------------------------------
  private async handleInvite(req: http.IncomingMessage, res: http.ServerResponse, path: string, origin: string) {
    if (req.method !== "GET") { this.oerr(res, 405, "invalid_request", "GET only"); return; }
    const code = decodeURIComponent(path.slice("/invite/".length));
    const sessionId = this.redeemInvite(code);
    if (!sessionId) {
      this.page(res, 410, "Bu davet kullanılmış veya süresi dolmuş. Daveti az önce açtıysan aynı tarayıcı profilinde Claude’dan veya ChatGPT’den devam et. Aksi halde yayın sahibiyle iletişime geç.", null);
      return;
    }
    // Misafir tarayıcı oturumunu kur; Claude veya ChatGPT kendi /authorize isteğini başlatır.
    // Kullanıcının OAuth akışını tamamlaması hâlâ gerekir (bağlayıcı penceresi bunu yönetir).
    const cookieExp = new Date((this.now() + SESSION_TTL_S) * 1000).toUTCString();
    res.writeHead(200, {
      "set-cookie": `ht_session=${encodeURIComponent(sessionId)}; HttpOnly; SameSite=Lax; Path=/; Expires=${cookieExp}${origin.startsWith("https") ? "; Secure" : ""}`,
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "x-frame-options": "DENY",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
    });
    const ep = (origin + "/mcp").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/"/g, "&quot;");
    res.end(`<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><title>hardtools · Davet kabul edildi</title>
<style>body{font:16px/1.55 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#15332c}input{width:100%;box-sizing:border-box;padding:.65rem;font:inherit}</style>
<h1>Davet kabul edildi</h1><p>Başka dosya veya parola gerekmiyor. <strong>10 dakika içinde</strong> aynı tarayıcı profilinde Claude’u veya ChatGPT’yi aç. Bu daveti tekrar açma.</p>
<ol><li><strong>Settings → Connectors → Add custom connector</strong> yolunu aç.</li><li>Ad: <b>hardtools</b>. Aşağıdaki adresi URL alanına kopyala.</li><li>OAuth client ID ve secret boş kalsın. Bağlantıyı Claude’dan veya ChatGPT’den tamamla.</li></ol>
<label for="ep">MCP adresi</label><input id="ep" readonly value="${ep}"></html>`);
  }

  // ---- RFC 7591 dynamic client registration (stateless: client_id is a signed blob) ------
  private async register(req: http.IncomingMessage, res: http.ServerResponse) {
    if (req.method !== "POST") return this.oerr(res, 405, "invalid_request", "POST only");
    const p = await this.readJsonObject(req);
    if (!p) return this.oerr(res, 400, "invalid_client_metadata", "body must be a JSON object under 16 KB");
    const uris = p.redirect_uris;
    if (!Array.isArray(uris) || uris.length < 1 || uris.length > 10 || !uris.every(u => typeof u === "string" && u.length < 512))
      return this.oerr(res, 400, "invalid_redirect_uri", "redirect_uris 1-10 URI dizesi olmalı");
    const bad = (uris as string[]).find(u => !redirectAllowed(u, this.extra));
    if (bad) return this.oerr(res, 400, "invalid_redirect_uri", "redirect URI'ye izin verilmiyor (yalnızca Claude ve ChatGPT geri çağrıları ile loopback adresleri)");
    const iat = this.now();
    const client_id = this.sign({ t: "c", ru: uris, exp: iat + CLIENT_TTL_S });
    const name = typeof p.client_name === "string" ? p.client_name.slice(0, 100) : undefined;
    this.o.audit?.({ ev: "oauth_register", redirect_uris: uris, client_name: name });
    this.json(res, 201, {
      client_id, client_id_issued_at: iat, redirect_uris: uris, client_name: name,
      token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    });
  }
  private async readJsonObject(req: http.IncomingMessage): Promise<Record<string, any> | null> {
    const raw = await this.readBody(req); if (!raw) return null;
    try { const j = JSON.parse(raw.toString("utf8")); return j && typeof j === "object" && !Array.isArray(j) ? j : null; } catch { return null; }
  }

  // ---- üst akış GitHub kimliği (token yapıştırma formunu kaldırır) ---------------------------
  /** GitHub'a yönlendir; orijinal istek imzalı state içinde taşınır. */
  private redirectToGithub(res: http.ServerResponse, origin: string, q: Record<string, string>) {
    const state = this.sign({
      t: "idp", jti: crypto.randomBytes(12).toString("base64url"),
      cid: q.client_id, ru: q.redirect_uri, cc: q.code_challenge,
      st: typeof q.state === "string" ? q.state.slice(0, 512) : "",
      exp: this.now() + 600,
    });
    const u = new URL(`${this.ghWeb()}/login/oauth/authorize`);
    u.searchParams.set("client_id", this.github!.clientId);
    u.searchParams.set("redirect_uri", `${origin}/oauth/github/callback`);
    u.searchParams.set("scope", "read:user user:email");
    u.searchParams.set("state", state);
    u.searchParams.set("allow_signup", "false");
    this.o.audit?.({ ev: "oauth_authorize", via: "github_redirect" });
    res.writeHead(302, { location: u.toString(), "cache-control": "no-store", "referrer-policy": "no-referrer" });
    res.end();
  }

  private async ghJson(url: string, init: RequestInit): Promise<any | null> {
    try {
      const r = await fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
      return await r.json();
    } catch { return null; }
  }

  private ghWeb() { return (this.github?.webBase ?? "https://github.com").replace(/\/+$/, ""); }
  private ghApi() { return (this.github?.apiBase ?? "https://api.github.com").replace(/\/+$/, ""); }

  /** GitHub token'ından kimliği çöz ve izin listesiyle karşılaştır. */
  private async githubIdentity(ghToken: string): Promise<{ login: string; email: string; permitted: boolean }> {
    const headers = { authorization: `Bearer ${ghToken}`, accept: "application/vnd.github+json", "user-agent": "hardtools-oauth" };
    const user = await this.ghJson(`${this.ghApi()}/user`, { headers });
    const login = String(user?.login ?? "").toLowerCase();
    let email = String(user?.email ?? "").toLowerCase();
    if (!email) {
      const mails = await this.ghJson(`${this.ghApi()}/user/emails`, { headers });
      if (Array.isArray(mails)) {
        const primary = mails.find((m: any) => m?.primary && m?.verified) ?? mails.find((m: any) => m?.verified);
        if (primary && typeof primary.email === "string") email = primary.email.toLowerCase();
      }
    }
    const allowLogin = new Set((this.github?.allowedLogins ?? []).map(v => v.trim().toLowerCase()).filter(Boolean));
    const allowEmail = new Set((this.github?.allowedEmails ?? []).map(v => v.trim().toLowerCase()).filter(Boolean));
    // allowAny: allowlist yok sayılır, ama kimlik yine de GitHub'dan gelmiş olmalı (boş login kabul edilmez).
    const permitted = this.github?.allowAny
      ? Boolean(login)
      : (!!login && allowLogin.has(login)) || (!!email && allowEmail.has(email));
    return { login, email, permitted };
  }

  /** Orijinal /authorize isteğini yeniden kurar (yerel hesap girişinden sonra geri dönmek için). */
  private authorizeUrlOf(q: Record<string, string>): string {
    const keep = ["response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "scope", "resource", "state"];
    const u = new URLSearchParams();
    for (const k of keep) if (typeof q[k] === "string" && q[k]) u.set(k, q[k]);
    return `/authorize?${u.toString()}`;
  }

  /** Device flow: GitHub'dan tek kullanımlık kod al ve bekleme sayfasını göster. */
  private async startGithubDevice(res: http.ServerResponse, q: Record<string, string>) {
    const dc = await this.ghJson(`${this.ghWeb()}/login/device/code`, {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: this.github!.clientId, scope: "read:user user:email" }).toString(),
    });
    if (!dc || typeof dc.device_code !== "string" || typeof dc.user_code !== "string") {
      this.o.audit?.({ ev: "oauth_authorize", ok: false, via: "github_device", error: "device_code" });
      return this.infoPage(res, 502, "GitHub'dan giriş kodu alınamadı. Birkaç saniye sonra Claude'dan veya ChatGPT'den tekrar dene.", null);
    }
    const ticket = crypto.randomBytes(18).toString("base64url");
    const p: GhPending = {
      deviceCode: dc.device_code,
      userCode: String(dc.user_code),
      verifyUri: typeof dc.verification_uri === "string" ? dc.verification_uri : `${this.ghWeb()}/login/device`,
      intervalS: Math.max(5, Math.min(30, Number(dc.interval) || 5)),
      exp: this.now() + Math.max(60, Math.min(900, Number(dc.expires_in) || 900)),
      cid: q.client_id, ru: q.redirect_uri, cc: q.code_challenge,
      st: typeof q.state === "string" ? q.state.slice(0, 512) : "",
      nextPoll: 0,
      returnTo: this.authorizeUrlOf(q),
    };
    this.ghPending.set(ticket, p);
    for (const [k, v] of this.ghPending) if (v.exp < this.now() - 60 || this.ghPending.size > 64) this.ghPending.delete(k);
    this.o.audit?.({ ev: "oauth_authorize", via: "github_device_start" });
    return this.waitPage(res, 200, ticket, p, "");
  }

  /** Device flow bekleme sayfası: GitHub onayını yoklar, hazır olunca Claude'a veya ChatGPT'ye yönlendirir. */
  private async githubPoll(req: http.IncomingMessage, res: http.ServerResponse, origin: string) {
    if (!this.github) return this.infoPage(res, 404, "GitHub girişi bu sunucuda yapılandırılmamış.", null);
    if (req.method !== "GET") return this.infoPage(res, 405, "Yalnız GET.", null);
    const ticket = new URL(req.url ?? "/", origin).searchParams.get("t") ?? "";
    const p = this.ghPending.get(ticket);
    if (!p) return this.infoPage(res, 410, "Giriş oturumu bulunamadı (sunucu yeniden başlamış olabilir). Claude'dan veya ChatGPT'den bağlantıyı yeniden başlat.", null);
    if (p.exp < this.now()) { this.ghPending.delete(ticket); this.o.audit?.({ ev: "oauth_authorize", ok: false, via: "github_device", error: "expired" }); return this.infoPage(res, 410, "GitHub kodu süresi doldu. Bağlantıyı yeniden başlat.", null); }
    if (Date.now() < p.nextPoll) return this.waitPage(res, 200, ticket, p, "GitHub onayı bekleniyor…");
    p.nextPoll = Date.now() + p.intervalS * 1000;

    const tok = await this.ghJson(`${this.ghWeb()}/login/oauth/access_token`, {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: this.github.clientId, device_code: p.deviceCode, grant_type: "urn:ietf:params:oauth:grant-type:device_code" }).toString(),
    });
    const ghErr = typeof tok?.error === "string" ? tok.error : "";
    if (ghErr === "authorization_pending" || ghErr === "slow_down") {
      if (ghErr === "slow_down") p.intervalS = Math.min(30, p.intervalS + 5);
      return this.waitPage(res, 200, ticket, p, "GitHub onayı bekleniyor…");
    }
    if (!tok || typeof tok.access_token !== "string") {
      this.ghPending.delete(ticket);
      this.o.audit?.({ ev: "oauth_authorize", ok: false, via: "github_device", error: ghErr.slice(0, 40) || "token" });
      const denied = ghErr === "access_denied" || ghErr === "expired_token";
      return this.infoPage(res, denied ? 403 : 502, denied ? "GitHub girişi reddedildi ya da kodun süresi doldu. Bağlantıyı yeniden başlat." : "GitHub erişim anahtarı alınamadı. Tekrar dene.", null);
    }

    const who = await this.githubIdentity(tok.access_token);
    if (!who.permitted) {
      this.ghPending.delete(ticket);
      this.o.audit?.({ ev: "oauth_authorize", ok: false, via: "github_device", login: who.login.slice(0, 64), reason: "not_allowed" });
      return this.infoPage(res, 403, `Bu GitHub hesabına izin verilmiyor${who.login ? ` (${who.login.replace(/[<>"']/g, "")})` : ""}.`, null);
    }

    this.ghPending.delete(ticket);
    // GitHub onayı = kapı. Ek doğrulama adımı yok (bot kapısı kaldırıldı: kullanıcıyı kilitlemesin).
    return this.finishLogin(res, { cid: p.cid, ru: p.ru, cc: p.cc, st: p.st }, who.login, "github_device");
  }

  private html(resOut: http.ServerResponse, code: number, body: string, extra: Record<string, string> = {}) {
    resOut.writeHead(code, {
      "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
      "content-security-policy": PAGE_CSP,
      ...extra,
    });
    resOut.end(uiPage({ title: "hardtools", body }));
  }

  private infoPage(res: http.ServerResponse, code: number, message: string, _q: Record<string, string> | null) {
    const esc = (v: string) => v.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
    return this.html(res, code, `<p class="e">${esc(message)}</p>`);
  }

  private waitPage(resOut: http.ServerResponse, code: number, ticket: string, p: GhPending, note: string) {
    const esc = uiEsc;
    const next = `/oauth/github/poll?t=${encodeURIComponent(ticket)}`;
    const body = `${heading("GitHub ile giriş")}
<div class="card">
<p><strong>1.</strong> Şu adresi aç: <a href="${esc(p.verifyUri)}" target="_blank" rel="noreferrer">${esc(p.verifyUri)}</a></p>
<p><strong>2.</strong> Kodu gir: <code class="code">${esc(p.userCode)}</code></p>
<p><strong>3.</strong> Bu sayfa kendiliğinden devam eder; kapatma.</p>
${note ? `<p class="muted">${esc(note)}</p>` : ""}
</div>
<p class="muted">Devam etmiyorsa <a href="${esc(next)}">buraya dokun</a>.</p>
<div class="card">
<h2 class="flush-top">GitHub hesabın yok mu?</h2>
<p class="muted">Yerel hesapla girebilirsin; GitHub girişi çalışmadığında da bu yol açıktır.</p>
<p class="row"><a class="btn" href="/local?next=${encodeURIComponent(p.returnTo ?? "/")}">Yerel hesapla gir</a> <a class="btn ghost" href="/">Panel</a></p>
<p class="muted flush-bottom">Yerel hesapla girdikten sonra paneldeki kişisel bağlantı adresini (<code>/lc/…</code>) Claude'a veya ChatGPT'ye ekle.</p>
</div>
<meta http-equiv="refresh" content="5;url=${esc(next)}">`;
    return this.html(resOut, code, body, {});
  }

  // ---- insan doğrulaması (bot kapısı) -----------------------------------------------------
  // GitHub girişi tamamlandıktan sonra, yetki kodu üretilmeden önce basit bir insan kontrolü.
  // Durum imzalı token içinde taşınır: sunucu belleğine bağlı değildir, yeniden başlatma bozmaz.
  /** Giriş onaylandı: kodu üret, kullanıcıyı istemcinin redirect_uri'sine geri gönder. */
  private finishLogin(resOut: http.ServerResponse, ctx: { cid: string; ru: string; cc: string; st: string }, login: string, via: string) {
    const jti = crypto.randomBytes(12).toString("base64url");
    if (login) this.o.onGrant?.(jti, login);
    const code = this.sign({ t: "code", jti, cid: ctx.cid, ru: ctx.ru, cc: ctx.cc, exp: this.now() + CODE_TTL_S });
    this.o.audit?.({ ev: "oauth_authorize", ok: true, via, login: String(login ?? "").slice(0, 64) });
    const back = new URL(ctx.ru);
    back.searchParams.set("code", code);
    if (ctx.st) back.searchParams.set("state", ctx.st);
    resOut.writeHead(302, { location: back.toString(), "cache-control": "no-store", "referrer-policy": "no-referrer" });
    resOut.end();
  }

  /** GitHub dönüşü: kodu değiştir, hesabı allowlist ile karşılaştır, kendi kodumuzu üret. */
  private async githubCallback(req: http.IncomingMessage, res: http.ServerResponse, origin: string) {
    if (!this.github) return this.infoPage(res, 404, "GitHub girişi bu sunucuda yapılandırılmamış.", null);
    if (req.method !== "GET") return this.infoPage(res, 405, "Yalnız GET.", null);
    const q = Object.fromEntries(new URL(req.url ?? "/", origin).searchParams);
    const state = this.verify(q.state, "idp");
    if (!state) return this.infoPage(res, 400, "Giriş isteği geçersiz veya süresi dolmuş. Claude'dan veya ChatGPT'den bağlantıyı yeniden başlat.", null);
    if (typeof q.error === "string") { this.o.audit?.({ ev: "oauth_authorize", ok: false, via: "github", error: q.error.slice(0, 40) }); return this.infoPage(res, 400, "GitHub girişi reddedildi.", null); }
    if (typeof q.code !== "string" || !q.code) return this.infoPage(res, 400, "GitHub yetkilendirme kodu gelmedi.", null);

    if (!this.github.clientSecret) return this.infoPage(res, 400, "Bu sunucu GitHub device flow kullanıyor; /authorize üzerinden giriş yap.", null);
    const tok = await this.ghJson(`${this.ghWeb()}/login/oauth/access_token`, {
      method: "POST",
      headers: { accept: "application/json", "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ client_id: this.github.clientId, client_secret: this.github.clientSecret, code: q.code, redirect_uri: `${origin}/oauth/github/callback` }).toString(),
    });
    const ghToken = tok && typeof tok.access_token === "string" ? tok.access_token : "";
    if (!ghToken) {
      // GitHub'ın hata kodu gizli değildir (ör. bad_verification_code); yalnız kısa harf/alt çizgi biçimi alınır. Token ve secret asla yazılmaz.
      const code = !tok ? "network" : (typeof tok.error === "string" && /^[a-z_]{1,40}$/.test(tok.error) ? tok.error : "no_token");
      console.error(`[hardtools] GitHub token exchange failed: ${code}`);
      this.o.audit?.({ ev: "oauth_authorize", ok: false, via: "github", error: `token_exchange:${code}` });
      const hint = GITHUB_EXCHANGE_HINTS[code] ?? "GitHub beklenmeyen bir yanıt verdi. Girişi ChatGPT veya Claude'dan yeniden başlat.";
      return this.infoPage(res, 400, `GitHub erişim anahtarı alınamadı (${code}). ${hint}`, null);
    }

    const who = await this.githubIdentity(ghToken);
    if (!who.permitted) {
      this.o.audit?.({ ev: "oauth_authorize", ok: false, via: "github", login: who.login.slice(0, 64), reason: "not_allowed" });
      return this.infoPage(res, 403, `Bu GitHub hesabına izin verilmiyor${who.login ? ` (${who.login.replace(/[<>"']/g, "")})` : ""}.`, null);
    }
    const login = who.login;

    return this.finishLogin(res, { cid: String(state.cid), ru: String(state.ru), cc: String(state.cc), st: String(state.st ?? "") }, login, "github");
  }

  // ---- authorization endpoint -----------------------------------------------------------
  private async authorize(req: http.IncomingMessage, res: http.ServerResponse, origin: string) {
    let q: Record<string, string>;
    if (req.method === "GET") q = Object.fromEntries(new URL(req.url ?? "/", origin).searchParams);
    else if (req.method === "POST") { const b = await this.readParams(req); if (!b) return this.page(res, 400, "İstek çok büyük veya bozuk.", null); q = b; }
    else return this.oerr(res, 405, "invalid_request", "yalnızca GET veya POST");

    // Validate client + redirect_uri FIRST; on failure never redirect (open-redirect protection).
    const client = this.verify(q.client_id, "c");
    if (!client) return this.page(res, 400, "Bilinmeyen veya süresi dolmuş istemci. Bağlayıcıyı kaldırıp yeniden ekleyin.", null);
    if (!q.redirect_uri || !Array.isArray(client.ru) || !client.ru.includes(q.redirect_uri))
      return this.page(res, 400, "redirect_uri kayıtlı istemciyle eşleşmiyor.", null);
    const fromForm = req.method === "POST";
    const back = (params: Record<string, string>) => {
      const u = new URL(q.redirect_uri); for (const [k, v] of Object.entries(params)) u.searchParams.set(k, v);
      if (q.state) u.searchParams.set("state", q.state);
      const loc = u.toString();
      // Form POST'undan sonra 302 ile istemciye (başka origin) dönmek CSP form-action tarafından
      // engelleniyordu: tarayıcı "Sending form data to … violates form-action 'self'" diyor ve
      // gönderimi kesiyor. Bu yüzden devam sayfası (gezinme) döndürülür.
      // Yalnızca tarayıcı formu devam sayfasına ihtiyaç duyar (CSP form-action yönlendirmeyi keser).
      // Programatik istemciler (Accept: */*) 302 sözleşmesini korur.
      if (fromForm && /text\/html/i.test(String(req.headers.accept ?? ""))) return this.continueTo(res, loc);
      res.writeHead(302, { location: loc, "cache-control": "no-store" }); res.end();
    };
    if (q.response_type !== "code") return back({ error: "unsupported_response_type" });
    if (q.code_challenge_method !== "S256" || !/^[A-Za-z0-9_-]{43}$/.test(q.code_challenge ?? ""))
      return back({ error: "invalid_request", error_description: "S256 ile PKCE gerekli" });

    // RFC 8707 `resource` = kayıtlı /lc bağlayıcı adresi (Claude bunu gönderir; ChatGPT de
    // gönderirse aynı) VEYA token formuna yapıştırılan geçici parola: adresin sahibi yerel
    // kullanıcı doğrudan izin kodu alır — GitHub girişi veya HTTP token'ı gerekmez. Bu, /lc adresinin
    // iki istemcide de aynı hesaba bağlanmasını sağlar (OAuth + tek kullanımlık bağlantı
    // parolası akışı). Anahtarsız istemciler eski token formuyla devam eder.
    const lcKey = connectorKeyOf(String(q.resource ?? ""))
      ?? (req.method === "POST" && typeof q.access_token === "string" ? connectorKeyOf(q.access_token) : null);
    const lcUser = lcKey ? this.o.localConnectorUser?.(lcKey) ?? null : null;
    if (lcUser) {
      const jti = crypto.randomBytes(12).toString("base64url");
      this.o.onGrant?.(jti, lcUser);
      const code = this.sign({ t: "code", jti, cid: q.client_id, ru: q.redirect_uri, cc: q.code_challenge, exp: this.now() + CODE_TTL_S });
      this.o.audit?.({ ev: "oauth_authorize", ok: true, via: "connector_resource", login: lcUser.slice(0, 64) });
      return back({ code });
    }

    if (req.method === "GET") {
      // Geçerli davet oturumu var mı denetle — varsa token formunu atla
      if (this.hasValidSession(req)) {
        // Auto-authorize: issue the code immediately
        this.consumeSession(req);
        const jti = crypto.randomBytes(12).toString("base64url");
        const code = this.sign({ t: "code", jti, cid: q.client_id, ru: q.redirect_uri, cc: q.code_challenge, exp: this.now() + CODE_TTL_S });
        this.o.audit?.({ ev: "oauth_authorize", ok: true, via: "invite_session" });
        return back({ code });
      }
      // Yerel hesapla giriş yapılmışsa GitHub'a gönderilmez: izin kodu doğrudan üretilir.
      // (GitHub hesabı olmayan kullanıcı ve GitHub girişi bozukken kullanılan yol.)
      const localUser = this.o.localUser?.(req) ?? null;
      if (localUser) {
        const jti = crypto.randomBytes(12).toString("base64url");
        this.o.onGrant?.(jti, localUser);
        const code = this.sign({ t: "code", jti, cid: q.client_id, ru: q.redirect_uri, cc: q.code_challenge, exp: this.now() + CODE_TTL_S });
        this.o.audit?.({ ev: "oauth_authorize", ok: true, via: "local_account", login: localUser.slice(0, 64) });
        return back({ code });
      }
      if (this.github) {
        if (this.github.clientSecret) return this.redirectToGithub(res, origin, q);
        return this.startGithubDevice(res, q);
      }
      return this.page(res, 200, "", q);
    }

    // POST: web istemcisinin geçerli davet oturumu yoksa doğrudan token girişi.
    const now = Date.now(); this.failures = this.failures.filter(t => now - t < 60_000);
    if (this.failures.length >= 10) return this.page(res, 429, "Çok fazla başarısız deneme. Bir dakika bekleyin.", q);
    if (typeof q.access_token !== "string" || !equalSecret(q.access_token.trim(), this.o.token)) {
      this.failures.push(now); this.o.audit?.({ ev: "oauth_authorize", ok: false });
      const ciphertext = typeof q.access_token === "string" && /^(?:YWdlLWVuY3J5|-----BEGIN AGE ENCRYPTED FILE-----)/.test(q.access_token.trim());
      return this.page(res, 401, ciphertext ? "Bu şifreli bağlantı metni, access token değil. Genel BAGLAN.html dosyasında eski paketi açıp yalın token’ı kopyala." : "Wrong access token.", q);
    }
    const jti = crypto.randomBytes(12).toString("base64url");
    const code = this.sign({ t: "code", jti, cid: q.client_id, ru: q.redirect_uri, cc: q.code_challenge, exp: this.now() + CODE_TTL_S });
    this.o.audit?.({ ev: "oauth_authorize", ok: true, via: "direct_token" });
    back({ code });
  }

  /** Form gönderiminden sonra istemciye geçiş: CSP form-action yönlendirmeyi kesmesin diye
   *  gezinmeyle (meta refresh + JS + bağlantı) devam edilir. */
  private continueTo(res: http.ServerResponse, to: string) {
    const body = `${heading("Bağlantı tamamlanıyor")}
<p class="muted">İstemciye dönülüyor; bu pencere kendiliğinden devam eder.</p>
<div class="card"><p><a class="btn" href="${uiEsc(to)}" data-once>Devam et</a></p>
<p class="muted flush-bottom"><code>${uiEsc(to)}</code></p></div>
<meta http-equiv="refresh" content="0;url=${uiEsc(to)}">`;
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store",
      "x-frame-options": "DENY", "referrer-policy": "same-origin", "content-security-policy": PAGE_CSP });
    res.end(uiPage({ title: "Bağlantı tamamlanıyor", subtitle: "oauth", referrer: "same-origin", body,
      script: `try{location.replace(${JSON.stringify(to)});}catch(e){}` }));
  }

  private page(res: http.ServerResponse, code: number, error: string, q: Record<string, string> | null) {
    const esc = (s: string) => s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
    const keep = ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope", "resource"];
    const hidden = q ? keep.filter(k => typeof q[k] === "string").map(k => `<input type="hidden" name="${k}" value="${esc(q[k])}">`).join("") : "";
    const form = q ? `<p>Erişim token'ını (<code>Bearer</code> öneki olmadan) ya da <strong>/lc bağlayıcı adresini veya anahtarını</strong> yapıştırabilirsiniz — bağlayıcı anahtarı da bu ekranda geçerli bir paroladır. Şifreli metin (age), davet URL'si veya özel anahtar yapıştırmayın.</p>
<p>Token nereden gelir: <code>fly secrets</code> ile yapılan bir dağıtımda sunucunun <code>HARDTOOLS_HTTP_TOKEN</code> sırrında saklanır (örneğin dağıtımı yapan makinedeki <code>deploy/fly/.env.local</code>). GitHub Actions yayını ise bu çalıştırmanın hardtools-connect ZIP'indeki <strong>BAGLAN.html</strong> dosyasında gösterir.</p>
<form method="post" action="/authorize" autocomplete="off">${hidden}<input type="password" name="access_token" autocomplete="off" autofocus required placeholder="access token veya /lc anahtarı"><button type="submit">Authorize</button></form>` : "";
    res.writeHead(code, {
      "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY",
      "referrer-policy": "same-origin",
      "content-security-policy": PAGE_CSP,
    });
    res.end(uiPage({ title: "hardtools · giriş", subtitle: "OAuth", referrer: "same-origin", body: `${heading("Bağlantı izni")}${error ? `<p class="e">${esc(error)}</p>` : ""}${form}` }));
  }

  // ---- RFC 8628 cihaz yetkilendirme -----------------------------------------------------------
  /** POST /device/authorize — istemci (MCP) kendi cihaz kodunu alır, kullanıcı koduyla onaylatır. */
  private async deviceAuthorize(req: http.IncomingMessage, res: http.ServerResponse, origin: string) {
    if (req.method !== "POST") return this.oerr(res, 405, "invalid_request", "POST only");
    const p = await this.readParams(req);
    if (!p) return this.oerr(res, 400, "invalid_request", "bozuk veya çok büyük gövde");
    const cid = String(p.client_id ?? "device-client").slice(0, 200);
    const alphabet = "BCDFGHJKLMNPQRSTVWXZ";
    const pick = (n: number) => Array.from(crypto.randomBytes(n)).map(b => alphabet[b % alphabet.length]).join("");
    const userCode = `${pick(4)}-${pick(4)}`;
    const deviceCode = crypto.randomBytes(32).toString("base64url");
    const nowS = this.now();
    for (const [k, d] of this.devices) if (d.exp < nowS) this.devices.delete(k);
    if (this.devices.size >= 200) return this.oerr(res, 429, "slow_down", "too many pending device codes");
    this.devices.set(deviceCode, { uc: userCode, cid, exp: nowS + 600, interval: 5, approved: false, polls: 0, lastPoll: 0 });
    this.o.audit?.({ ev: "oauth_device_authorize", client: cid.slice(0, 40) });
    return this.json(res, 200, {
      device_code: deviceCode, user_code: userCode, verification_uri: `${origin}/device`,
      verification_uri_complete: `${origin}/device?user_code=${encodeURIComponent(userCode)}`,
      expires_in: 600, interval: 5,
    });
  }

  /** GET/POST /device — kullanıcı kodu onay sayfası (webview'de de çalışır: düz form). */
  private async devicePage(req: http.IncomingMessage, res: http.ServerResponse, origin: string) {
    const url = new URL(req.url ?? "/device", origin);
    const prefill = String(url.searchParams.get("user_code") ?? "");
    const escH = (v: string) => v.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));
    let msg = "", cls = "";
    if (req.method === "POST") {
      const p = await this.readParams(req);
      if (!p) return this.oerr(res, 400, "invalid_request", "bozuk gövde");
      const code = String(p.user_code ?? "").trim().toUpperCase();
      const entry = [...this.devices.entries()].find(([, d]) => d.uc === code && d.exp >= this.now());
      if (!entry) { msg = "Kod geçersiz ya da süresi doldu."; cls = "e"; }
      else if (typeof p.access_token !== "string" || !equalSecret(p.access_token.trim(), this.o.token)) {
        msg = "Erişim anahtarı yanlış."; cls = "e";
        this.o.audit?.({ ev: "oauth_device_approve", ok: false });
      } else {
        const d = entry[1];
        if (d.approved) { msg = "Bu kod zaten onaylandı."; cls = "e"; }
        else {
          d.approved = true; d.grant = crypto.randomBytes(12).toString("base64url");
          this.o.onGrant?.(d.grant, "device");
          this.o.audit?.({ ev: "oauth_device_approve", ok: true, code: code.slice(0, 9) });
          msg = `Onaylandı. İstemci birkaç saniye içinde bağlanacak (${d.cid.slice(0, 30)}). Bu sekmeyi kapatabilirsin.`;
          cls = "ok";
        }
      }
    }
    const body = `${heading("Cihaz onayı", "İstemcinin ekranında gördüğün kodu gir, erişim anahtarını yaz. Kod 10 dakika geçerlidir.")}
${msg ? `<p class="${cls}">${escH(msg)}</p>` : ""}
<div class="card"><form method="post" action="/device" autocomplete="off">
<label for="user_code">Kullanıcı kodu</label>
<input id="user_code" name="user_code" value="${escH(prefill)}" placeholder="XXXX-XXXX" required autocomplete="off" autocapitalize="characters">
<label for="access_token">Erişim anahtarı</label>
<input id="access_token" name="access_token" type="password" required autocomplete="off" placeholder="Bearer olmadan">
<p class="row mt"><button class="primary" type="submit" data-once>Onayla</button></p>
</form></div>
<div class="card">
<h2 class="flush-top">GitHub hesabın yok mu?</h2>
<p class="muted">Yerel hesapla girebilirsin; GitHub girişi çalışmadığında da bu yol açıktır.</p>
<p class="row"><a class="btn" href="/local">Yerel hesapla gir</a> <a class="btn ghost" href="/">Panel</a></p>
<p class="muted flush-bottom">Yerel hesapla girdikten sonra paneldeki kişisel bağlantı adresini (<code>/lc/…</code>) Claude'a veya ChatGPT'ye ekle.</p>
</div>`;
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", "referrer-policy": "same-origin", "content-security-policy": PAGE_CSP });
    res.end(uiPage({ title: "hardtools · cihaz onayı", subtitle: "OAuth device", referrer: "same-origin", body }));
  }

  // ---- token uç noktası ---------------------------------------------------------------------
  private async tokenEndpoint(req: http.IncomingMessage, res: http.ServerResponse) {
    if (req.method !== "POST") return this.oerr(res, 405, "invalid_request", "POST only");
    const p = await this.readParams(req);
    if (!p) return this.oerr(res, 400, "invalid_request", "bozuk veya çok büyük gövde");
    const mint = (cid: string, grant: string) => {
      const iat = this.now();
      return {
        access_token: "hta." + this.sign({ t: "at", cid, grant, exp: iat + ACCESS_TTL_S }), token_type: "Bearer", expires_in: ACCESS_TTL_S,
        refresh_token: this.sign({ t: "rt", cid, grant, exp: iat + REFRESH_TTL_S }),
      };
    };
    if (p.grant_type === "authorization_code") {
      const c = this.verify(p.code, "code");
      if (!c) return this.oerr(res, 400, "invalid_grant", "geçersiz veya süresi dolmuş kod");
      if (this.o.grantRevoked?.(String(c.jti))) return this.oerr(res, 400, "invalid_grant", "yetki iptal edildi (oturum kapatıldı)");
      if (c.cid !== p.client_id || c.ru !== p.redirect_uri) return this.oerr(res, 400, "invalid_grant", "client_id veya redirect_uri uyuşmuyor");
      const v = p.code_verifier ?? "";
      if (!/^[A-Za-z0-9._~-]{43,128}$/.test(v) || !equalSecret(pkceS256(v), String(c.cc))) return this.oerr(res, 400, "invalid_grant", "PKCE doğrulaması başarısız");
      const nowS = this.now(); for (const [k, e] of this.usedCodes) if (e < nowS) this.usedCodes.delete(k);
      if (this.usedCodes.has(c.jti)) return this.oerr(res, 400, "invalid_grant", "kod zaten kullanıldı");
      this.usedCodes.set(c.jti, c.exp);
      this.o.audit?.({ ev: "oauth_token", grant: "authorization_code" });
      return this.json(res, 200, mint(c.cid, c.jti));
    }
    if (p.grant_type === "urn:ietf:params:oauth:grant-type:device_code") {
      const nowS = this.now();
      for (const [k, d] of this.devices) if (d.exp < nowS) this.devices.delete(k);
      const d = this.devices.get(String(p.device_code ?? ""));
      if (!d) return this.oerr(res, 400, "expired_token", "bilinmeyen veya süresi dolmuş cihaz kodu");
      if (p.client_id && p.client_id !== d.cid) return this.oerr(res, 400, "invalid_grant", "client_id uyuşmuyor");
      if (!d.approved) {
        // RFC 8628 §3.5: çok sık yoklama slow_down ile yavaşlatılır.
        if (nowS - d.lastPoll < d.interval) { d.lastPoll = nowS; return this.oerr(res, 400, "slow_down", "polling too fast"); }
        d.lastPoll = nowS; d.polls++;
        return this.oerr(res, 400, "authorization_pending", "kullanıcı cihazı henüz onaylamadı");
      }
      this.devices.delete(String(p.device_code));           // tek kullanımlık
      const grant = d.grant ?? crypto.randomBytes(12).toString("base64url");
      this.o.audit?.({ ev: "oauth_token", grant: "device_code", user: String(d.grant ?? "-").slice(0, 8) });
      return this.json(res, 200, mint(d.cid, grant));
    }
    if (p.grant_type === "refresh_token") {
      const r = this.verify(p.refresh_token, "rt");
      if (!r || (p.client_id && p.client_id !== r.cid)) return this.oerr(res, 400, "invalid_grant", "geçersiz veya süresi dolmuş yenileme token'ı");
      if (this.o.grantRevoked?.(String(r.grant))) return this.oerr(res, 400, "invalid_grant", "yetki iptal edildi (oturum kapatıldı)");
      this.o.audit?.({ ev: "oauth_token", grant: "refresh_token" });
      return this.json(res, 200, mint(r.cid, r.grant ?? crypto.randomUUID()));
    }
    this.oerr(res, 400, "unsupported_grant_type", "yalnızca authorization_code veya refresh_token");
  }
}
