#!/usr/bin/env node
// AI-generated (Claude, Anthropic), 2026-11-12. Requires human security review before production use.
import "./schema-runtime.js";
import { pipeline } from "node:stream/promises";
import { equalSecret } from "./credentials.js";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { basename as pathBase, dirname as pathDir } from "node:path";
import http from "node:http";
import {
  createMcpHandler,
  isJsonContentType,
  isLegacyRequest,
  WebStandardStreamableHTTPServerTransport,
} from "@modelcontextprotocol/server";
import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { Audit, verifyAuditChain } from "./audit.js";
import { assertKnownTools, narrowAllowCommands, narrowAllowDomains } from "./custom-profile.js";
import { runPolicyCli } from "./policy-cli.js";
import { PolicyAdmin } from "./panel-policy.js";
import { defaultConfigPath, envFlag, loadPolicy, type Policy, type ProfileName } from "./config.js";
import { enforceTerminal } from "./terminal-enforce.js";
import { OAuth, type GithubIdp } from "./oauth.js";
import { createServer, createWorkspace, type ServerOptions } from "./server.js";
import { UserInputs } from "./user-input.js";
import { Shares } from "./share.js";
import { Variables } from "./variables.js";
import { page as uiPage, esc, PAGE_CSP } from "./ui.js";
import { UndoJournal } from "./undo.js";
import { StateFile } from "./persist.js";
import { adoptInto, htWorkspace, measure, scanWorkspaces, writeMarker } from "./workspaces.js";
import { LocalAccounts } from "./localauth.js";
import { localUserCli } from "./local-cli.js";
import { ALL_TOOLS, SettingsUI, UserSettingsStore } from "./settings.js";
import { VERSION } from "./version.js";
import { probeWorkspaceHttps, probeWorkspaceShell } from "./workspace-shell.js";

function arg(name: string): string | undefined {
  const i = process.argv.indexOf(name); if (i === -1) return undefined;
  const v = process.argv[i + 1]; return v && !v.startsWith("--") ? v : "true";
}

async function main() {
  if (arg("--version")) { console.log(VERSION); return; }
  // Operatör politika düzenleyicisi (yalnızca terminal, asla bir MCP aracı değil). Bozuk bir yapılandırmayı onarabilmesi için loadPolicy'den önce çalışır.
  const pi = process.argv.indexOf("--policy");
  if (pi !== -1) process.exit(runPolicyCli(process.argv.slice(pi + 1), { configPath: defaultConfigPath(), knownTools: ALL_TOOLS }));
  if (arg("--verify")) { const r = verifyAuditChain(arg("--verify")!, arg("--expect-head")); console.log(JSON.stringify(r)); process.exit(r.ok ? 0 : 2); }

  const profile = arg("--profile") as ProfileName | undefined;
  const httpMode = process.argv.includes("--http");
  let policy: Policy = loadPolicy({ profile });
  assertKnownTools(policy, ALL_TOOLS);   // fail fast: a typo'd custom.tools name would leave that tool unrestricted
  // Operatör: yerel hesap yönetimi (sunucu başlatmadan, flyctl ssh üzerinden).
  if (process.argv.includes("--local-user")) {
    const i = process.argv.indexOf("--local-user");
    const stateDir = process.env.HARDTOOLS_STATE_DIR?.trim() || (policy.audit.dir ? path.join(policy.audit.dir, "state") : undefined);
    process.exit(await localUserCli(process.argv.slice(i + 1), { stateDir }));
  }
  if (httpMode) {
    if (!envFlag("HARDTOOLS_HTTP_ALLOW_LOCAL_TOOLS")) {
      policy = { ...policy, fs: { ...policy.fs, writeEnabled: false }, shell: { ...policy.shell, enabled: false } };
    } else if (policy.shell.enabled) {
      // Açık onayla, ayrılmış çalışma alanında iki kabuk biçimini de etkinleştirir; asla HTTP ana makinesinde değil.
      policy.shellWorker = "workspace";
      probeWorkspaceShell(policy);
    }
    if (envFlag("HARDTOOLS_WORKSPACE_HTTPS")) {
      policy.workspaceHttps = true;
      await probeWorkspaceHttps(policy); // fails closed if shell, net policy or isolation isn't available
    }
  }
  const enforced = await enforceTerminal(policy);
  policy = enforced.policy;
  for (const n of enforced.notes) console.error(`[hardtools] ${n}`);
  const audit = new Audit(policy.audit.dir!, policy.audit.failClosed, undefined, { maxBytes: policy.audit.maxSegmentBytes, keep: policy.audit.keepSegments });
  audit.write({ ev: "start", version: VERSION, profile: policy.profile, transport: httpMode ? "http" : "stdio", roots: policy.roots, shell: policy.shell.enabled, write: policy.fs.writeEnabled, ...(policy.shellWorker && { workspaceHttps: Boolean(policy.workspaceHttps) }) });
  console.error(`[hardtools] ${VERSION} profile=${policy.profile} roots=${policy.roots.join(",")} transport=${httpMode ? "http" : "stdio"} audit=${audit.file}`);

  if (!httpMode) {
    const stdioRoot = policy.roots[0];
    const stdioOpts = stdioRoot && stdioRoot !== path.parse(stdioRoot).root
      ? { workspaces: { base: stdioRoot, current: stdioRoot, user: (process.env.HARDTOOLS_ACCOUNT ?? "local").trim() || "local" } }
      : {};
    // Yönetici anahtarı tanımlıysa ht_operator stdio'da da kaydedilir (eskiden yalnız HTTP'de
    // vardı; yerel MCP'de araç hiç görünmeyip "yapılandırılmadı" sanılıyordu). Tarayıcı paneli
    // olmadığı için giriş/önizleme bağlantısı yerine çağrının "token" alanı kullanılır ve
    // üretilen davet kodu/parola doğrudan döner — terminaldeki --local-user CLI'ı gibi.
    const opToken = (process.env.HARDTOOLS_OPERATOR_TOKEN ?? "").trim();
    let operator: ServerOptions["operator"];
    if (opToken.length >= 16) {
      const stdioStateDir = process.env.HARDTOOLS_STATE_DIR?.trim() || (policy.audit.dir ? path.join(policy.audit.dir, "state") : undefined);
      const stdioStateFile = (name: string) => stdioStateDir ? path.join(stdioStateDir, name) : undefined;
      const stdioUI = new SettingsUI({
        store: new UserSettingsStore({ store: stdioStateFile("settings.json"), keyPath: stdioStateFile("settings.key") }),
        audit: (ev) => audit.write({ ...ev, kind: "operator" }),
        local: new LocalAccounts({ store: stdioStateFile("local-accounts.json"), signup: process.env.HARDTOOLS_LOCAL_SIGNUP }),
        operatorPanel: { token: opToken },
      });
      const stdioHost = stdioUI.operatorHost();
      operator = {
        host: {
          ...stdioHost,
          loginLink: () => ({
            url: "stdio: tarayıcı paneli yok (yerel MCP). ht_operator çağrısına \"token\" alanını ekle; davet/parola işlemleri için ek oturum gerekmez.",
            minutes: 0,
          }),
          revealLink: (_origin: string, text: string) => ({ url: text, minutes: 0 }),
        },
        origin: "http://localhost",
      };
    }
    serveStdio(() => createServer(policy, audit, undefined, undefined, undefined,
      { ...stdioOpts, ...(operator ? { operator } : {}) }), { legacy: "serve" });
    return;
  }

  // ---------------------------------------------------------------------------------
  // Public connector modes (0.5.2):
  //   HARDTOOLS_PUBLIC=open -> https://host/mcp      all tools, LOGIN REQUIRED (static bearer or OAuth)
  //   HARDTOOLS_PUBLIC=key  -> https://host/c/<key>  tüm araçlar, URL'deki anahtar kimlik bilgisidir
  //   HARDTOOLS_PUBLIC=open + HARDTOOLS_PUBLIC_TOOLS=safe|ht_read,ht_glob,...  -> login-free, allowlisted tools
  // Girişsiz kipler asla 401 yanıtı vermez ve OAuth meta verisi duyurmaz; bu yüzden claude.ai
  // "Oturum açma gerekli" düğmesi göstermez. Açık kipteki tam araç kümesi bilerek anonim bir *kapı* değildir
  // Token korumalı bir sunucu gibi normal giriş kapısını korur.
  // ---------------------------------------------------------------------------------
  const publicMode = (process.env.HARDTOOLS_PUBLIC ?? "off").trim().toLowerCase();
  const isPublic = ["1", "true", "open", "key"].includes(publicMode);
  const publicKey = (process.env.HARDTOOLS_PUBLIC_KEY ?? "").trim();
  const SAFE_TOOLS = ["ht_read", "ht_glob", "ht_search", "ht_status", "ht_user_input", "ht_image_search", "ht_fetch", "ht_share"];
  const rawPublicTools = (process.env.HARDTOOLS_PUBLIC_TOOLS ?? "").trim().toLowerCase();
  let publicTools: Set<string> | null = null;
  if (isPublic) {
    if (publicMode === "key") publicTools = null;                                        // anahtar kimlik bilgisidir: tüm araçlar
    else if (rawPublicTools === "all" || rawPublicTools === "") publicTools = null;      // açık, tam küme -> giriş gerekli
    else if (rawPublicTools === "safe") publicTools = new Set(SAFE_TOOLS);               // açık + izin listesi -> girişsiz
    else publicTools = new Set(rawPublicTools.split(",").map(t => t.trim()).filter(Boolean));
    if (publicMode === "key" && publicKey.length < 32) {
      console.error("[hardtools] refusing to start: HARDTOOLS_PUBLIC=key needs HARDTOOLS_PUBLIC_KEY of at least 32 characters (openssl rand -hex 32).");
      process.exit(1);
    }
  }
  // HARDTOOLS_PUBLIC_ANON=1: tam araç setini bile girişsiz açar (yalnızca bilinçli tercih;
  // adresi bilen herkes yazma/silme/kabuk araçlarını kullanabilir).
  const anonAll = ["1", "true", "yes"].includes((process.env.HARDTOOLS_PUBLIC_ANON ?? "").trim().toLowerCase());
  const loginFree = isPublic && (publicMode === "key" || publicTools !== null || anonAll);
  const loginRequired = isPublic && !loginFree;
  if (isPublic) console.error(`[hardtools] public connector mode=${publicMode}; tools=${publicTools ? [...publicTools].join(",") : "all"}; ${loginFree ? "no OAuth challenge" : "login required (bearer or OAuth)"}${anonAll && !publicTools ? " (HARDTOOLS_PUBLIC_ANON: tam set girişsiz)" : ""}`);
  const keyId = publicKey ? crypto.createHash("sha256").update(publicKey).digest("hex").slice(0, 12) : "open";
  const publicOwner = (viaKey: boolean) => (viaKey ? `public:${keyId}` : "public");

  const token = process.env.HARDTOOLS_HTTP_TOKEN ?? "";
  /** ht_operator yalnızca bu anahtar tanımlıysa vardır (en az 16 karakter). */
  const operatorConfigured = (process.env.HARDTOOLS_OPERATOR_TOKEN ?? "").trim().length >= 16;
  const hasToken = token.length >= 32;
  if (!hasToken && !isPublic) { console.error("[hardtools] HTTP kipi başlatılmıyor: HARDTOOLS_HTTP_TOKEN için en az 32 karakterlik rastgele bir sır ayarlayın (ör. `openssl rand -hex 32`) veya girişsiz bağlayıcıyı HARDTOOLS_PUBLIC=open|key ile çalıştırın."); process.exit(1); }
  if (!hasToken) console.error("[hardtools] statik bearer token yok; girişsiz bağlayıcı tek giriş noktası.");
  const host = arg("--host") ?? "127.0.0.1"; const port = Number(arg("--port") ?? 8787);
  const allowedHosts = new Set((process.env.HARDTOOLS_ALLOWED_HOSTS ?? `127.0.0.1:${port},localhost:${port}`).split(",").map(s => s.trim().toLowerCase()).filter(Boolean));
  const hits = new Map<string, { n: number; reset: number }>();
  // claude.ai bağlayıcı penceresi özel bir Authorization başlığı gönderemez; bu yüzden OAuth kullanır.
  // Üst akış GitHub girişi: yapılandırıldığında /authorize,
  // token formu göstermek yerine github.com'a yönlendirir; böylece bağlayıcı akışı normal bir "GitHub ile giriş" olur.
  const ghId = (process.env.HARDTOOLS_OAUTH_GITHUB_CLIENT_ID ?? "").trim();
  const ghSecret = (process.env.HARDTOOLS_OAUTH_GITHUB_CLIENT_SECRET ?? "").trim();
  const ghLogins = (process.env.HARDTOOLS_OAUTH_ALLOWED_LOGINS ?? "").split(",").map(s => s.trim()).filter(Boolean);
  const ghEmails = (process.env.HARDTOOLS_OAUTH_ALLOWED_EMAILS ?? "").split(",").map(s => s.trim()).filter(Boolean);
  // HARDTOOLS_OAUTH_ALLOW_ANY=1 ya da allowlist'te "*": her GitHub hesabı giriş yapabilir.
  const ghAllowAny = ["1", "true", "yes", "*"].includes((process.env.HARDTOOLS_OAUTH_ALLOW_ANY ?? "").trim().toLowerCase()) ||
    ghLogins.includes("*") || ghEmails.includes("*");
  // Durum dizini: HARDTOOLS_STATE_DIR > <audit üst dizini>/state
  const stateDir = process.env.HARDTOOLS_STATE_DIR?.trim() || (policy.audit.dir ? path.join(policy.audit.dir, "state") : undefined);
  const stateFile = (name: string) => stateDir ? path.join(stateDir, name) : undefined;
  /** ht_memory: oturum köklerinin dışında, hesap kapsamlı not defteri. */
  const memoryDir = stateDir ? path.join(stateDir, "memory") : undefined;
  // Yeniden başlatmada kaybolmaması gereken oturum durumu (şifreli dosyalar).
  const persistKey = stateDir ? path.join(stateDir, "persist.key") : undefined;
  const persistFile = (name: string) => stateDir ? new StateFile(path.join(stateDir, name), persistKey) : undefined;
  const undoState = persistFile("undo.enc");
  let github: GithubIdp | undefined;
  if (ghId) {
    if (!ghLogins.length && !ghEmails.length && !ghAllowAny) {
      console.error("[hardtools] başlatılmıyor: HARDTOOLS_OAUTH_GITHUB_CLIENT_ID ayarlı ama HARDTOOLS_OAUTH_ALLOWED_LOGINS/EMAILS boş; bu yüzden her giriş reddedilir.");
      process.exit(1);
    }
    // Sır verilirse tarayıcı yönlendirmeli akış; verilmezse GitHub device flow (sır gerekmez).
    const ghWeb = (process.env.HARDTOOLS_OAUTH_GITHUB_WEB_BASE ?? "").trim();
    const ghApi = (process.env.HARDTOOLS_OAUTH_GITHUB_API_BASE ?? "").trim();
    github = {
      clientId: ghId, ...(ghSecret ? { clientSecret: ghSecret } : {}), allowedLogins: ghLogins.filter(v => v !== "*"), allowedEmails: ghEmails.filter(v => v !== "*"), ...(ghAllowAny ? { allowAny: true } : {}),
      ...(ghWeb ? { webBase: ghWeb } : {}), ...(ghApi ? { apiBase: ghApi } : {}),
    };
    if (ghAllowAny) console.error("[hardtools] uyarı: HARDTOOLS_OAUTH_ALLOW_ANY açık — GitHub'ın doğruladığı HER hesap bağlanabilir (allowlist yok).");
    console.error(`[hardtools] GitHub login enabled (${ghSecret ? "authorization-code redirect" : "device flow, no client secret"}); ${ghAllowAny ? "allowlist: none (herkes)" : `allowlist ${ghLogins.length} login / ${ghEmails.length} e-posta`}.`);
  } else if (ghSecret) {
    console.error("[hardtools] ignoring HARDTOOLS_OAUTH_GITHUB_CLIENT_SECRET without HARDTOOLS_OAUTH_GITHUB_CLIENT_ID.");
  }
  if (loginRequired && !hasToken && !github) {
    console.error("[hardtools] uyarı: tam araç kümeli HARDTOOLS_PUBLIC=open giriş gerektirir, ama ne HARDTOOLS_HTTP_TOKEN ne de GitHub OAuth yapılandırılmış — her MCP isteği reddedilecek. Bir token ayarlayın, OAuth yapılandırın veya girişsiz salt okunur bağlayıcı için HARDTOOLS_PUBLIC_TOOLS=safe kullanın.");
  }
  // Durum dosyaları: /data/state/*
  // Kullanıcı ayarları (araç/ağ/allowlist) ve çıkış: grant -> login eşlemesi burada tutulur.
  const settingsStore = new UserSettingsStore({
    store: stateFile("settings.json"),
    keyPath: stateFile("settings.key"),
  });
  const oauth = new OAuth({
    token, audit: (e) => audit.write(e),
    extraRedirectUris: (process.env.HARDTOOLS_OAUTH_REDIRECT_URIS ?? "").split(",").map(s => s.trim()).filter(Boolean),
    github,
    onGrant: (grant, login) => settingsStore.bindGrant(grant, login),
    // Yerel hesap çerezi: /authorize GitHub'a gitmeden tamamlanır (GitHub'sız kullanıcı yolu).
    localUser: (req) => {
      const m = /(?:^|;\s*)ht_s=([^;]+)/.exec(String(req.headers.cookie ?? ""));
      const u = settingsStore.userFromCookie(m?.[1]);
      return u && localAccounts.has(u) ? u : null;
    },
    grantRevoked: (grant) => settingsStore.isRevoked(grant),
    // RFC 8707 `resource` (Claude gönderir) veya token formuna yapıştırılan /lc anahtarı:
    // bağlayıcının sahibi yerel kullanıcı doğrudan izin kodu alır — her iki istemci de aynı
    // hesaba bağlanır, GitHub gerekmez.
    localConnectorUser: (key) => localAccounts.userForConnector(key),
  });
  // İlk kullanıcı için bir davet URL'si üret; ek davetler mintInvite() yeniden çağrılarak üretilebilir.
  // Genel tünel origin'i başlangıçta bilinmez; davet üretimi sunucu başladıktan sonraya ertelenir
  // ve tünel URL'si hazır olduğunda yapılır (iş akışı bu amaçla HARDTOOLS_INVITE_ORIGIN ekler).
  const inviteOrigin = process.env.HARDTOOLS_INVITE_ORIGIN ?? "";
  if (inviteOrigin) {
    const inviteUrl = oauth.mintInvite(inviteOrigin);
    console.error(`[hardtools] invite URL (one use; keep private): ${inviteUrl}`);
  }

  // Form yanıtları hacimde saklanır: sunucu yeniden başlarsa (Fly deneme hesabı 5 dk'da bir
  // yeniden başlatıyor) soru/cevap kaybolmaz. Sır içeren formlar bilerek yazılmaz.
  const inputStore = stateFile("inputs.json");
  // Oturum bazlı çalışma alanı: her kimlik (OAuth oturumu, /c/<anahtar>, anonim) kendi /work kökünü alır.
  // Böylece bir oturumun klonladığı depo başka oturumlarda görünmez. HARDTOOLS_PER_SESSION_WORKSPACE=0
  // ile eski (tek, paylaşılan kök) davranışa dönülür.
  // Yerel hesaplar: GitHub olmadan giriş (GitHub bozulduğunda da panel/MCP erişimi kalır).
  const localAccounts = new LocalAccounts({ store: stateFile("local-accounts.json"), signup: process.env.HARDTOOLS_LOCAL_SIGNUP });
  const sharedInputs = new UserInputs(inputStore ? { store: inputStore } : {});
  const sharedShares = new Shares(Date.now, persistFile("shares.enc"));
  const sharedVars = new Variables(persistFile("vars.enc"));
  const sharedUndo = new UndoJournal(undoState);
  // Varsayılan HESAP kapsamlı kök: MCP taşıma oturumu (mcp-session-id) her yeniden bağlanmada
  // değişir; kökü ona bağlamak, her restart/yeni sohbette çalışma alanını "sıfırlanmış" gösteriyordu
  // (dosyalar diskte kalıyor ama sohbet yeni boş bir u-<hash> dizinine düşüyordu).
  // Katı izolasyon isteyen kurulumlar HARDTOOLS_PER_SESSION_WORKSPACE=1 ile açıkça seçer.
  // 1.5.37: VARSAYILAN = hesap kökü ortak. Bir hesabın tüm Claude ve ChatGPT sohbetleri aynı dosyaları görür
  // ("her yeni sohbet boş geldi" şikâyeti); hesaplar birbirinden tamamen ayrı kalır (a-<kullanıcı>).
  // Katı sohbet izolasyonu isteyen kurulumlar HARDTOOLS_PER_SESSION_WORKSPACE=1 ile açıkça seçer.
  const perSession = (process.env.HARDTOOLS_PER_SESSION_WORKSPACE ?? "0").trim() === "1";
  const baseRoot = policy.roots[0];
  const baseIsFsRoot = Boolean(baseRoot) && baseRoot === path.parse(baseRoot).root; // "/" gibi köklerde izolasyon yapılmaz
  // Oturum kökleri taban kökün içinde tutulur (guard'ın izin verdiği tek ağaç): <kök>/u-<hash>.
  const sessionBase = baseRoot && !baseIsFsRoot ? baseRoot : undefined;
  const sessionsFile = stateFile("sessions.json");

  // MCP oturumu (sohbet) -> çalışma kökü eşlemesi. Diske yazılır: yeniden başlatmadan sonra aynı
  // oturum kimliği yine aynı dizine düşer, ama farklı sohbetler asla aynı dizini görmez.
  type SessRec = { owner: string; dir: string; last: number };
  const sessMap = new Map<string, SessRec>();
  if (sessionsFile) {
    try {
      const d = JSON.parse(fs.readFileSync(sessionsFile, "utf8")) as { items?: Array<SessRec & { sid?: string }> };
      for (const r of d.items ?? []) if (r?.sid && r?.dir) sessMap.set(r.sid, { owner: r.owner ?? "", dir: r.dir, last: r.last ?? 0 });
    } catch { /* yoksa boş başla */ }
  }
  let sessSaveTimer: ReturnType<typeof setTimeout> | undefined;
  const saveSessions = () => {
    if (!sessionsFile || sessSaveTimer) return;
    sessSaveTimer = setTimeout(() => {
      sessSaveTimer = undefined;
      try {
        const now = Date.now();
        for (const [sid, r] of sessMap) if (now - r.last > 7 * 24 * 3600_000) sessMap.delete(sid); // eski kayıtlar (dizinler kalır)
        fs.mkdirSync(path.dirname(sessionsFile), { recursive: true, mode: 0o700 });
        const tmp = sessionsFile + ".tmp";
        fs.writeFileSync(tmp, JSON.stringify({ v: 1, items: [...sessMap].map(([sid, r]) => ({ sid, ...r })) }), { mode: 0o600 });
        fs.renameSync(tmp, sessionsFile);
      } catch { /* disk hatası aracı düşürmesin */ }
    }, 250);
    sessSaveTimer.unref?.();
  };
  const mkRoot = (dir: string, owner?: string) => {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (owner) writeMarker(dir, owner, userFor(owner));
    return dir;
  };
  // Hesap kökü KULLANICIYA (giriş adı) göre: OAuth grant'ı her yeniden girişte değişir; kökü
  // grant kimliğine bağlamak "yeniden giriş = her şey sıfırlandı" demekti.
  const accountRootForUser = (user: string) => {
    const dir = path.join(baseRoot, "a-" + crypto.createHash("sha256").update("user\0" + user.toLowerCase()).digest("hex").slice(0, 16));
    mkRoot(dir);
    writeMarker(dir, "user:" + user, user);
    return dir;
  };
  const accountRoot = (owner: string) => accountRootForUser(userFor(owner));
  const sessionRoot = (sid: string, owner?: string) => mkRoot(path.join(sessionBase!, "u-" + crypto.createHash("sha256").update("sid\0" + sid).digest("hex").slice(0, 16)), owner);

  const countFiles = (dir: string, limit = 25): number => {
    let n = 0;
    const walk = (d: string, depth: number) => {
      if (n >= limit || depth > 3) return;
      let names: string[];
      try { names = fs.readdirSync(d); } catch { return; }
      for (const name of names) {
        if (n >= limit) return;
        if (name.startsWith(".")) continue;
        const abs = path.join(d, name);
        let st; try { st = fs.lstatSync(abs); } catch { continue; }
        if (st.isSymbolicLink()) continue;
        if (st.isDirectory()) walk(abs, depth + 1); else n++;
      }
    };
    walk(dir, 0);
    return n;
  };

  const adopted = new Set<string>();

  /**
   * Yeni sohbet kökünü, aynı kullanıcının hesap kökünün kopyasıyla başlatır. Kopyadır: sohbet
   * yazdıkları hesap köküne geri akmaz, başka sohbet de bu dosyaları sonradan görmez. Amaç,
   * sunucu yeniden başladıktan sonra açılan yeni sohbetin boş bir dizinle başlamaması.
   */
  const seedFromUser = (owner: string, dir: string) => {
    try {
      const from = accountRoot(owner);
      if (path.resolve(from) === path.resolve(dir)) return;
      const m = measure(from);
      if (!m.files || m.files > 2000 || m.bytes > 64 * 1024 * 1024) return;   // büyük kökler sessizce atlanır
      for (const name of fs.readdirSync(from)) {
        if (name === ".ht-owner" || name === ".hardtools" || name === ".ht-trash" || name === ".recycle") continue;
        const src = path.join(from, name), dst = path.join(dir, name);
        if (fs.existsSync(dst)) continue;
        try { fs.cpSync(src, dst, { recursive: true, errorOnExist: false, force: false }); } catch { /* tek öğe atlanır */ }
      }
    } catch { /* tohumlama isteğe bağlı; hata sohbeti düşürmez */ }
  };

  const migrateUser = (owner: string, userRoot: string) => {
    if (countFiles(userRoot) > 0) return;
    const user = userFor(owner);
    const candidates = scanWorkspaces(baseRoot, userRoot, (dir) => [...sessMap.values()].find(r => r.dir === dir)?.owner)
      .filter(e => !e.current && e.files > 0 && (e.user === user || (e.user === undefined && e.owner && userFor(e.owner) === user)))
      .sort((a2, b2) => b2.lastUsed - a2.lastUsed);
    for (const c of candidates) {
      const r = adoptInto(c.dir, userRoot);
      if (r.moved) {
        writeMarker(userRoot, owner, user);
        audit.write({ ev: "workspace_migrate", owner, user, from: c.rel, moved: r.moved });
        return c.rel;
      }
    }
  };   // hesap başına devralma bir kez denenir
  const grants = new Map<string, { policy: Policy; workspace: ReturnType<typeof createWorkspace> }>();
  const grantFor = (owner: string, dir: string) => {
    // Anahtara ayarların sürümü de girer: kullanıcı ayarları (araçlar, allowlist, ağ) değişince
    // yeni politika üretilir. Aksi hâlde önbellekteki eski politika yeni allowlist'i yok sayıyordu.
    const key = owner + "\u0000" + dir + "\u0000" + String(settingsStore.get(userFor(owner)).updatedAt);
    const cached = grants.get(key);
    if (cached) return cached;
    if (grants.size > 512) grants.clear();
    const base = policyFor(owner);
    const p = dir === baseRoot ? base : { ...base, roots: [dir] };
    const g = { policy: p, workspace: createWorkspace(undefined, { inputs: sharedInputs, shares: sharedShares, vars: sharedVars, undo: sharedUndo }) };
    grants.set(key, g);
    return g;
  };
  const srv = http.createServer(async (req, res) => {
    const send = (code: number, msg: string, headers: Record<string, string> = {}) => { res.writeHead(code, { "content-type": "application/json", ...headers }); res.end(JSON.stringify({ error: msg })); };
    let cleanup: (() => Promise<void>) | undefined;
    try {
      const path = (req.url ?? "").split("?")[0];
      // 7/24 ana makineler (Fly.io, systemd, Docker) için canlılık yoklaması. Host
      // izin listesinden önce yanıt verir; beklenmeyen Host başlığı olan bir izleyici sağlıklı bir makineyi kapalı işaretleyemez.
      // Kökleri, token'ları, yolları veya politika ayrıntılarını açığa çıkarmaz.
      if (path === "/healthz") {
        res.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
        res.end(JSON.stringify({
          ok: true, version: VERSION,
          shell: policy.shell.enabled ? (policy.shellWorker ?? "host") : "disabled",
          write: policy.fs.writeEnabled,
          public: isPublic ? publicMode : "off",
          login: isPublic ? (loginFree ? "none" : "required") : "token",
          // Yönetici paneli anahtarı algılandı mı? Kullanıcı "secret yok" şüphesini
          // /healthz'den doğrulayabilsin diye (anahtar değeri asla yazmaz).
          operator: operatorConfigured ? "on" : "off",
          uptime_s: Math.round(process.uptime()),
        }));
        return;
      }
      const h = String(req.headers.host ?? "").toLowerCase();
      if (!allowedHosts.has(h)) return send(403, "host not allowed");                 // DNS-rebinding defence
      // Capability URL for ht_user_input: a random one-time id, answered by the user's browser
      // (bu yüzden aşağıdaki tarayıcı-origin reddinden önce denetlenmelidir).
      // Ayar sayfası: tarayıcıdan açılır, bu yüzden browser-origin reddinden önce.
      if (path === "/" || path === "/local" || path.startsWith("/local/") ||
          path === "/settings" || path.startsWith("/settings/") || path === "/workspaces" ||
          path === "/operator" || path.startsWith("/operator/")) {
        if (await settingsUI.handle(req, res, path)) return;
      }
      if (sharedInputs.handle(req, res, path)) return;
      // Machine-to-machine endpoint: tarayıcı origin'leri reddedilir. Tarayıcıdan gelen kendi form
      // gönderimleri (izin formu) yalnızca aynı origin ise kabul edilir.
      // /settings/* imzalı çerezle korunur; tarayıcı origin'i (null, webview, farklı
      // host) burada engellenmez, yoksa gömülü tarayıcılarda giriş tamamen kırılır.
      const sameOrigin = req.headers.origin === oauth.origin(req);
      const tokenProtected = path.startsWith("/settings/");
      const tunnelOrigin = Boolean(process.env.PUBLIC_BASE_URL) && req.headers.origin === `https://localhost:${port}`;
      if (req.headers.origin && !sameOrigin && !tokenProtected && !tunnelOrigin) return send(403, `browser origins are not allowed (got ${req.headers.origin}, want ${oauth.origin(req)})`);
      const ip = req.socket.remoteAddress ?? "?"; const now = Date.now();
      if (hits.size > 4096) for (const [k, v] of hits) if (v.reset < now) hits.delete(k); // pencere haritası sonsuza kadar büyümemeli
      const b = hits.get(ip) ?? { n: 0, reset: now + 60_000 };
      if (now > b.reset) { b.n = 0; b.reset = now + 60_000; } b.n++; hits.set(ip, b);
      if (b.n > 120) return send(429, "rate limited");

      if (sharedShares.download(req, res, path)) return;

      // Bağlanma sayfası her modda açılır: /settings'ten bağlantı veriliyor ve giriş zorunlu
      // kurulumda 404 dönüyordu. Anahtar modunda anahtar yalnızca girişsiz modda gösterilir.
      if (req.method === "GET" && path === "/connect") {
        return connectPage(req, res, path, loginFree && publicMode === "key" && publicKey ? publicKey : "");
      }

      // No-login mode: never advertise OAuth metadata, otherwise claude.ai shows a sign-in button.
      if (loginFree) {
        if (/^\/(?:\.well-known\/|register$|authorize$|token$|oauth\/|invite\/)/.test(path)) return send(404, "not found");
        if (req.method === "GET" && (path === "/connect" || /^\/c\/[A-Za-z0-9_-]{16,128}$/.test(path))) return connectPage(req, res, path, publicMode === "key" && publicKey ? publicKey : "");
      } else if (await oauth.handle(req, res)) return;
      // OAuth discovery / registration / consent / invite / token routes are public by design.

      const keyPath = /^\/c\/([A-Za-z0-9_-]{16,128})(?:\/mcp)?$/.exec(path);
      // Yerel hesap bağlantı adresi: /lc/<anahtar> — yalnız o hesabın çalışma alanına düşer.
      const localPath = /^\/lc\/([A-Za-z0-9_-]{16,128})(?:\/mcp)?$/.exec(path);
      const isMcpPath = path === "/mcp" || keyPath !== null || localPath !== null;
      if (!isMcpPath) return send(404, "not found");

      const m = /^Bearer (.+)$/.exec(String(req.headers.authorization ?? ""));
      // Öncelik: /lc/<anahtar> KENDİ kimliğidir. Claude OAuth tamamlandıktan sonra isteğe bağlı
      // olarak hem bağlayıcı anahtarını hem de erişim token'ını başlıkta gönderebilir; o zaman
      // çalışma alanı yerel hesabınki olmalı. Bearer önce kontrol edilseydi oturum statik/OAuth
      // köküne düşer ve hesap izolasyonu kırılırdı.
      let owner: string | null = null;
      if (localPath) {
        const lu = localAccounts.userForConnector(localPath[1]);
        if (lu) owner = "local:" + lu;
      }
      // /mcp, OAuth ile verilmiş bir erişim token'ını, çalışmaya özgü statik bearer'ı veya —
      // genel kipte — bağlayıcı URL'sinin kendisini kabul eder.
      if (!owner) owner = m ? (hasToken && equalSecret(m[1], token) ? "static" : oauth.accessScope(m[1])) : null;
      if (!owner && loginFree) {
        if (keyPath && publicKey && equalSecret(keyPath[1], publicKey)) owner = publicOwner(true);
        else if (path === "/mcp" && publicMode !== "key") owner = publicOwner(false);
      }
      // 401 keşif adresi: Claude kaydedilen ADRESİN tamamı için belge dener (/lc/<key> son eki
      // dahil); kök belge yalnız /mcp gösterdiği için /lc adresi "OAuth zorunlu" hatasına
      // düşüyordu. login-free modda keşif yolu zaten kapalıdır.
      const metaUrl = !loginFree && (keyPath || localPath)
        ? `${oauth.origin(req)}/.well-known/oauth-protected-resource${path}`
        : oauth.resourceMetadataUrl(req);
      if (!owner) {
        // login-free modlarda OAuth keşfi yok; anahtar modunda /c/<key> ipucu verilir.
        return send(401, publicMode === "key" ? "unauthorized: bu bağlayıcı /c/<key> URL'sine ihtiyaç duyar" : "unauthorized",
          publicMode === "key" || loginFree ? {} : { "www-authenticate": `Bearer resource_metadata="${metaUrl}"` });
      }
      // Çıkış yapılmış izinler: bağlantı anında düşsün (istemci 401 görür).
      const gid = /^grant:(.+)$/.exec(owner)?.[1];
      if (gid && settingsStore.isRevoked(gid)) return send(401, "unauthorized: signed out", { "www-authenticate": `Bearer resource_metadata="${metaUrl}"` });
      if (req.method !== "POST") return send(405, "stateless server: POST only", { allow: "POST" });
      if (!isJsonContentType(req.headers["content-type"])) return send(415, "content type must be application/json");
      const chunks: Buffer[] = []; let size = 0;
      for await (const c of req) { size += (c as Buffer).length; if (size > 1_000_000) return send(413, "body too large"); chunks.push(c as Buffer); }
      let body: unknown; try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return send(400, "invalid JSON"); }
      // Kimlik doğrulama ve çalışma alanı seçimi bu dış işleyicide kalır. SDK'ya gelen
      // başlıklar aktarılır; doğrulanmış Bearer bilgisi ve çerezler özellikle çıkarılır.
      const origin = oauth.origin(req);
      const abort = new AbortController();
      res.once("close", () => { if (!res.writableFinished) abort.abort(); });
      const headers = new Headers();
      const headersToOmit = new Set([
        "authorization", "connection", "content-length", "cookie", "host", "keep-alive",
        "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
      ]);
      for (const [key, raw] of Object.entries(req.headers)) {
        if (headersToOmit.has(key.toLowerCase()) || raw === undefined) continue;
        headers.set(key, Array.isArray(raw) ? raw.join(", ") : String(raw));
      }
      const request = new Request(new URL(req.url ?? "/mcp", origin), {
        method: "POST", headers, body: JSON.stringify(body), signal: abort.signal,
      });
      // SDK'nin kendi sınıflandırıcısını kullan: kurallar değişse bile iki protokol
      // yanlış taşıma yoluna gönderilmesin.
      const legacy = await isLegacyRequest(request, body);
      // Araç kısıtı yalnızca adsız public kimliğe uygulanır; /c/<anahtar> kimliği her zaman tam settir.
      // Eski protokolün oturum (sohbet) kimliği, initialize yanıtında üretilip başlıkta geri gelir.
      const sidHeader = /^[A-Za-z0-9_-]{8,128}$/.exec(String(req.headers["mcp-session-id"] ?? ""));
      const isInit = legacy && (body as { method?: unknown })?.method === "initialize";
      let sid: string | undefined = legacy ? sidHeader?.[0] : undefined;
      let workDir = baseRoot;
      if (!perSession && owner !== "static" && baseRoot && !baseIsFsRoot) {
        // Ortak mod: hesabın tüm sohbetleri aynı köke yazar. Hesap kökü kullanıcıya bağlı olduğu için
        // bir hesabın dosyaları başka hesaba asla görünmez.
        workDir = accountRoot(owner);
        const key = userFor(owner);
        if (!adopted.has(key)) { migrateUser(owner, workDir); adopted.add(key); }
      } else if (perSession && owner !== "static" && baseRoot && !baseIsFsRoot && sessionBase) {
        const rec = sid ? sessMap.get(sid) : undefined;
        // Kayıtlı kök yalnızca AKTİF kökün doğrudan altındaki u-<hash> dizini olabilir. Böylece
        // ortam rotasyonundan ya da yeniden başlatmadan sonra sohbet eski/test bir env-… dizinine
        // takılı kalmaz (kullanıcı bir kez "test dizini geldi" diye bildirdi).
        const liveBase = policy.roots[0];
        const recFresh = Boolean(rec && rec.owner === owner && fs.existsSync(rec.dir)
          && pathDir(rec.dir) === liveBase && pathBase(rec.dir).startsWith("u-"));
        if (rec && !recFresh && sid) sessMap.delete(sid);                     // bayat kayıt: yeni kök verilecek
        if (rec && recFresh && rec.dir) {
          workDir = rec.dir; rec.last = Date.now(); saveSessions();           // aynı sohbet: aynı kök
        } else if (isInit && !sid) {
          sid = crypto.randomBytes(18).toString("base64url");                  // yeni sohbet: yeni kök
          workDir = sessionRoot(sid, owner);
          if (baseRoot && !baseIsFsRoot) seedFromUser(owner, workDir);
          sessMap.set(sid, { owner, dir: workDir, last: Date.now() }); saveSessions();
        } else {
          sid = undefined;                                                      // kimlik yok/bilinmiyor: hesap kökü
          workDir = accountRoot(owner);
          const key = userFor(owner);
          if (!adopted.has(key)) { migrateUser(owner, workDir); adopted.add(key); }
        }
      }
      const grant = grantFor(owner, workDir);
      const createRequestServer = () => createServer(grant.policy, audit.forGrant(owner), grant.workspace, owner, origin,
        {
          ...(owner === "public" ? { tools: publicTools } : {}),
          ...(sid ? { sessionId: "s-" + sid.slice(0, 12) } : {}),
          settings: { store: settingsStore, user: userFor(owner), all: ALL_TOOLS },
          // Yönetici aracı yalnızca anahtar tanımlıysa duyurulur; anahtarsız hiç görünmez ve çalışmaz.
          ...(operatorConfigured ? { operator: { host: settingsUI.operatorHost(), origin } } : {}),
          ...(baseRoot && !baseIsFsRoot ? {
            workspaces: {
              base: baseRoot, current: workDir, user: userFor(owner),
              entries: () => scanWorkspaces(baseRoot, workDir, (dir) => [...sessMap.values()].find(r => r.dir === dir)?.owner, userFor),
            },
          } : {}),
          ...(memoryDir ? { memoryDir } : {}),
          ...(stateDir ? { state: { dir: stateDir, keyPath: persistKey } } : {}),
        });
      let reply: Response;
      if (legacy) {
        // Eski istemciler için 2025 taşımasını ve oturum-çalışma alanı eşlemesini koru.
        const server = createRequestServer();
        const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: sid && isInit ? () => sid! : undefined });
        if (sid && !isInit) transport.sessionId = sid; // SDK oturum kontrolünü geçmek için kimliği benimse
        cleanup = () => server.close();
        await server.connect(transport);
        reply = await transport.handleRequest(request, { parsedBody: body });
      } else {
        // 2026 istekleri SDK'nin keşif ve istek-başına HTTP yolunu kullanır.
        // Eski istekler yukarıda yönlendirildiği için burada eski akışı reddet.
        const handler = createMcpHandler(() => createRequestServer(), {
          legacy: "reject",
          onerror: (error) => console.error("[hardtools] MCP protocol error:", error.name),
        });
        cleanup = () => handler.close();
        reply = await handler.fetch(request, { parsedBody: body });
      }
      res.writeHead(reply.status, Object.fromEntries(reply.headers));
      if (reply.body) await pipeline(reply.body, res, { signal: abort.signal });
      else res.end();
    } catch (e) {
      if (res.destroyed) return; // the client disconnected during a streamed reply
      console.error("[hardtools] http error:", (e as Error).message);
      if (!res.headersSent) send(500, "internal error"); else res.destroy();
    } finally {
      if (cleanup) {
        try { await cleanup(); } catch (e) { console.error("[hardtools] MCP cleanup error:", (e as Error).message); }
      }
    }
  });
  /** claude.ai'ye yapıştırılacak bağlayıcı URL'sini gösteren insan sayfası (giriş gerekmez). */
  const settingsUI = new SettingsUI({
    store: settingsStore,
    // Yalnızca tarayıcıdan erişilen politika düzenleyicisi; yalnızca çalışan profil "custom" ise açılır.
    policy: new PolicyAdmin({ configPath: defaultConfigPath(), running: policy, knownTools: ALL_TOOLS, audit: (e) => audit.write(e) }),
    local: localAccounts,
    reservedLogin: (n: string) => settingsStore.hasUser(n) && !localAccounts.has(n),
    operatorToken: hasToken ? token : undefined,
    // Yönetici paneli (/operator): davet kodu, hesap açma, parola sıfırlama — tarayıcıdan.
    operatorPanel: { token: process.env.HARDTOOLS_OPERATOR_TOKEN ?? "" },
    github: github ? { clientId: github.clientId, webBase: github.webBase, apiBase: github.apiBase, allowAny: github.allowAny, allowedLogins: github.allowedLogins, allowedEmails: github.allowedEmails } : undefined,
    audit: (e) => audit.write(e),
    origin: (r) => oauth.origin(r),
    ...(baseRoot && !baseIsFsRoot ? {
      workspaces: {
        // Tarayıcıdan gelen istekte MCP oturumu yok: etkin kök = hesabın kökü.
        current: (user: string) => accountRootForUser(user),
        list: (user: string) => scanWorkspaces(baseRoot, accountRootForUser(user), (dir) => [...sessMap.values()].find(r => r.dir === dir)?.owner, userFor)
          .filter(e => e.user === user || (user === "operator" && e.user === undefined)),
        // Sayfa ile model aracı AYNI doğrulamayı kullanır: sahiplik denetimi olmadan
        // başka hesabın dizini devralınabilirdi (hesaplar arası veri sızması).
        adopt: (user: string, rel: string) => {
          const target = accountRootForUser(user);
          const entries = scanWorkspaces(baseRoot, target, (dir) => [...sessMap.values()].find(r => r.dir === dir)?.owner, userFor);
          const msg = htWorkspace({ base: baseRoot, current: target, user, entries: () => entries }, { action: "adopt", dir: rel });
          audit.write({ ev: "workspace_adopt", user, from: rel, to: pathBase(target) });
          return msg.replace(/^WORKSPACE adopt /, `${rel} → ${pathBase(target)}: `);
        },
      },
    } : {}),
  });

  /** Sahip (owner) -> ayar kullanıcısı. Ayarlar hesap düzeyinde tutulur. */
  const userFor = (owner: string): string => {
    const l = /^local:(.+)$/.exec(owner);
    if (l) return l[1];
    if (owner === "static") return "operator";
    const g = /^grant:(.+)$/.exec(owner);
    if (g) return settingsStore.loginForGrant(g[1]) ?? "operator";
    return "public";
  };

  /** Kullanıcı ayarlarını politikaya uygula: kapalı ağ, allowlist, izinli komutlar. */
  const policyFor = (owner: string): Policy => {
    const user = userFor(owner);
    const us = settingsStore.get(user);
    let p: Policy = policy;
    const shell = { ...policy.shell };
    // `custom` altında operatör listesi, kullanıcının yalnızca daraltabileceği bir üst sınırdır; yerleşik profiller eski davranışını korur.
    if (us.allowlistEnabled && us.allowedCommands.length) shell.allowCommands = policy.custom ? narrowAllowCommands(policy.shell.allowCommands, us.allowedCommands) : us.allowedCommands;
    const net = { ...policy.net };
    if (!us.networkEnabled) { net.enabled = false; }
    // Liste boşsa kısıt uygulanmaz (komut allowlist'i ile simetrik): yalnız komut listesi doldurulunca
    // ht_shell'in HTTPS egress'i kapanıp kabuk tümden kilitlenmesin.
    else if (us.allowlistEnabled && us.allowedUrls.length) {
      // Joker içeren girdiler olduğu gibi (şema/yol ayıklanıp) tutulur: "*", "*.github.com", "api*.example.com".
      const userDomains = us.allowedUrls.map(u => {
        const raw = String(u ?? "").trim();
        if (!raw) return "";
        if (raw.includes("*") || raw.includes("?")) return raw.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").replace(/\/.*$/, "").toLowerCase();
        try { return new URL(raw.includes("://") ? raw : `https://${raw}`).hostname; } catch { return raw; }
      }).filter(Boolean);
      net.allowDomains = policy.custom ? narrowAllowDomains(policy.net.allowDomains, userDomains) : userDomains;
      net.requireAllowDomains = true;
    }
    p = { ...policy, shell, net };
    return p;
  };

  const connectPage = (req: http.IncomingMessage, res: http.ServerResponse, path: string, key: string) => {
    const origin = oauth.origin(req);
    const base = key ? `${origin}/c/${key}` : `${origin}/mcp`;
    const others = key ? `${origin}/mcp` : "";
    const html = uiPage({
      title: "hardtools — bağlan",
      subtitle: "MCP",
      css: "textarea{height:3.4rem;font:13px ui-monospace,monospace}code{word-break:break-all}li{margin:.4rem 0}",
      actions: `<a class="btn ghost" href="${origin}/settings">Ayarlar</a>`,
      body: `<h1>hardtools MCP</h1>
<p>Claude → <strong>Ayarlar → Bağlayıcılar → Özel bağlayıcı ekle</strong>. ChatGPT → <strong>Geliştirici modu açıkken Ayarlar → Bağlayıcılar → Özel bağlayıcı ekle</strong>. Aşağıdaki adresi yapıştır ve <strong>Ekle</strong>'ye bas.</p>
<div class="card"><textarea readonly onclick="this.select()">${esc(base)}</textarea></div>
<ol><li>Ad: <code>hardtools</code></li><li>Uzak MCP sunucu adresi: <code>${esc(base)}</code></li>${others ? `<li>Anahtar gerekmez; bu adres yalnızca sınırlı araçları açar. Tam yetki için <code>/c/&lt;anahtar&gt;</code> adresini kullan.</li>` : `<li>Bu adres anahtarın kendisidir: paylaşma.</li>`}</ol>
<p class="muted">Bağlandıktan sonra araçlar sohbette görünür. Sunucu düşerse <code>/healthz</code> izleyicisi ve konteyner gözcüsü yeniden başlatır.</p>
${path !== "/connect" ? `<p class="muted"><a href="${origin}/connect">bağlanma sayfası</a> · <a href="${origin}/settings">ayarlar</a></p>` : ""}`,
    });
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer", "x-frame-options": "DENY", "x-content-type-options": "nosniff", "content-security-policy": PAGE_CSP });
    res.end(html);
  };

  // Takılma bekçisi: olay döngüsü 30 sn durursa süreç işe yaramaz ama
  // TCP denetiminde hâlâ canlı görünebilir; bu yüzden çıkar ve kapsayıcı denetleyicisinin / Fly'ın yeniden başlatmasına izin ver.
  let last = Date.now();
  let stalls = 0; // iki ölçüm üst üste kilitlenirse çık: kısa bir donma (host taşıması, CPU kıtlığı) yeniden başlatma sebebi olmasın
  setInterval(() => {
    const now = Date.now(), lag = now - last - 5000;
    last = now;
    if (lag > 30_000) {
      stalls += 1;
      console.error(`[hardtools] watchdog: event loop stalled ${Math.round(lag / 1000)}s (${stalls}/2)`);
      if (stalls >= 2) { console.error("[hardtools] watchdog: exiting for a restart"); audit.write({ ev: "watchdog_exit", lag_ms: lag }); process.exit(1); }
    } else stalls = 0;
  }, 5000).unref();

  srv.listen(port, host, () => console.error(`[hardtools] HTTP listening on http://${host}:${port}/mcp (Claude veya ChatGPT için önüne TLS sonlandıran bir ters vekil/tünel koyun; claude.ai ve ChatGPT bağlayıcı pencereleri için OAuth etkin)`));
}

main().catch((e) => { console.error("[hardtools] fatal:", (e as Error).message); process.exit(1); });
