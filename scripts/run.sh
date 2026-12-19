cat > ~/run-hardtools.sh <<'EOF'
#!/usr/bin/env bash
set -u
REPO=/workspaces/hardtools
PORT=8787
HOME_DIR="$HOME/.hardtools"
DATA="$HOME_DIR/data"
WORK=/workspaces/hardtools-work   # home, config ve audit dizinlerinden ayrı çalışma alanı
TOKEN_FILE="$HOME_DIR/http.token"
CID_FILE="$HOME_DIR/github-client-id"
LOG=/tmp/hardtools-server.log
SERVER_PID=""
CLEAR_ON_EXIT=0

die() { echo "HATA: $*"; exit 1; }

cleanup() {
  trap - EXIT
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  pkill -f "bundle/index.js" 2>/dev/null
  gh codespace ports visibility ${PORT}:private -c "$CODESPACE_NAME" >/dev/null 2>&1
  unset HARDTOOLS_HTTP_TOKEN PUBLIC_BASE_URL HARDTOOLS_OAUTH_GITHUB_CLIENT_ID HARDTOOLS_OAUTH_ALLOWED_LOGINS
  [ "$CLEAR_ON_EXIT" = 1 ] && { clear; echo "Sunucu durduruldu, port Private. Log: $LOG"; }
}

[ -n "${CODESPACE_NAME:-}" ] || die "Bu script yalnızca Codespace içinde çalışır."
[ -d "$REPO" ] || die "Repo bulunamadı: $REPO"
cd "$REPO"
[ -f build-bundle.mjs ] || die "build-bundle.mjs yok, doğru repoda mısın?"

# 1) Bağımlılıklar
if [ ! -d node_modules ]; then
  echo "Bağımlılıklar kuruluyor..."
  { npm ci || npm install; } >/tmp/hardtools-npm.log 2>&1 || { tail -20 /tmp/hardtools-npm.log; die "npm kurulumu başarısız."; }
fi

# 2a) origin() yaması (tünelin yeniden yazdığı Host yerine PUBLIC_BASE_URL)
if ! grep -q "PUBLIC_BASE_URL" src/oauth.ts; then
  sed -i '/^  origin(req: http.IncomingMessage): string {$/a\    const fixed = (process.env.PUBLIC_BASE_URL ?? "").trim().replace(/[/]+$/, "");\n    if (fixed) return fixed;' src/oauth.ts
  grep -q "PUBLIC_BASE_URL" src/oauth.ts || die "src/oauth.ts yamalanamadı (origin() imzası farklı olabilir)."
  echo "origin() yamalandı."
fi

# 2b) Tünel Origin'i https://localhost:<port> olarak yeniden yazıyor; PUBLIC_BASE_URL varken bunu da kabul et
python3 - <<'PY' || die "src/index.ts yamalanamadı (beklenen satır bulunamadı)."
import sys
p = "src/index.ts"
s = open(p, encoding="utf8").read()
orig = 'if (req.headers.origin && !sameOrigin && !tokenProtected) return send(403, "browser origins are not allowed");'
new1 = 'const tunnelOrigin = Boolean(process.env.PUBLIC_BASE_URL) && req.headers.origin === `https://localhost:${port}`;'
new2 = 'if (req.headers.origin && !sameOrigin && !tokenProtected && !tunnelOrigin) return send(403, `browser origins are not allowed (got ${req.headers.origin}, want ${oauth.origin(req)})`);'
if "tunnelOrigin" in s:
    print("index.ts zaten yamalı"); sys.exit(0)
lines = s.split("\n"); ind = "      "
for i, l in enumerate(lines):
    if "const nullAuth" in l and i + 1 < len(lines):
        lines[i:i+2] = [ind + new1, ind + new2]
        open(p, "w", encoding="utf8").write("\n".join(lines)); print("index.ts yamalandı"); sys.exit(0)
if orig in s:
    open(p, "w", encoding="utf8").write(s.replace(orig, new1 + "\n" + ind + new2)); print("index.ts yamalandı"); sys.exit(0)
sys.exit(1)
PY

# 3) Derle ve yamaların bundle'a girdiğini doğrula
node build-bundle.mjs >/tmp/hardtools-build.log 2>&1 || { tail -20 /tmp/hardtools-build.log; die "Build başarısız."; }
[ "$(grep -c PUBLIC_BASE_URL bundle/index.js)" -ge 1 ] || die "origin() yaması bundle'a girmedi."
[ "$(grep -c tunnelOrigin bundle/index.js)" -ge 1 ] || die "Origin yaması bundle'a girmedi."

# 4) Token (kalıcı, 600) ve veri dizinleri
umask 077
mkdir -p "$HOME_DIR" "$DATA/state" "$DATA/audit"
mkdir -p "$WORK" 2>/dev/null || { sudo mkdir -p "$WORK" && sudo chown "$(id -u):$(id -g)" "$WORK"; } || die "Çalışma alanı oluşturulamadı: $WORK"
[ -s "$TOKEN_FILE" ] || openssl rand -hex 32 > "$TOKEN_FILE"
chmod 600 "$TOKEN_FILE"

# 4b) GitHub OAuth App Client ID (ilk seferde sorulur, boş bırakırsan yalnızca token ile devam)
if [ ! -s "$CID_FILE" ]; then
  read -rp "GitHub OAuth App Client ID (boş = GitHub girişi yok): " CID
  [ -n "${CID:-}" ] && printf '%s' "$CID" > "$CID_FILE"
fi

export HARDTOOLS_HTTP_TOKEN="$(cat "$TOKEN_FILE")"
export HARDTOOLS_PROFILE=balanced
export HARDTOOLS_ROOTS="$WORK"
export HARDTOOLS_STATE_DIR="$DATA/state"
export HARDTOOLS_AUDIT_DIR="$DATA/audit"
export HARDTOOLS_HTTP_ALLOW_LOCAL_TOOLS=1          # yazma + kabuk (kapatmak için bu satırı sil)
export PUBLIC_BASE_URL="https://${CODESPACE_NAME}-${PORT}.${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}"
if [ -s "$CID_FILE" ]; then
  [ -n "${GITHUB_USER:-}" ] || die "GITHUB_USER tanımsız, izinli GitHub kullanıcısı belirlenemedi."
  export HARDTOOLS_OAUTH_GITHUB_CLIENT_ID="$(cat "$CID_FILE")"
  ALLOWED_LOGINS="$GITHUB_USER"
  [ -s "$HOME_DIR/allowed-logins" ] && ALLOWED_LOGINS="$ALLOWED_LOGINS,$(grep -E '^[A-Za-z0-9-]+$' "$HOME_DIR/allowed-logins" | paste -sd, -)"
  export HARDTOOLS_OAUTH_ALLOWED_LOGINS="$ALLOWED_LOGINS"   # Codespace sahibi + ~/.hardtools/allowed-logins
fi

# 5) Sunucu (bundan sonra Ctrl+C / çıkışta temizlik çalışır)
trap 'exit 130' INT TERM
trap cleanup EXIT
pkill -f "bundle/index.js" 2>/dev/null; sleep 1
node bundle/index.js --http --port "$PORT" >"$LOG" 2>&1 &
SERVER_PID=$!
for i in $(seq 1 20); do
  curl -s -m 2 -o /dev/null "http://127.0.0.1:${PORT}/healthz" && break
  kill -0 "$SERVER_PID" 2>/dev/null || { echo "Sunucu başlamadı:"; tail -20 "$LOG"; exit 1; }
  sleep 1
done

# 6) Port Public + tünel doğrulaması
gh codespace ports visibility ${PORT}:public -c "$CODESPACE_NAME" >/dev/null 2>&1
CODE=000
for i in 1 2 3 4 5; do
  sleep 2
  CODE=$(curl -s -m 10 -o /dev/null -w "%{http_code}" "${PUBLIC_BASE_URL}/.well-known/oauth-protected-resource")
  [ "$CODE" = "200" ] && break
done
if [ "$CODE" = "200" ]; then TUNNEL="OK"; else TUNNEL="SORUN (HTTP $CODE): Bağlantı Noktaları sekmesinde 8787'yi elle Public yap"; fi

# 7) Claude'u ve ChatGPT'yi kendi tarayıcında aç
[ -n "${BROWSER:-}" ] && "$BROWSER" "https://claude.ai" >/dev/null 2>&1 &
[ -n "${BROWSER:-}" ] && "$BROWSER" "https://chatgpt.com" >/dev/null 2>&1 &

CLEAR_ON_EXIT=1
clear
echo "Bağdaştırıcı URL'si : ${PUBLIC_BASE_URL}/mcp"
echo "Tünel               : $TUNNEL"
if [ -s "$CID_FILE" ]; then echo "Giriş               : GitHub (yalnızca ${GITHUB_USER}) veya token"; else echo "Giriş               : yalnızca token"; fi
echo "Access token        : $(cat "$TOKEN_FILE")"
echo
echo "Claude > Eklentiler > bağdaştırıcıyı (eskisi varsa sil) yukarıdaki URL ile ekle."
echo "Bağlan'a bas, açılan sayfadaki adımları izle."
echo "Durdurmak için Ctrl+C (port Private'a döner)."
wait "$SERVER_PID"
EOF
chmod +x ~/run-hardtools.sh && ~/run-hardtools.sh