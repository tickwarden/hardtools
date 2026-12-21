#!/usr/bin/env bash
# Hardtools MCP'yi Fly.io'da 7/24 çalışacak şekilde kurar.
# Gizli değer üretir ama ekrana basmaz; hiçbir token depoya yazılmaz.
#
# Kullanım:
#   bash deploy/fly/deploy.sh                       # hardtools-mcp.fly.dev
#   bash deploy/fly/deploy.sh --domain mcp.ornek.dev
#   bash deploy/fly/deploy.sh --app baska-ad --region ams --size 3
#   bash deploy/fly/deploy.sh --readwrite           # izole kabuk yerine yalnız yazma
set -euo pipefail

APP="hardtools-mcp"
REGION="fra"
SIZE="3"
DOMAIN=""
CONFIG="/etc/hardtools/config.json"
CONFIG_OVERRIDE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --app) APP="${2:?}"; shift 2 ;;
    --region) REGION="${2:?}"; shift 2 ;;
    --size) SIZE="${2:?}"; shift 2 ;;
    --domain) DOMAIN="${2:?}"; shift 2 ;;
    --readwrite) CONFIG_OVERRIDE="/etc/hardtools/config-readwrite.json"; shift ;;
    -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
    *) echo "bilinmeyen argüman: $1" >&2; exit 2 ;;
  esac
done

command -v flyctl >/dev/null 2>&1 || { echo "flyctl gerekli: https://fly.io/docs/flyctl/install/" >&2; exit 1; }
# flyctl Docker baglamini config dosyasinin klasorunden alir; config depo kokunde olmali.
cd "$(cd "$(dirname "$0")/../.." && pwd)"
[ -f fly.toml ] || { echo "fly.toml bulunamadi (depo koku)" >&2; exit 1; }
flyctl auth whoami >/dev/null 2>&1 || { echo "önce 'flyctl auth login' (cihaz akışı) çalıştır" >&2; exit 1; }

echo "== uygulama ve hacim"
flyctl apps create "$APP" 2>/dev/null || echo "uygulama zaten var: $APP"
if ! flyctl volumes list -a "$APP" 2>/dev/null | grep -q "hardtools_data"; then
  flyctl volumes create hardtools_data --region "$REGION" --size "$SIZE" --yes -a "$APP"
fi

echo "== gizli değerler"
if ! flyctl secrets list -a "$APP" 2>/dev/null | grep -q "HARDTOOLS_HTTP_TOKEN"; then
  TOKEN="$(openssl rand -hex 32)"
  install -m 600 /dev/null deploy/fly/.env.local
  printf 'HARDTOOLS_HTTP_TOKEN=%s\n' "$TOKEN" > deploy/fly/.env.local
  flyctl secrets set HARDTOOLS_HTTP_TOKEN="$TOKEN" -a "$APP" >/dev/null
  unset TOKEN
  echo "yeni bearer token deploy/fly/.env.local dosyasına yazıldı (0600). Parola yöneticine taşı."
else
  echo "HARDTOOLS_HTTP_TOKEN zaten tanımlı; korunuyor (aynı değeri yeniden üretmiyoruz)."
fi

# Yönetici paneli anahtarı: ortamda ya da deploy/fly/.env.operator içinde tanımlıysa
# Fly secrets'a geçirilir (değer ekrana basılmaz). Yoksa panel otomatik AÇILMAZ —
# /operator sayfasının gösterdiği manuel yol izlenir. "Token var ama panel kapalı"
# sorunu: token süreçte değilmiş demektir; buradan geçer.
OP_FILE="deploy/fly/.env.operator"
if [ -f "$OP_FILE" ]; then
  set -a; . "$OP_FILE"; set +a
fi
if [ -n "${HARDTOOLS_OPERATOR_TOKEN:-}" ]; then
  flyctl secrets set HARDTOOLS_OPERATOR_TOKEN="$HARDTOOLS_OPERATOR_TOKEN" -a "$APP" >/dev/null
  echo "HARDTOOLS_OPERATOR_TOKEN Fly secrets'a yazıldı (değer ekrana basılmadı); makine yeniden başlar."
elif flyctl secrets list -a "$APP" 2>/dev/null | grep -q "HARDTOOLS_OPERATOR_TOKEN"; then
  echo "HARDTOOLS_OPERATOR_TOKEN zaten tanımlı; korunuyor."
else
  echo "HARDTOOLS_OPERATOR_TOKEN yok; /operator yönetici paneli kapalı kalacak. Açmak için:"
  echo "  HARDTOOLS_OPERATOR_TOKEN=\"\$(openssl rand -hex 24)\" bash deploy/fly/deploy.sh"
  echo "  ya da deploy/fly/.env.operator içine HARDTOOLS_OPERATOR_TOKEN=... yaz (gitignore'lu)."
fi

HOSTS="$APP.fly.dev,127.0.0.1:8787"
[ -n "$DOMAIN" ] && HOSTS="$HOSTS,$DOMAIN"
flyctl secrets set HARDTOOLS_ALLOWED_HOSTS="$HOSTS" -a "$APP" >/dev/null
if [ -n "$CONFIG_OVERRIDE" ]; then
  flyctl secrets set HARDTOOLS_CONFIG="$CONFIG_OVERRIDE" -a "$APP" >/dev/null
  echo "kabuk kapalı yapılandırma seçildi: $CONFIG_OVERRIDE"
fi

# GitHub ile giriş (önerilen): dört değer ortamda ya da deploy/fly/.env.github içinde.
# Dosya 0600 olmalı ve depoya girmez. Tanımlıysa /authorize token formu yerine GitHub'a gider.
GH_FILE="deploy/fly/.env.github"
if [ -f "$GH_FILE" ]; then
  set -a; . "$GH_FILE"; set +a
fi
if [ -n "${HARDTOOLS_OAUTH_GITHUB_CLIENT_ID:-}" ]; then
  if [ -z "${HARDTOOLS_OAUTH_ALLOWED_LOGINS:-}${HARDTOOLS_OAUTH_ALLOWED_EMAILS:-}" ]; then
    echo "GitHub girişi: HARDTOOLS_OAUTH_ALLOWED_LOGINS/EMAILS boş; her giriş reddedilirdi. Durduruldu." >&2
    exit 1
  fi
  flyctl secrets set HARDTOOLS_OAUTH_GITHUB_CLIENT_ID="$HARDTOOLS_OAUTH_GITHUB_CLIENT_ID" -a "$APP" >/dev/null
  # Sır opsiyonel: verilirse tarayıcı yönlendirmeli akış, verilmezse device flow.
  if [ -n "${HARDTOOLS_OAUTH_GITHUB_CLIENT_SECRET:-}" ]; then
    flyctl secrets set HARDTOOLS_OAUTH_GITHUB_CLIENT_SECRET="$HARDTOOLS_OAUTH_GITHUB_CLIENT_SECRET" -a "$APP" >/dev/null
  fi
  if [ -n "${HARDTOOLS_OAUTH_ALLOWED_LOGINS:-}" ]; then
    flyctl secrets set HARDTOOLS_OAUTH_ALLOWED_LOGINS="$HARDTOOLS_OAUTH_ALLOWED_LOGINS" -a "$APP" >/dev/null
  fi
  if [ -n "${HARDTOOLS_OAUTH_ALLOWED_EMAILS:-}" ]; then
    flyctl secrets set HARDTOOLS_OAUTH_ALLOWED_EMAILS="$HARDTOOLS_OAUTH_ALLOWED_EMAILS" -a "$APP" >/dev/null
  fi
  echo "GitHub ile giriş açık ($([ -n "${HARDTOOLS_OAUTH_GITHUB_CLIENT_SECRET:-}" ] && echo "yönlendirme + istemci sırrı" || echo "device flow — istemci sırrı gerekmez; OAuth App'te 'Enable Device Flow' işaretli olmalı"))."
  echo "OAuth App callback (yalnız yönlendirme akışında gerekir): https://${DOMAIN:-$APP.fly.dev}/oauth/github/callback"
  echo "İzin listesi: ${HARDTOOLS_OAUTH_ALLOWED_LOGINS:-}${HARDTOOLS_OAUTH_ALLOWED_EMAILS:-}"
else
  echo "GitHub girişi tanımlı değil: /authorize token formunu gösterir."
  echo "Açmak için: deploy/fly/.env.github (örnek: deploy/fly/.env.github.example) ya da ortam değişkenleri."
fi

echo "== dağıtım (7/24: auto_stop kapalı, min_machines_running=1)"
flyctl deploy -a "$APP" --config fly.toml --ha=false

if [ -n "$DOMAIN" ]; then
  echo "== özel alan adı sertifikası"
  flyctl certs add "$DOMAIN" -a "$APP" || echo "sertifika zaten istenmiş olabilir"
  echo "Aşağıdaki DNS kayıtlarını alan adı sağlayıcında oluştur:"
  flyctl certs show "$DOMAIN" -a "$APP" || true
fi

echo "== doğrulama"
echo -n "fly.dev sağlık: "; curl -fsS "https://$APP.fly.dev/healthz" || echo "(ilk açılışta 20 sn sürebilir)"
echo
[ -n "$DOMAIN" ] && { echo -n "$DOMAIN sağlık: "; curl -fsS "https://$DOMAIN/healthz" || echo "(sertifika/DNS beklemede olabilir)"; echo; }
echo "Claude veya ChatGPT bağdaştırıcısı için adres: https://${DOMAIN:-$APP.fly.dev}/mcp"
if [ -n "${HARDTOOLS_OAUTH_GITHUB_CLIENT_ID:-}" ]; then
  echo "Giriş akışını dene: https://${DOMAIN:-$APP.fly.dev}/authorize (GitHub'a yönlenmeli)"
fi
