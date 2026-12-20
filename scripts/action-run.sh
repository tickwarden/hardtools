#!/usr/bin/env bash
# hardtools bileşik action'ının (action.yml) tek çalışma betiği.
# mode: http (yerel MCP sunucusu) | stdio (istemcinin başlatacağı yapılandırma) | check (sürüm) | stop.
# Tüm girdiler HT_* ortam değişkenleriyle gelir; hiçbiri komut satırına yazılmaz.
# Token ve yönetici anahtarı çıktıya ya da günlüğe yazılmaz; yalnızca 0600 dosyalara konur.
set -euo pipefail
umask 077

die() { echo "::error::$*" >&2; exit 1; }
out() { printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"; }

: "${HT_ACTION_PATH:?action yolu yok}" "${RUNNER_TEMP:?RUNNER_TEMP yok}" "${GITHUB_OUTPUT:?GITHUB_OUTPUT yok}"

MODE="${HT_MODE:-http}"
PORT="${HT_PORT:-8787}"
PROFILE="${HT_PROFILE:-balanced}"
TERM_LEVEL="${HT_TERMINAL_LEVEL:-normal}"
TERM_DOMAINS="${HT_TERMINAL_DOMAINS:-}"
ALLOW_LOCAL="${HT_ALLOW_LOCAL_TOOLS:-false}"
ALLOW_HTTPS="${HT_ALLOW_WORKSPACE_HTTPS:-false}"
TUNNEL="${HT_TUNNEL:-none}"
OPERATOR="${HT_OPERATOR_TOKEN:-}"

BUNDLE="$HT_ACTION_PATH/bundle/index.js"
STATE="$RUNNER_TEMP/hardtools-action"
ENV_FILE="$STATE/node.env"
LOG="$STATE/node.log"
PID_FILE="$STATE/node.pid"
CF_LOG="$STATE/cloudflared.log"
CF_PID_FILE="$STATE/cloudflared.pid"
TOKEN_FILE="$STATE/http.token"
MCP_FILE="$STATE/mcp.json"
CURL_CFG="$STATE/auth.curl"
mkdir -p -m 700 "$STATE"

stop_pid() {
  local f="$1" pid
  [ -f "$f" ] || return 0
  pid="$(cat "$f")"
  if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
    kill -9 "$pid" 2>/dev/null || true
    echo "Süreç durduruldu: $pid"
  fi
  rm -f "$f"
}

if [ "$MODE" = stop ]; then
  stop_pid "$PID_FILE"
  stop_pid "$CF_PID_FILE"
  rm -f "$TOKEN_FILE" "$CURL_CFG"
  exit 0
fi

case "$MODE" in http|stdio|check) ;; *) die "mode geçersiz: $MODE (http | stdio | check | stop)";; esac
[ -f "$BUNDLE" ] || die "bundle yok: $BUNDLE (action deposu eksik ya da sürüm bundle içermiyor)"

VERSION="$(node "$BUNDLE" --version 2>/dev/null)" || die "bundle çalıştırılamadı"
out version "$VERSION"
if [ "$MODE" = check ]; then
  echo "hardtools $VERSION: bundle çalışıyor."
  exit 0
fi

[[ "$PORT" =~ ^[0-9]+$ ]] && (( PORT >= 1024 && PORT <= 65535 )) || die "port 1024–65535 olmalı"
case "$PROFILE" in balanced|strict|open) ;; *) die "profile geçersiz: $PROFILE (balanced | strict | open)";; esac
case "$TERM_LEVEL" in normal|custom|root) ;; *) die "terminal_level geçersiz: $TERM_LEVEL";; esac
case "$TUNNEL" in none|cloudflare) ;; *) die "tunnel geçersiz: $TUNNEL (none | cloudflare)";; esac
case "$ALLOW_LOCAL" in true|false) ;; *) die "allow_local_tools true veya false olmalı";; esac
case "$ALLOW_HTTPS" in true|false) ;; *) die "allow_workspace_https true veya false olmalı";; esac
if [ "$TERM_LEVEL" = root ] && [ "$PROFILE" != open ]; then die "terminal_level=root yalnız profile=open ile kullanılabilir"; fi
if [ "$ALLOW_LOCAL" = true ] && [ "$PROFILE" = strict ]; then die "strict profilinde yerel araçlar çalışmaz; profili balanced yapın ya da allow_local_tools'u kapatın"; fi

# Çalışma alanı: verilmediyse boş, geçici bir dizin (ana makinede başka hiçbir yol görünmez).
if [ -n "${HT_WORKSPACE:-}" ]; then
  [[ "$HT_WORKSPACE" = /* && -d "$HT_WORKSPACE" ]] || die "workspace mutlak ve mevcut bir dizin olmalı"
  ROOTS="$HT_WORKSPACE"
else
  # Durum dosyalarının (token, env) DIŞINDA: MCP araçları bunlara erişemesin.
  ROOTS="$RUNNER_TEMP/hardtools-workspace"
  mkdir -p -m 700 "$ROOTS"
fi

if [ "$MODE" = stdio ]; then
  [ "$ALLOW_LOCAL" = true ] && echo "::warning::stdio kipinde araçlar runner kullanıcısının yetkileriyle çalışır."
  jq -n --arg b "$BUNDLE" --arg p "$PROFILE" --arg r "$ROOTS" --arg tl "$TERM_LEVEL" --arg td "$TERM_DOMAINS" \
    '{mcpServers:{hardtools:{type:"stdio",command:"node",args:[$b],
      env:({HARDTOOLS_PROFILE:$p,HARDTOOLS_ROOTS:$r,HARDTOOLS_TERMINAL_LEVEL:$tl}
        + (if $td == "" then {} else {HARDTOOLS_TERMINAL_ALLOW_DOMAINS:$td} end))}}}' >"$MCP_FILE"
  out mcp_config "$MCP_FILE"
  echo "stdio yapılandırması hazır: $MCP_FILE"
  exit 0
fi

# ---- http ----
if [ -n "${HT_HTTP_TOKEN:-}" ]; then TOKEN="$HT_HTTP_TOKEN"; else TOKEN="$(openssl rand -hex 32)"; fi
[ "${#TOKEN}" -ge 32 ] || die "http_token en az 32 karakter olmalı (boş bırakırsanız rastgele üretilir)"
echo "::add-mask::$TOKEN"
if [ -n "$OPERATOR" ]; then
  echo "::add-mask::$OPERATOR"
  [ "${#OPERATOR}" -ge 16 ] || echo "::warning::operator_token 16 karakterden kısa; sunucu yönetici panelini kapalı tutar."
fi
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then die "port $PORT zaten dinleniyor"; fi

PUBLIC_URL=""
HOSTS="127.0.0.1:$PORT,localhost:$PORT"
if [ "$TUNNEL" = cloudflare ]; then
  # Sabit sürüm + checksum (scripts/… ile aynı değerler: hardtools-mcp.yml serve işi).
  CF_VER="2026.8.1"
  CF_SHA="98d8eadbfdf8c7ec994e08260599c9be991e7833c746f98692b18bdf71c9b9dc"
  cf="$RUNNER_TEMP/cloudflared"
  if [ ! -x "$cf" ]; then
    curl -fsSL --retry 3 -o "$cf" "https://github.com/cloudflare/cloudflared/releases/download/${CF_VER}/cloudflared-linux-amd64"
    echo "$CF_SHA  $cf" | sha256sum -c -
    chmod +x "$cf"
  fi
  rm -f "$CF_LOG"
  setsid nohup "$cf" tunnel --no-autoupdate --url "http://127.0.0.1:$PORT" >"$CF_LOG" 2>&1 &
  echo $! >"$CF_PID_FILE"
  for _ in $(seq 1 60); do
    PUBLIC_URL="$(grep -oE 'https://[a-z0-9-]+\.trycloudflare\.com' "$CF_LOG" | head -n1 || true)"
    [ -n "$PUBLIC_URL" ] && break
    kill -0 "$(cat "$CF_PID_FILE")" 2>/dev/null || die "cloudflared çöktü"
    sleep 1
  done
  [ -n "$PUBLIC_URL" ] || die "tünel adresi 60 sn içinde alınamadı"
  HOSTS="$HOSTS,${PUBLIC_URL#https://}"
  echo "::warning::Tünel AÇIK: bu adres internete açıktır; her çağrı bearer token ister."
fi

LOCAL_ENDPOINT="http://127.0.0.1:$PORT/mcp"
ENDPOINT="$LOCAL_ENDPOINT"
[ -n "$PUBLIC_URL" ] && ENDPOINT="$PUBLIC_URL/mcp"

printf '%s' "$TOKEN" >"$TOKEN_FILE"
{
  printf 'export HARDTOOLS_HTTP_TOKEN=%q\n' "$TOKEN"
  printf 'export HARDTOOLS_ALLOWED_HOSTS=%q\n' "$HOSTS"
  printf 'export HARDTOOLS_PROFILE=%q\n' "$PROFILE"
  printf 'export HARDTOOLS_ROOTS=%q\n' "$ROOTS"
  printf 'export HARDTOOLS_TERMINAL_LEVEL=%q\n' "$TERM_LEVEL"
  [ -z "$TERM_DOMAINS" ] || printf 'export HARDTOOLS_TERMINAL_ALLOW_DOMAINS=%q\n' "$TERM_DOMAINS"
  printf 'export HARDTOOLS_HTTP_ALLOW_LOCAL_TOOLS=%q\n' "$([ "$ALLOW_LOCAL" = true ] && echo 1 || echo 0)"
  printf 'export HARDTOOLS_WORKSPACE_HTTPS=%q\n' "$([ "$ALLOW_HTTPS" = true ] && [ "$ALLOW_LOCAL" = true ] && echo 1 || echo 0)"
  [ -z "$PUBLIC_URL" ] || printf 'export HARDTOOLS_INVITE_ORIGIN=%q\n' "$PUBLIC_URL"
  [ -z "$OPERATOR" ] || printf 'export HARDTOOLS_OPERATOR_TOKEN=%q\n' "$OPERATOR"
  printf 'unset HARDTOOLS_CONFIG\n'
} >"$ENV_FILE"

rm -f "$LOG"
(
  # shellcheck disable=SC1090
  . "$ENV_FILE"
  cd "$HARDTOOLS_ROOTS"
  setsid node "$BUNDLE" --http --host 127.0.0.1 --port "$PORT" --profile "$HARDTOOLS_PROFILE" >>"$LOG" 2>&1 &
  echo $! >"$PID_FILE"
)
NODE_PID="$(cat "$PID_FILE")"

ready=0
for _ in $(seq 1 60); do
  if ! kill -0 "$NODE_PID" 2>/dev/null; then
    # Yalnız hata satırları; davet bağlantısı gizlenir.
    grep -iE 'fatal|error' "$LOG" | sed -E 's#/invite/[^ ]*#/invite/<gizli>#g' | head -n 5 >&2 || true
    die "MCP sunucusu çöktü"
  fi
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 "$LOCAL_ENDPOINT" || true)"
  if [ "$code" = 401 ]; then ready=1; break; fi
  sleep 1
done
[ "$ready" = 1 ] || die "sunucu 60 sn içinde hazır olmadı"

# Kimlikli başlatma: token doğru mu, MCP yanıt veriyor mu?
printf 'header = "authorization: Bearer %s"\n' "$TOKEN" >"$CURL_CFG"
init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"hardtools-action","version":"1"}}}'
resp="$(curl -fsS --max-time 15 -K "$CURL_CFG" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' --data "$init" "$LOCAL_ENDPOINT")" || die "MCP başlatma (initialize) başarısız"
grep -q serverInfo <<<"$resp" || die "MCP yanıtında serverInfo yok"

if [ -n "$PUBLIC_URL" ]; then
  ext=0
  for _ in $(seq 1 60); do
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 "$ENDPOINT" || true)"
    if [ "$code" = 401 ]; then ext=1; break; fi
    kill -0 "$NODE_PID" 2>/dev/null || die "MCP sunucusu dış doğrulama sırasında çöktü"
    sleep 2
  done
  [ "$ext" = 1 ] || die "tünel 2 dk içinde dışarıdan yanıt vermedi"
fi

jq -n --arg u "$ENDPOINT" --arg t "$TOKEN" \
  '{mcpServers:{hardtools:{type:"http",url:$u,headers:{Authorization:("Bearer "+$t)}}}}' >"$MCP_FILE"

out endpoint "$ENDPOINT"
out public_url "$PUBLIC_URL"
out token_file "$TOKEN_FILE"
out mcp_config "$MCP_FILE"
echo "hardtools $VERSION hazır: $ENDPOINT"
echo "Token dosyası: $TOKEN_FILE (çıktıda gösterilmez). Durdurmak için mode: stop."
