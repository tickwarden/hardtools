#!/bin/sh
# Hardtools MCP — Cloud Run deployment script.
#
# Gereksinimler:
#   - gcloud CLI (gcloud auth login --no-launch-browser)
#   - Google Cloud project (gcloud config set project YOUR_PROJECT)
#   - run.googleapis.com, cloudbuild.googleapis.com, artifactregistry.googleapis.com
#
# Kullanım:
#   ./deploy/cloudrun/deploy.sh                      # secure (no public)
#   ./deploy/cloudrun/deploy.sh --public             # claude.ai connector için açık
#   ./deploy/cloudrun/deploy.sh --region europe-west1
#
# --public ile deploy edildiğinde sunucu HARDTOOLS_PUBLIC=open + HARDTOOLS_PUBLIC_TOOLS=safe
# ile başlar: giriş gerektirmeyen, sadece okuma araçları açıktır. Daha kapsamlı erişim için
# OAuth (GitHub) yapılandırması gerekir.
set -eu

SERVICE_NAME="${SERVICE_NAME:-mcp-sunucum}"
REGION="${REGION:-us-central1}"
PUBLIC=0

for arg in "$@"; do
  case "$arg" in
    --public) PUBLIC=1 ;;
    --region=*) REGION="${arg#--region=}" ;;
    --region) shift; REGION="$1" ;;
    *) echo "Bilinmeyen argüman: $arg" >&2; exit 2 ;;
  esac
done

echo "[cloudrun] Cloud Run deployment başlatılıyor: service=$SERVICE_NAME region=$REGION"

# Gerekli servisleri etkinleştir
echo "[cloudrun] Gerekli servisler etkinleştiriliyor..."
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com 2>/dev/null || true

# Artifact Registry'yi otomatik oluştur (gcloud run deploy --source . otomatik yapar ama
# henüz yoksa explicit oluşturmak güvenli).
echo "[cloudrun] Artifact Registry doğrulanıyor..."
gcloud artifacts repositories create hardtools-mcp \
  --repository-format=docker \
  --location="$REGION" \
  --description="Hardtools MCP container images" 2>/dev/null || true

# Deploy
if [ "$PUBLIC" = 1 ]; then
  echo "[cloudrun] PUBLIC mode: --allow-unauthenticated"
  echo "[cloudrun] UYARI: Bu herkese açık bir adres yaratır. HARDTOOLS_PUBLIC_TOOLS=safe ile"
  echo "[cloudrun] yalnızca okuma araçları açılır; yazma/komut/GitHub token araçları kapalıdır."
  echo "[cloudrun] Daha kapsamlı erişim için sunucuda OAuth yapılandırması gerekir."
  gcloud run deploy "$SERVICE_NAME" \
    --source . \
    --region "$REGION" \
    --min-instances 0 \
    --max-instances 1 \
    --allow-unauthenticated \
    --set-env-vars="HARDTOOLS_PUBLIC=open,HARDTOOLS_PUBLIC_TOOLS=safe"
else
  echo "[cloudrun] SECURE mode: --no-allow-unauthenticated"
  echo "[cloudrun] Bağlantı için Invoker IAM rolü gerekir:"
  echo "[cloudrun]   gcloud run services add-iam-policy-binding $SERVICE_NAME \\"
  echo "[cloudrun]     --region $REGION --member <member> --role roles/run.invoker"
  gcloud run deploy "$SERVICE_NAME" \
    --source . \
    --region "$REGION" \
    --min-instances 0 \
    --max-instances 1 \
    --no-allow-unauthenticated
fi

echo ""
echo "[cloudrun] Deploy tamam."
echo "[cloudrun] URL: https://$SERVICE_NAME-<hash>.$REGION.run.app"
echo "[cloudrun] MCP endpoint: https://<service>-<hash>.$REGION.run.app/mcp"
echo "[cloudrun] Health check: https://<service>-<hash>.$REGION.run.app/healthz"
