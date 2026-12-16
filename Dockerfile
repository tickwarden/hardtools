# syntax=docker/dockerfile:1.7
# Hardtools MCP — Cloud Run (gcloud run deploy --source .) / generic container image.
# Cloud Run bir PaaS: PORT env varıyla dinlenir (varsayılan 8080), 0.0.0.0 bağlanır.
# fly.toml'un aksine bubblewrap gerektirmez; ht_shell fallback olarak host kabuğunu kullanır.
#
# Gereksinimler: gcloud CLI, Google Cloud project, Artifact Registry (auto-created by gcloud run).
#
# Deploy:
#   gcloud auth login --no-launch-browser
#   gcloud config set project YOUR_PROJECT
#   gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com
#   gcloud run deploy mcp-sunucum --source . --region us-central1 \
#     --min-instances 0 --max-instances 1 --no-allow-unauthenticated
#
# claude.ai connector'ına bağlanmak için (proxy çalışmaz, sunucu içersinde OAuth gerekir):
#   gcloud run deploy mcp-sunucum --source . --region us-central1 \
#     --min-instances 0 --max-instances 1 --allow-unauthenticated
#   ... ve sunucuda HARDTOOLS_PUBLIC=open + HARDTOOLS_PUBLIC_TOOLS=safe + OAuth yapılandırması.

FROM node:22-bookworm-slim AS nodejs

FROM ubuntu:24.04 AS build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates libstdc++6 libatomic1 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=nodejs /usr/local/bin/node /usr/local/bin/node
COPY --from=nodejs /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -sf ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json build-bundle.mjs ./
COPY src ./src
COPY scripts ./scripts
COPY reader ./reader
RUN npm run build && node build-bundle.mjs && test -s bundle/index.js

FROM ubuntu:24.04 AS runtime
ENV DEBIAN_FRONTEND=noninteractive
# Cloud Run: bubblewrap gerekmez (ht_shell host kabuğunu kullanır). Temel araçlar kurulur.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates libstdc++6 libatomic1 git curl \
      jq ripgrep fd-find tree less file which \
      tar gzip xz-utils unzip zip sqlite3 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=nodejs /usr/local/bin/node /usr/local/bin/node
COPY --from=nodejs /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -sf ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && node --version
WORKDIR /app
COPY --from=build /app/bundle ./bundle
COPY deploy/fly/config.json /etc/hardtools/config.json
COPY deploy/fly/config-readwrite.json /etc/hardtools/config-readwrite.json
COPY deploy/fly/entrypoint.sh /usr/local/bin/hardtools-entrypoint
RUN chmod 0755 /usr/local/bin/hardtools-entrypoint \
 && mkdir -p /data/work /data/audit
ENV NODE_ENV=production \
    HARDTOOLS_CONFIG=/etc/hardtools/config.json \
    HARDTOOLS_ROOTS=/data/work \
    HARDTOOLS_PROFILE=balanced \
    PORT=8080
# Cloud Run PORT env varını kullanır; HARDTOOLS_HOST varsayılan 0.0.0.0'dır.
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["/usr/local/bin/hardtools-entrypoint"]
