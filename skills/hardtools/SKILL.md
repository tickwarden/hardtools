---
name: hardtools
description: GitHub Actions job'unda hardtools MCP sunucusunu (dosya, kabuk, web, paylaşım araçları) açar ve bir MCP istemcisine bağlar. Repo kökündeki action.yml kullanılır.
---

# hardtools MCP'yi bir job'da kullan

1. **Başlat.** Workflow'da `uses: tickwarden/hardtools@<sabit-sürüm>` ile `mode: http` çalıştır. Token'ı `http_token: ${{ secrets.HARDTOOLS_HTTP_TOKEN }}` ile ver (boşsa rastgele üretilir).
2. **Bağlan.** `mcp_config` çıktısındaki dosyayı MCP istemcisine ver (ör. `claude --mcp-config <dosya>`). Dosya token içerir; kullanmadan önce token'ı `::add-mask::` ile maskele.
3. **Varsayılanı koru.** `profile: balanced`, `allow_local_tools: false`, `tunnel: none` bırak. Yerel dosya yazma ya da kabuk gerekiyorsa yalnızca bilerek aç ve `workspace` ile kapsamı sınırla.
4. **Token'ı yazdırma.** Token'ı log'a, çıktıya ya da bir issue'ya koyma. `token_file` ve `mcp_config` yalnızca 0600 dosyalardır.
5. **Kapat.** İş bitince `if: always()` ile `mode: stop` çalıştır.

Sınırlar: claude.ai ve ChatGPT web bağlayıcıları bu bearer uç noktaya doğrudan bağlanamaz; onlar için repo'daki `serve` workflow'u kullanılır. `tunnel: cloudflare` yalnızca açıkça gerekiyorsa ve token secret ise kullanılır.
