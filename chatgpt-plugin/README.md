# ChatGPT plugin paketi (hardtools)

Bu klasördeki dosyalar **şablondur**; elle düzenlenmez ve doğrudan yüklenmez. Paket, `scripts/render-chatgpt-plugin.mjs` ile üretilir:

- Sunucu adresleri (`mcp`, `authorizationUrl`, `tokenUrl`) canlı sunucunun `/.well-known/oauth-authorization-server` keşif belgesinden **otomatik** alınır.
- Sürüm `package.json`'dan alınır.
- Listeleme bilgileri (geliştirici, kategori, destek, gizlilik, koşullar, demo) ortam değişkenlerinden okunur.
- CI'da (`serve` job'u) geçici tünel adresi yalnızca `HARDTOOLS_ALLOW_TUNNEL=1` ile kabul edilir; listeleme URL'leri repo secret'larından okunur.
- Koşullar, gizlilik politikası ve destek adresleri **proje tarafından sağlanmaz**; her barındırıcı kendi adreslerini kendi ortam değişkenleriyle verir. Bu metinler kodda ya da depoda sabit yazılmaz.
- Eksik bir değer varsa paket üretilmez; yer tutucu bırakılmaz.

## Üretim
```bash
HARDTOOLS_PUBLIC_URL=https://mcp.alanadi.com \
HARDTOOLS_CHATGPT_DEVELOPER="Doğrulanmış ad" \
HARDTOOLS_CHATGPT_CATEGORY="Developer Tools" \
HARDTOOLS_CHATGPT_SUPPORT_URL=https://alanadi.com/destek \
HARDTOOLS_CHATGPT_PRIVACY_URL=https://alanadi.com/gizlilik \
HARDTOOLS_CHATGPT_TERMS_URL=https://alanadi.com/kosullar \
HARDTOOLS_CHATGPT_DEMO_URL=https://alanadi.com/demo \
node scripts/render-chatgpt-plugin.mjs
```
Çıktı `build/chatgpt-plugin/` klasörüne yazılır (`plugin.json`, `mcp.json`). `HARDTOOLS_CHATGPT_CLIENT_MODE` varsayılanı `dcr`tır; OpenAI'ın kabul ettiği mod adını gönderimden önce doğrulayın.

## Gönderimden önce
1. **Kalıcı HTTPS adresi:** Geçici tünel adresleri reddedilir. Sabit bir alan adı kullanın (`deploy/fly` bunun için hazır).
2. **Alan doğrulama:** Sunucu, OpenAI'nin verdiği token'ı düz metin olarak `/.well-known/openai-apps-challenge` adresinde döndürmeli. Bu rota henüz yok.
3. **Kimlik doğrulama:** Portal yalnızca yok veya OAuth kabul eder. İnceleme hesabı MFA, e-posta/SMS kodu veya cihaz kodu adımı istememeli.
4. **Araç ipuçları:** Her araçta `readOnlyHint`, `destructiveHint` ve `openWorldHint` açıkça `true/false` olmalı; her biri için gerekçe yazılmalı.
5. **Sırlar:** Client secret, şifre veya test hesabı bilgisi pakete **konmaz**; portalda ayrıca girilir.

## Yükleme
platform.openai.com/plugins → ZIP'i yükle → **MCPs** bölümünde sunucuyu bağla ve **Scan Tools** çalıştır → **Review information** → **Submit for review** → onaydan sonra **Publish plugin**.

Kaynaklar: OpenAI Plugins dokümanları (developers.openai.com/plugins/deploy/submission, /app-review, /submission-errors).
