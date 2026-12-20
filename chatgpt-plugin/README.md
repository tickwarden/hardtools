# ChatGPT plugin taslağı (hardtools)

Bu klasör, ChatGPT Plugin Dizini'ne gönderim için bir **taslaktır**. Gönderime hazır değildir.

## Gönderimden önce yapılacaklar
1. **Kalıcı HTTPS adresi:** Quick tunnel adresleri her çalıştırmada değişir. Sabit bir alan adı (ör. `mcp.alanadi.com`) ile yayın yapın (`deploy/fly` bunun için hazır).
2. **Alan doğrulama:** Sunucu, OpenAI'nin verdiği token'ı düz metin olarak `/.well-known/openai-apps-challenge` adresinde döndürmeli. Bu rota henüz yok.
3. **Kimlik doğrulama:** Portal yalnızca "yok" veya OAuth kabul eder. İnceleme hesabı MFA, e-posta/SMS kodu veya cihaz kodu adımı istememeli. Sunucunun imza anahtarı yeniden başlatmada değişmemeli.
4. **Araç ipuçları:** Her araçta `readOnlyHint`, `destructiveHint` ve `openWorldHint` açıkça `true/false` olmalı; her biri için gerekçe yazılmalı.
5. **Yer tutucular:** `YER_TUTUCU` ile işaretli tüm alanlar doldurulmalı (destek, gizlilik, koşullar, demo videosu, geliştirici adı).
6. **Sırlar:** Client secret, şifre veya test hesabı bilgisi bu ZIP'e **konmaz**; portalda ayrıca girilir.

## Yükleme
platform.openai.com/plugins → `plugin.json` ve MCP yapılandırmasını içeren ZIP'i yükle → **MCPs**'te sunucuyu bağla ve **Scan Tools** çalıştır → **Review information** → **Submit for review** → onaydan sonra **Publish plugin**.

Kaynaklar: OpenAI Plugins dokümanları (developers.openai.com/plugins/deploy/submission, /app-review, /submission-errors).
