# Credits / AI involvement

Orijinal kaynak kodu, testler, derleme betikleri ve dokümantasyon, depo sahibinin isteğiyle 2026-11-12 tarihinde bir sohbet oturumunda **bir yapay zekâ modeli (Claude, Anthropic) tarafından yazıldı**.

- Original source files carry an `AI-generated (Claude, Anthropic)` header. The later connection reader and workspace tools were AI-assisted as well.
- Kod derlendi ve `test/` içindeki otomatik test paketiyle çalıştırıldı (neyin kapsandığı ve kapsanmadığı için `SECURITY.md`'ye bak), ancak **bağımsız bir insan güvenlik incelemesinden geçmedi**. Önemli bir şeye güvenmeden önce bu inceleme yapılmalı.
- Tek dosyalık bağlantı kartı Web Crypto kullanır. Çevrimdışı içe aktarıcı, derleme zamanında `age-encryption` (eski paketler) ve `fflate` (ZIP) kütüphanelerini de paketler; lisansları ve dolaylı kütüphane bildirimleri `BAGLAN.html` içinde yer alır.
- Görsel aramada Wikimedia Commons API'si kullanılır; Minecraft Fabric proje logosu için resmi [FabricMC sitesi](https://fabricmc.net/) kullanılır. Logo isteğe bağlı çekilir, pakette yeniden dağıtılmaz; yeniden kullanım lisansı varsayılmaz. Tek tek eserlerin kendi yazarları ve lisansları vardır; her sonuçla kaynak sayfası döndürülür.
- Third-party dependencies: `@modelcontextprotocol/server`, `zod` (runtime); `@modelcontextprotocol/client` (tests); `typescript`, `esbuild`, `@types/node` (build).

## 2026-12-16: `custom` profile, audit rotation, CI, UI redesign

Ayrıca **bir yapay zekâ modeli (Claude, Anthropic)** tarafından 2026-12-16'da, depo sahibinin isteğiyle bir sohbet oturumunda yazıldı. Dal `feat/custom-profile`; her commit mesajı yapay zekâ katkısını belirtir.

- **Added:** the `custom` profile (`src/custom-profile.ts`), the policy file store and `--policy` terminal CLI (`src/policy-store.ts`, `src/policy-cli.ts`), the operator-panel policy editor (`src/panel-policy.ts`), audit log rotation with a chain verifier (`src/audit.ts`), `scripts/run-tests.mjs`, `scripts/check-docs.mjs`, `.github/workflows/ci.yml`, the README tool-table fixes, and the redesign of the shared page shell and styles in `src/ui.ts`.
- **Test edildi:** bu dalda eklenen testlerle (`test/custom-profile`, `policy-store`, `policy-cli`, `panel-policy`, `audit-rotation`, `docs-tools`, `ui-design`), güvenlikle ilgili davranışların bilerek yapılan mutasyon kontrolleriyle ve başsız Chromium'da oluşturulan sayfaların incelenmesiyle (açık ve koyu tema, 390/820/1280 px). **Bağımsız bir insan güvenlik incelemesinden geçmedi.**
- **Yapılmadı / doğrulanmadı:** shell için CPU ve bellek sınırları, Windows, gerçek yük altında uzun süreli rotasyon ve yeni GitHub Actions iş akışının kendisi (bu metin yazılırken GitHub'da çalıştırılmamıştı).
- Tasarım (renk jetonları, fark görünümü, yerleşim) yapay zekânın önerisidir; projede önceden var olan bir stil değildir. Renk çiftleri `test/ui-design.test.mjs` ile denetlenir.


## 2026-12-19: dead-code cleanup, ChatGPT connector callbacks

Yapay zekâ destekli (2026-12-19 tarihli bir ajan oturumunda, depo sahibinin isteğiyle). Dal `feat/chatgpt-connector`; commit mesajları yapay zekâ katkısını belirtir.

- **Removed:** unused function `adoptLatestSession`, unused export `assertHtmlUrl`, unused variables, parameters and imports (confirmed with `tsc --noUnusedLocals --noUnusedParameters`). No behaviour change; the test suite passes.
- **Tarama düzeltmeleri:** `void x;` arkasına gizlenmiş ölü kod (`local-cli.ts` içindeki erişilemeyen satırlar, `search.ts`, `oauth.ts`, `settings.ts` içinde kullanılmayan `fs`/`origin`/`dc`), `index.ts` içinde her zaman doğru olan bir filtre, `operator-tool.ts` içinde her zaman boş bir `why` değişkeni, kullanılmayan test yardımcıları ve kullanıcıya görünen mesajlardaki yalnızca Claude'a özgü ifadeler.
- **Eklendi:** `src/oauth.ts` içinde ChatGPT bağlayıcı OAuth callback'leri (`https://chatgpt.com/connector_platform_oauth_redirect` ve `https://chatgpt.com/connector/oauth/{callback_id}`); kabul edilen ve reddedilen benzer adresler için bir test var. Bağlantı talimatları artık Claude'un yanında ChatGPT'yi de anıyor.
- **Doğrulanmadı:** canlı ChatGPT bağlantısı (geliştirici modu, gerçek OpenAI callback'i) test edilmedi. **Bağımsız bir insan güvenlik incelemesinden geçmedi.**
