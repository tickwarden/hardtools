# SECURITY

## "2 kat daha güvenli" ne demek?

Yerleşik araçların iç uygulamasını göremiyorum, bu yüzden **"2×" ölçülebilir bir iddia değil** ve ben böyle bir sayı vermiyorum. Onun yerine aşağıda 26 somut, **her biri testle doğrulanan** özellik var. Her satırdaki testin bozulduğunda gerçekten başarısız olduğu, koda bilinçli hata sokularak (mutation) denendi: sınır kontrolünü, özel-IP kontrolünü ve env temizliğini kapatınca ilgili testler kırıldı.

Yerleşik araçların kendi izin sistemi/sandbox'ı varsa o da geçerlidir. hardtools onların **yerine değil, üstüne** ek bir katmandır ve yalnızca yerleşik araçlar kapatıldığında tek yol olur.

## Tehdit modeli
1. **Model hatası / istem enjeksiyonu**: model, web sayfası veya repo içeriğinden gelen talimatla zararlı bir araç çağrısı yapar.
2. **Kötü niyetli repo**: yapılandırma, PATH veya hook yoluyla kod çalıştırmaya çalışır.
3. **Yanlışlıkla hasar**: yarım kalmış çok dosyalı düzenleme, ezilen dosya, sızan gizli veri.

Kapsam dışı: ele geçirilmiş işletim sistemi, kötü niyetli kullanıcı (politikayı o yazar), çekirdek/kapsayıcı kaçışı.

## Özellikler ve kanıtları
| # | Özellik | Test (`test/*.test.mjs`) |
|---|---|---|
| 1 | Gerçek yol (realpath) kök kısıtı; `..`, mutlak yol, NUL | fs: path traversal… |
| 2 | Symlink kaçışı ve boşta (dangling) symlink yazımı engeli | fs: symlink escape… |
| 3 | `.env`, anahtar dosyaları okunamaz, listelemede ve aramada gizli | fs: secret files…, search: skips… |
| 4 | `.git`, `.claude`, `.mcp.json` (strict: workflows, vscode, devcontainer) yazılamaz | fs: writes to .git… |
| 5 | Audit/konfig dizini kök içinde olsa bile korunur | fs: the audit/config directory… |
| 6 | Politika çalışma alanından **asla** yüklenmez | config: a policy file inside the workspace… |
| 7 | Yazılan içerikte gizli veri taraması (blok/uyarı/kapalı) | fs: secrets in written content… |
| 8 | Üzerine yazma yok; `overwrite` + `if_hash` ister (görmediğini ezemezsin) | fs: write never clobbers… |
| 9 | Çok dosyalı düzenleme ya hep ya hiç (doğrulama aşaması) | edit: all-or-nothing… |
| 10 | Yazma aşamasında hata → önceki dosyalar geri alınır | edit: a failure during the commit phase… |
| 11 | Hazırlık ile yazma arasında dış değişiklik tespit edilir, hiçbir şey yazılmaz | edit: a concurrent modification… |
| 12 | İkili/geçersiz UTF-8 reddi; CRLF ve BOM korunur; `$&` literal | edit: CRLF…, edit: if_hash… |
| 13 | Boyut limitleri | fs: size limits… |
| 14 | Kabuksuz argv; `;`, `$()` literal kalır | shell: no shell interpretation… |
| 15 | `denyCommands`/`denyArgs` operatör tarafından doldurulabilir; varsayılan listeler boştur | shell: no command denylist… |
| 16 | Argüman yol sınırlaması (`/etc`, `../..`, `--x=/etc`, `~`) | shell: arg_path_outside_roots… |
| 17 | Env'den gizli veri temizliği (TOKEN/SECRET/KEY… + `HARDTOOLS_*`) | shell: secrets are scrubbed… |
| 18 | Çalışma alanı içindeki PATH girdileri atılır (repo içine konan sahte `git`) | shell: PATH entries… |
| 19 | Zaman aşımı + süreç grubu öldürme + çıktı sınırı (baş+son), deny desenleri | shell: timeout kills… |
| 20 | Arama symlink izlemez; ikili/gizli/gitignore atlanır | search: skips… |
| 21 | ReDoS: bütçe aşılınca worker öldürülür | search: a catastrophic regex… |
| 22 | SSRF: özel/loopback/link-local/metadata/IPv4-eşlemeli IPv6; `2130706433`, `0x7f.1`, `127.1` biçimleri | net: reserved…, net: literal private… |
| 23 | Yönlendirmede yeniden doğrulama; bağlantı anında IP doğrulama (DNS rebinding'e karşı); `localhost` çözümlemesi | net: live behaviour… |
| 24 | Boyut/süre/sıkıştırma-bombası (60 MB → 100 KB'ta kesilir), `ht_fetch` için yalnızca metin içerik türleri | net: live behaviour… |
| 25 | Tamper-**evident** audit zinciri (düzenleme/silme/yer değiştirme tespit edilir), gizli veri maskeleme, strict'te fail-closed | audit: hash chain… |
| 26 | Yapılandırma typo'sunda hata; kök olarak `/` ve ev dizini reddi; HTTP: güçlü token zorunlu, sabit-zamanlı karşılaştırma, Host/Origin denetimi, uzak modda kabuk+yazma kapalı | config: typo'd…, e2e/* |
| 27 | Audit günlüğü boyuta göre segmentlere bölünür; segmentler birbirine bağlıdır (değiştirilen, silinen veya başka bir segmentle yer değiştirilen segment ve günlük klasörü dışına işaret eden bağlantı tespit edilir); saklama (silme) varsayılan olarak KAPALI | audit-rotation: * |
| 28 | `custom` profil: araç başına kapatma ve dakikalık sınır operatör politikasıdır (süreç geneli); yönetim araçları kapatılamaz; `custom.tools`'ta bilinmeyen araç adı açılışta hata verir; kök olarak `/` ve çıplak ev dizini her zaman reddedilir | custom-profile: * |
| 29 | `custom` altında kullanıcının kendi komut/URL listesi operatörün listesini yalnızca daraltır (kesişim) | custom-profile: "under custom, a user's own lists…" |
| 30 | Politika düzenleme (terminal `--policy`, yönetici paneli) hiçbir MCP aracından erişilemez; gevşeten değişiklik `--allow-loosen`/onay ister; yazım atomik, yedekli, sürüm denetimli; symlink reddedilir; yapılandırma dizini dosya yokken bile korumalıdır | custom-profile, policy-store, policy-cli |
| 31 | Panelden politika kaydı: yönetici oturumu + aynı origin + her kayıtta yönetici anahtarı + hatalı deneme sınırı; `custom.lock` panelden açılamaz; yalnızca çalışan profil `custom` ise açık; audit'e yalnızca anahtar yolları yazılır; çıktı HTML-escape edilir | panel-policy: * |

Henüz **testsiz**: HTTP hız sınırlaması, `ht_fetch` içindeki enjeksiyon-sezgisinin kalitesi (sezgisel, kanıt değil), Windows davranışı.

## Kalan riskler (dürüst liste)
- **Yerleşik profillerde kullanıcı listesi operatör listesinin YERİNE geçer.** Ayar sayfasındaki `allowedCommands` ve `allowedUrls`, `strict`/`balanced`/`open` altında operatörün `shell.allowCommands` ve `net.allowDomains` listesini değiştirir (kesişim almaz). Çok kullanıcılı kurulumda davetli bir kullanıcı alan adı izin listesini genişletebilir (örn. `*`). Geriye dönük uyumluluk için yerleşik profillerin davranışı değiştirilmedi; `custom` profilde operatör listesi tavandır. Çok kullanıcılı kurulumlarda `custom` kullan.
- **`custom` panel düzenleyicisi yeni bir yönetim yüzeyidir.** Yönetici anahtarını ele geçiren, panelden politikayı gevşetebilir (onay kutusu, her kayıtta anahtar ve audit kaydı vardır ama engel değildir). Panelden düzenlemeyi kapatmak için `custom.lock` aç; o zaman değişiklik yalnızca terminalden yapılır. Değişiklikler yeniden başlatmaya kadar geçerli olmaz; yedekten dönmek için `config.json.bak-*` dosyalarına bak.
- **Kabuk için CPU/bellek sınırı yok** (`custom` profilde de). `shell.maxTimeoutMs`, çıktı sınırı ve eşzamanlılık sınırı vardır; `prlimit` benzeri kaynak sınırı yoktur.
- **TOCTOU**: yol, kontrol edildiği an ile kullanıldığı an arasında değiştirilebilir (yarış). `O_NOFOLLOW` + geçici dosya/rename ile azaltıldı, tamamen kapatılmadı. Güvenmediğin bir süreç aynı dizinde eşzamanlı çalışıyorsa sandbox/ayrı kullanıcı kullan.
- **Komut çalıştırma proje koduna güvenmeyi gerektirir.** `git` yapılandırma/hook, `npm test` ve benzeri komutlar proje betikleri çalıştırabilir. Varsayılan `strict` profili bunları komut adıyla engellemez. Güvenilmeyen projeler için kabuğu kapat veya yalıtılmış bir kullanıcı/kapsayıcı kullan.
- **`open` profili sandbox değildir**: kabuk desenleri regex tabanlı tripwire; atlatılabilir.
- **Argüman yol denetimi sezgiseldir** (`/`, `\`, `.`, `~` içeren argümanlar). Komutun kendi iç yolu çözmesini (örn. `@dosya` sözdizimi) bilemez.
- **`ht_fetch` ile veri sızdırma**: `allowDomains` boşsa model URL sorgu dizesiyle veri taşıyabilir. `strict` allowlist'i zorunlu kılar; `balanced`'ta kendin doldur.
- **İstem enjeksiyonu çözülmüş değil**: `<untrusted_web_content>` sarmalı ve sezgisel uyarılar riski azaltır, ortadan kaldırmaz.
- **Audit imza değildir.** Bağımsız JSONL doğrulayıcısı sıra, önceki hash ve içerik hash’ini yeniden hesaplar. Önceden güvenilen `--expect-head` verilmedikçe sondan tam kayıtların kaldırılması veya zincirin baştan yazılması saptanamaz. HTTP araç kayıtları süreç günlüğünün yanı sıra onay başına **ayrı zincire** yazılır; dışa aktarım filtrelenmiş ortak log değildir. Snapshot yalnızca o kapsam ve o önek için geçerlidir. Aynı statik bearer’ı paylaşanlar aynı yetkilidir. `failClosed:false` modunda disk hatası kayıt kaybına yol açabilir; tamlık için bağımsız bir hedefe de kayıt al. Rotasyonda aynısı en yeni segmentler için geçerlidir; `audit.keepSegments > 0` eski segmentleri bilerek siler.
- **Windows**: yerel `argv` ile `.cmd` shim çalışmaz, `O_NOFOLLOW` yok, izin bitleri anlamsız. Asıl hedef Linux/macOS/WSL.
- **Kaynak limitleri** (CPU/bellek ulimit) kabuk komutlarına uygulanmaz; süre ve çıktı limiti vardır.
- **Uzak HTTP modu**: TLS yok (ters vekil veya tünel gerekir). Minimal, durumsuz bir OAuth 2.1 sunucusu (`src/oauth.ts`) claude.ai bağlayıcı penceresine hizmet eder; `HARDTOOLS_OAUTH_GITHUB_CLIENT_ID` ayarlıysa onay bir GitHub girişidir (OAuth App, giriş adı veya doğrulanmış e-posta izin listesi; varsayılan GitHub device flow olduğu için yukarı akış istemci sırrı saklanmaz). Ayarlı değilse `HARDTOOLS_HTTP_TOKEN` ile korunan bir sayfaya düşer. Sunucu, GitHub istemci çifti olup izin listesi boşsa başlamayı reddeder; yarım yapılandırılmış çifti yok sayar ve kimlik doğrulamasız bir yol açmaz. Token'lar HMAC ile imzalanır ve bu sırdan türetilir (hiçbir yerde saklanmaz; kodlar süreç başına yalnızca bir kez kullanılabilir). Onay hatası sınırlayıcısı globaldir (tünel istemci IP'lerini gizler). MCP uç noktası yalnızca `/mcp`; OAuth veya Authorization başlığı kullanılır, token asla URL'de olmaz. `test/oauth.test.mjs` ile test edilir; bağımsız olarak incelenmedi.

- **Bağlantı kartı**: Güvendiğin run’ın `hardtools-connect/BAGLAN.html` dosyasını yerelde aç. Yeni kartlarda yalnızca run koordinatları herkese açıktır. Her pakette rastgele 16 bayt salt + 12 bayt IV kullanılır. PBKDF2-SHA-256 (600.000 tur) ve AES-256-GCM ile davet/token korunur; sürüm, run numarası, mod, run URL’si ve endpoint ek doğrulama verisidir. Artifact indirilebildiğinden güçlü, bu işe özel bir parola gereklidir; kısa/tahmin edilebilir parola çevrimdışı tahmine açıktır. `HARDTOOLS_CONNECT_PASSWORD` yalnızca manuel yayın/test ön kontrolü ve kart oluşturma adımlarına verilir, uzun süre çalışan MCP/tünel süreçlerine, dispatch girdilerine veya artifact’a yazılmaz. Parolayı bilen kişi aynı parola ile yayımlanan kartları açabilir; misafire parola yerine tek kullanımlık davet ver. Kart dosya seçimini/şifre çözmeyi önizlemede kapatır ve CSP ile ağ isteklerini engeller. Pano geçmişi tarayıcının dışındadır. Eski age paketleri için yalnızca yerel okuma desteği kalmıştır.

## v0.2.0 araçları (ht_glob / ht_mkdir / ht_move / ht_trash)
- Hepsi `resolveSafe` ile aynı kök/symlink/korumalı yol denetimini kullanır; `ht_mkdir/move/trash` yazma politikasına (`fs.writeEnabled`) bağlıdır (uzak HTTP modunda varsayılan kapalı).
- `ht_move` dosyalarda `link()+unlink()` ile atomik no-clobber sağlar; **dizin** taşımada `exists` kontrolü ile `rename()` arasında küçük bir TOCTOU penceresi vardır. Dosya sistemleri arası taşıma (`EXDEV`) reddedilir.
- Başarılı üst düzey geri yüklemede aktif indeks atomik değiştirilir; yazma/geri alma işlemlerinde kök başına kilit kullanılır. Çökme sonrası `.ht-trash-index.lock` kalırsa çalışan başka işlem olmadığını ve kaynak/hedef/indeksi doğrulamadan kilidi kaldırma. Normal önizleme çöp üzerinde hiçbir şey yazmaz.
- `.ht-trash/` kökün içindedir ve diskte yer kaplamaya devam eder; temizliği onaylı `ht_empty_trash` ile yapılır. Çöpteki kayıtlar `ht_search`'ün arama kapsamında olabilir (kendi `.gitignore`'una ekle).
- `ht_glob` süslü parantez (`{a,b}`) desteklemez ve büyük/küçük harfe duyarsızdır (kasıtlı: fazla-reddet).

## Kabuk ve paylaşım sınırları

- `shell.denyCommands`, `shell.denyArgs` ve `shell.shellDenyPatterns` varsayılan olarak **boş**. Açık olan kabuk, işletim sisteminin tüm güvenlik sınırlarının yerini tutmaz. `strict` varsayılanı `argv`; `balanced`/`open` gerçek `command` kabul eder. `argv` için ayarlanmış blok desenleri kabuk metnine otomatik uygulanmaz; dosya yolu ve ağ araç politikaları bir yorumlayıcının sınırı değildir. Özellikle Git komutlarına/yıkıcı komutlara karşı yerleşik bir blok varmış gibi davranma. Uzak modda kabuk ve yazma ayrıca açıkça etkinleştirilmelidir.
- **HTTP worker:** Opt-in yalnızca ayrı Linux çalışma alanına bağlanır; `command` ve `argv` için aynı Bubblewrap başlatıcısı, ayrı mount/PID/ağ/IPC ad alanları, düşürülmüş capabilities ve sabit başlangıç ortamı kullanılır. Varsayılan olarak yalnız `/work` ve salt okunur çalışma zamanı dosyaları hosttan bağlanır. Sunucu `/proc/self/exe` ile **çalışan** Node dosyasını salt okunur açar; Bubblewrap dosya tanıtıcısını `--ro-bind-fd 3 /runtime/node` için tüketir. Böylece `PATH`, `process.execPath` veya `/opt` gibi bir dizinin adı hangi dosyanın bağlanacağını belirlemez. Tanıtıcı veya izolasyon kullanılamazsa host kabuğu çalıştırılmaz. `cwd` tek başına bu korumayı sağlamaz. Uzaktaki projeye dokunan MCP çağrıları aynı sıradan geçer; çalışan çocuk ile host dosya denetimleri yarıştırılmaz. Bu bir VM değildir; çekirdek ve kaynaklar ortaktır, proje içinde yıkıcı komut çalışabilir. GitHub kurulumu gerekirse Ubuntu’nun paketlediği **`bwrap-userns-restrict`** AppArmor profilini yalnız geçici hosted runner’a yükler; genel userns ayarını gevşetmez. Gereksinimler sağlanmazsa yayın host kabuğuyla sürmez.
- **İsteğe bağlı komut çıkışı:** Yalnız başlangıçta, `allow_local_tools` + `allow_workspace_https` (kendi sunucunda `HARDTOOLS_HTTP_ALLOW_LOCAL_TOOLS=1` + `HARDTOOLS_WORKSPACE_HTTPS=1`). Ağ ad alanı yine ayrıdır. Her çağrıda özel bir Unix soketi, yalnız istemci CA sertifika demeti ve paketlenmiş relay kodu eklenir. Relay dosyası salt okunur açılır, fd 4 ile bağlanır ve yalnız misafirde çalıştırılır. Hostta TCP proxy portu açılmaz. Komut bittiğinde/sonlandırıldığında bağlantılar ve soket kaldırılır. Başlangıçta gerçek worker, internete bağlanmadan bir yasak yanıtını doğrular; hata olursa doğrudan ağa veya host kabuğuna geçmez.
- Proxy yalnız **CONNECT → genel IP, TCP 443** kabul eder. Her hedefte `net.enabled`, HTTPS/port ve alan kuralları uygulanır; DNS yanıtlarının **tümü** uygun olmalıdır ve bağlantı seçilen sayısal IP’ye yapılır. Loopback istisnası devralınmaz; özel, ayrılmış, link-local, host arayüzleri/doğrudan bağlı ağları ve Azure platform adresi reddedilir. Yeni yönlendirme hedefi için yeni CONNECT gerekir. Çağrı başına 8 eşzamanlı, toplam 128 istemci bağlantısı ve çift yönde toplam 64 MiB veri sınırı vardır. `ht_fetch` politikası değiştirilmez. TLS uçtan ucadır; doğrulama istemcidedir. Bu bir içerik/DLP filtresi değildir: proxy şifreli trafiğin gerçekten HTTP olduğunu veya bir paylaşılmış uzak sunucudaki uygulama düzeyi hedefini kanıtlamaz. Herkese açık bir servise gönderilen proje verisi o servise açıklanır. Testler: `test/workspace-https.test.mjs`, `test/integration.test.mjs`.
- `ht_add_var` değerleri isim listesinde ve audit'te saklanmaz; yalnız seçilirse çocuğa aktarılır. Komutun kendisi bunları yazdırabilir. Aynı statik bearer aynı yetkilendirmedir; ayrı OAuth onayları ayrı değişken/paylaşım kümeleridir. Bu ayrım proje dosyalarını onaylar arasında ayırmaz: aynı yayın aynı çalışma alanını kullanır. Ortak alana yazılan dosyayı diğer yetkililer okuyabilir.
- `ht_share` sabit bir dosya kopyası verir; ağ isteğinin yolunu diskte çözmez. Yalnızca açıkça oluşturulmuş, tahmin edilemez, süresi dolmamış 256 bitlik bağlantı ile HTTP indirmesi yapılabilir. Bağlantının kendisi sırdır: araç çıktısını herkese açık loglara kopyalama. İptal/son kullanma, indirilmiş kopyaları silemez. Yeni paylaşım yazma iznine, kaynak dosya okuma politikasına tabidir; tek bağlı normal dosya, boyut kotası ve gizli veri taraması uygulanır (tarama kusursuz değildir). İndirme zorunlu dosya eki, `no-store`, `nosniff` ve `no-referrer` ile döner. Ekteki dosya yine de güvenilmeyen içeriktir.
- `ht_empty_trash` yalnızca yapılandırılmış bir kökün gerçek `.ht-trash` dizinini boşaltabilir; symlink hedefleri izlenmez, başka dosya sistemine geçilmez ve korumalı yollar işlem öncesinde reddedilir. Açık onay gerektirir; bir dosya sistemi hatası ya da eşzamanlı değişiklik boşaltma sırasında olursa işlem kısmi kalabilir.
- `ht_image_search` sabit HTTPS kaynakları kullanır; tüm yönlendirme ve adresler ağ politikasına tabidir. En çok üç küçük raster döndürür; veri türü, dosya başlığındaki boyutlar, ağ bütçesi ve süre sınırı denetlenir. Sağlayıcı verileri, lisans alanları ve görseller **güvenilmeyen içeriktir**; tam bir görüntü çözücü veya içerik moderasyonu yapılmaz. Testler: `test/workspace.test.mjs`, `test/image-search.test.mjs`, `test/oauth.test.mjs`.

## CodeQL: v0.3.1 çalışma zamanı

- **Kimlik doğrulama:** Form ve `Authorization` başlığından gelen değerler insan parolası değil, rastgele üretilmiş yayın token’ıdır. Doğrulamada hızlı parola özeti tutulmaz veya yeniden hesaplanmaz; tam UTF-8 baytları `timingSafeEqual` ile ve uzunlukları ayrıca karşılaştırılır. RFC 7636 PKCE S256 ve mevcut HMAC imza biçimi korunur. Bu değişiklik, yerel bağlantı kartının parola türetmesini (PBKDF2-SHA-256, 600.000 tur) değiştirmez.
- **HTTP ve kaynaklar:** Yalnızca doğrulanmış `/mcp` POST’u SDK’nın Web Standard transport’una gider. Genel Hono URL/yönlendirme adaptörü kullanılmaz. MCP hâlâ `shared-file` şablonunu ilan eder; `resources/read` tek sabit önek ve 43 karakterlik paylaşım kimliği bekler. Aynı süre ve yetki kontrolleri geçerlidir; genel URI şablonundan regex üretilmez.
- **Şema doğrulama:** Npm CLI ve bundle Zod’un yorumlayıcısını kullanır. Bundle, nesne şemaları için doğrudan Zod’un kendi `$ZodObject` uygulamasını seçer; isteğe bağlı `Doc`/AOT derleyicisini dağıtmaz. `build-bundle.mjs` kullanılan modülleri kontrol eder. Zod güncellenirken bu eşleşme ve `test/code-scanning.test.mjs` yeniden doğrulanmalıdır. CodeQL kuralları ve taranan dosyalar daraltılmamıştır.
