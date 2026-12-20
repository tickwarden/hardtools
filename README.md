# hardtools

Claude'un yerleşik dosya/arama/kabuk/web araçlarının **sınırlandırılmış, denetlenebilir** karşılıkları. Tek bir MCP sunucusu; Claude Code, Claude Desktop (stdio) ve uzak MCP (HTTP) üzerinden çalışır.

> **Durum:** kod AI tarafından yazıldı (bkz. `CREDITS.md`). Otomatik testler var; bağımsız insan güvenlik incelemesi yapılmadı. Pazar yerinden kurulum Claude Code CLI ile doğrulandı. MCP testleri SDK istemcisi ve ham HTTP ile yapılır; Claude Desktop ve claude.ai arayüzlerinde uçtan uca kurulum burada denenmedi.

## Araçlar

| Araç | Yerleşik karşılığı | Ne ekliyor |
|---|---|---|
| `ht_read` | dosya okuma / `ls` | satır aralığı, eol/BOM bilgisi, `sha256` (düzenlemede `if_hash` olarak kullanılır), korumalı dosyaları listede gizler |
| `ht_edit` | `str_replace` | **çok dosyalı atomik** düzenleme, ya hep ya hiç + geri alma, `dry_run` diff, eşzamanlı değişiklik tespiti, CRLF/BOM korunur, `$&` gibi dizilerde bozulma yok |
| `ht_write` | dosya yazma | varsayılan olarak üzerine yazmaz (`balanced`/`strict`: `overwrite`+`if_hash`), atomik, gizli veri taraması |
| `ht_glob` | `find` | glob ile dosya/klasör listeler (`**/*.java`), symlink izlemez, gizli/korumalı dosyaları saklar, giriş/süre sınırı (`PARTIAL` olarak bildirilir), boyut+mtime verir |
| `ht_mkdir` | `mkdir -p` | kök içinde idempotent klasör oluşturma; `.git` içine oluşturmaz |
| `ht_move` | `mv` | **asla üstüne yazmaz** (hedef yoksa), symlink kaynağını/kökü/`.git`'i reddeder, kendi içine taşımayı reddeder, `mkdirp` |
| `ht_trash` | `rm` | **geri alınabilir silme**: `.ht-trash/` içine taşır, `index.jsonl`'a özgün yolu yazar; geri yükleme `ht_move` ile; kalıcı boşaltma ayrı onay ister |
| `ht_empty_trash` | çöpü boşalt | varsayılanı yalnızca önizleme; `confirm:true` ile sadece seçili kökün çöp içeriğini ve indeksini siler |
| `ht_undo` | — | **kabukla yapılamaz**: son dosya değiştiren araç çağrısını geri alır; oluşturulanı siler, değiştirileni/taşınanı çağrı öncesi görüntüsünden geri yükler (işlem günlüğü sunucuda) |
| `ht_schedule` | — | **kabukla yapılamaz**: kabuk MCP araçlarını çağıramaz; bir araç çağrısını N saniye sonra aynı oturumda planlar, sonucu sonra toplar |
| `ht_memory` | — | **kabukla yapılamaz**: her sohbet kendi kökünde; bu not defteri köklerin dışında, hesap kapsamlı — yeni sohbet öncekinin notlarını görür |
| `ht_search` | grep | regex/sabit, bağlam, glob, `.gitignore`, sonuç ve **süre** sınırı (ReDoS öldürülebilir worker'da) |
| `ht_shell` | bash | `command` ile gerçek kabuk veya `argv` ile literal argümanlar; yerelde kullanıcı işlemi, HTTP’de etkinse izole `/work`; süre ve çıktı bütçeleri |
| `ht_add_var` / `ht_list_vars` / `ht_delete_var` | oturum değişkenleri | isim/değer tanımla, yalnız adları listele veya tek adı kaldır; seçilen değerler `ht_shell` alt sürecine gider |
| `ht_share` | kullanıcıya dosya ver | süreli indirme bağlantısı veya MCP dosya eki, özel çalışma klasörü, SHA-256, yeniden adlandırma, listeleme ve iptal |
| `ht_image_search` | görsel arama | genel sorguda Wikimedia Commons; Minecraft Fabric logosunda resmî proje kaynağı; gerçek küçük görsel, filtre, kaynak ve varsa lisans |
| `ht_fetch` | web fetch | SSRF korumalı (bağlantı anında IP doğrulama, her yönlendirmede yeniden doğrulama), boyut/süre/sıkıştırma-bombası limiti, `<untrusted_web_content>` sarmalı |
| `ht_fetch_html` | HTML fetch | `ht_fetch` ile aynı ağ güvenliği; HTML **dönüştürülmeden** (script/style/yorum korunur). `css=keep|inline|strip`, `scripts=keep|strip`, `sanitize=true` (tarayıcıda açma öncesi tehlikeleri nötrler), `max_chars`/`start_index` sayfalama, `<untrusted_html>` sarmalı |
| `ht_ask` | `ask_user_input` | **tek çağrıda soru + seçenek**: 2–12 seçenek (açıklamalı), çoklu seçim (`multi`), serbest metin, uzun yoklama (`wait_seconds`), `action=cancel`/`get`; cevap aynı turda döner |
| `ht_status` | – | aktif politika, audit zinciri ve bağımsız doğrulama için kendi JSONL kaydını dışa aktarma |
| `ht_user_input` | — | **kabukla yapılamaz**: kullanıcıya tek kullanımlık tarayıcı formu açar; cevap `ht_shell` içinde `$HT_USER_INPUT` olarak gelir. Çok alan, açılır liste, `wait_seconds` ile bekleme; `secret=true` alanlar modele dönmez, audit'e yazılmaz, komut çıktısında maskelenir |
| `ht_workspace` | — | çalışma klasörlerini sahibi, dosya sayısı, boyut ve son kullanımla listeler; seçilen eski klasörü mevcut sohbete devralır (dosyalar taşınır, var olan adların üstüne yazılmaz) |
| `ht_transfer_file` | `cp` (kısıtlı) | çalışma alanı dışındaki **yapılandırılmış kaynak klasörlerden** (ör. yükleme klasörü) düz dosyayı sandbox'a kopyalar; boyut sınırlı, hedef proje kökünde kalır; `action=sources` kaynakları listeler |
| `ht_new_shell_env` | — | ağaç bozulduğunda çalışma alanını yepyeni boş bir köke (`/work`) çevirir; varsayılanda eski dosyalar sınırlı geri dönüşüm kutusuna gider, yönetilen değişkenler ve açık `ht_user_input` cevabı temizlenir; `carry_files=true` dosyaları korur |
| `ht_stop` | — | oturumu bilinçli bitirir (isteğe bağlı temiz ortama geçiş) ve istemcinin uygulaması gereken bir `end_conversation` yönergesi döndürür; MCP sohbeti kendi başına kapatamaz |
| `ht_list_all_tools` | — | tüm araçları ve bu kullanıcı için durumlarını (açık/kapalı) listeler |
| `ht_manage_tool` | — | tek bir aracı geçerli kullanıcı için ayar sayfasına gitmeden açar/kapatır; kapalı araç listelenmez ve çağrılamaz. `ht_manage_tool` ve `ht_list_all_tools` hiçbir zaman kapatılamaz |
| `ht_operator` | — | `/operator` yönetici panelinin işlevlerini sohbetten yapar (hesap, davet kodu, parola, kayıt modu). `HARDTOOLS_OPERATOR_TOKEN` tanımlı değilse **hiç çalışmaz**; yıkıcı işlemler `confirm` ister; sırlar sohbette sansürlü görünür, tam değer yalnız tek kullanımlık bağlantıda açılır |

## Yeni araçları dene

### `ht_shell` ve oturum değişkenleri

`balanced` profilde iki biçimden **birini** seç:

- `{"command":"printf 'merhaba' | tr a-z A-Z > sonuc.txt"}` gerçek bir POSIX boru hattı kurar. `ht_read` ile `sonuc.txt` içinde `MERHABA` okunur. Yerel Windows’ta `command` söz dizimi `cmd.exe`’ye aittir.
- `{"argv":["echo","a | b"]}` kabuk açmaz; `|` bir argümanın parçasıdır.

`ht_status.shell.execution` nerede çalıştığını gösterir: `host` (yerel stdio), `workspace` (izole HTTP) veya `disabled`. Yerelde `cwd` doğrulanır ama alt süreç işletim sistemi kullanıcısının izinlerine sahiptir; dosya araçlarının kök/secret kurallarını ve `ht_fetch` izin listesini devralmaz.

Örnek sıra: `ht_add_var` → `{"name":"APP_TEAM","value":"aydın"}`; ardından `ht_shell` → `{"argv":["printenv","APP_TEAM"],"inherit_vars":["APP_TEAM"],"output_format":"json"}` (Linux/macOS). `stdout` içinde `aydın` döner. `ht_list_vars` → `{}` yalnızca adları verir; `ht_delete_var` → `{"name":"APP_TEAM"}` bu oturumdaki değeri kaldırır. `process.env`, GitHub Secrets ve Windows kullanıcı ortamı değişmez.

| Yeni `ht_shell` argümanı | Davranış |
|---|---|
| `stdin_file` | `cwd` altındaki okunabilir bir dosyayı olduğu gibi stdin’e verir (en fazla 64 KiB ve profil okuma limiti). `stdin` ile birlikte kullanılmaz. |
| `capture` | `both` (varsayılan), `stdout` veya `stderr`. Seçilmeyen akış döndürülmez. |
| `output_format` | `text` (varsayılan) veya `json`. JSON’da `exit_code`, `signal`, `timed_out`, `duration_ms`, `cwd`, `ok`, seçili akışlar ve `omitted_bytes` vardır. |
| `expected_exit_codes` | Örn. `[0,1]`: beklenmeyen çıkış, sinyal veya zaman aşımı MCP hatası olur; çıktı yine döner. Verilmezse eski çağrılardaki çıkış kodu davranışı korunur. |
| `inherit_vars` | Sadece bu işlem için eklenecek kayıtlı isimler; varsayılanı `[]`. `argv` içinde `$AD` genişletilmez; program ortam değişkenini kendisi okur. |
| `max_output_bytes` | Tutulan stdout+stderr baytlarını sınırlar. Profil tavanını aşamaz; kesilince baş/son ve atılan bayt sayısı döner. JSON/başlıklar bu bütçeye dahil değildir. |

Değişken adları büyük harfe çevrilir. `APP_`, `MY_`, `PROJECT_`, `HT_VAR_` önekli adlar aynen kullanılır; diğer adlara `HT_VAR_` eklenir (`RENK` → `HT_VAR_RENK`). `ht_add_var` gerçek adı gösterir. Mevcut değer ancak `overwrite:true` ile değiştirilir. En fazla 32 ad, değer başına 4 KiB. Değerler diske veya araç çağrı günlüğüne yazılmaz; ancak onları yazdıran bir komutun çıktısında görünür. Gizli anahtar kasası olarak kullanma. Stdio’da süreç, HTTP’de OAuth yetkilendirmesi başına tutulur (token yenilemede korunur). Aynı statik bearer’ı paylaşanlar aynı kapsamdadır. Yeniden başlatma ya da 12 saat kullanılmama değerleri temizler.

### Çöpü geri yükle veya önizle

Çöpe taşımak için `ht_trash`, geri almak için çıktısındaki `from`/`to` ile `ht_move` kullan. Hedef zaten varsa dosya ve indeks değişmez. Başarıda geri yüklenen üst düzey öğenin satırı `index.jsonl` içinden çıkarılır. Alt klasörden tek dosyayı almak, hâlâ çöpte olan klasörün satırını kaldırmaz. Eski sürümden kalan, artık diskte karşılığı olmayan satırlar sonraki başarılı çöpe taşıma/tam geri yüklemede ayıklanır.

1. `ht_empty_trash` → `{}`: gerçek üst düzey öğeleri sayar; bayat kayıtları ve indekssiz öğeleri bildirir. Önizleme indeksi düzeltmez, kilit oluşturmaz ve silmez.
2. Sonucu kontrol ettikten sonra `{"confirm":true}`: yalnızca `.ht-trash/` içini ve `index.jsonl` dosyasını kalıcı olarak siler; **klasör kalır**. Çok köklü kurulumda `root` tam olarak tanımlanmış bir kök olmalıdır; varsayılan ilk köktür. Korumalı alt yollar varsa işlem reddedilir. Silmeden önce geri yükleme için `ht_trash` çıktısındaki `ht_move` komutunu kullan.

### Kendi audit kaydını çevrimdışı doğrula

1. `ht_status` → `{"audit_export":true}`. Yanıtın ilk bölümünde `entries` ve `expected_head`, ikinci bölümünde ise gerçek dosya baytlarını taşıyan bir MCP eki vardır. Açık indirme bağlantısı oluşturulmaz; `ht_read` için kök dışına istisna yoktur.
2. `next_offset` boşsa eki `hardtools-audit.jsonl` olarak kaydet. Değilse aynı `snapshot` değerini `audit_snapshot`, dönen **bayt** konumunu `audit_offset` olarak verip `audit_export:true` ile devam et. Her `resource.blob` parçasını **ayrı ayrı** Base64’ten çöz, baytları artan `offset` sırasıyla birleştir. Sonraki çağrılar kayda eklenir ama bu kopyanın sonunu değiştirmez. Bir kapsamda son dört kopya, en fazla 15 dakika tutulur.
3. Kendi bilgisayarında, güvenilir CLI kopyanla çalıştır:

   ```sh
   node bundle/index.js --verify hardtools-audit.jsonl --expect-head "<ilk yanıttaki expected_head>"
   ```

   Başarıda `ok:true` ve kayıt sayısı, uyuşmazlıkta `ok:false` ve çıkış kodu `2` döner. `--expect-head` olmadan dosyanın sonundan **tam satırların** çıkarılması fark edilmeyebilir. Baş değerini JSONL’den ayrı sakla. Bu bir imza veya sunucunun her olayı dürüstçe kaydettiğinin kanıtı değildir.

Stdio’da mevcut sürecin zinciri; HTTP’de yalnızca mevcut OAuth onayının (veya aynı statik bearer’ı kullananların) araç/kaynak zinciri verilir. Token yenilemesi yeni kapsam açmaz. Süreç günlüğü ve başka onayların kayıtları HTTP aracıyla dışa aktarılamaz. Yeniden başlatma veya HTTP kapsamının 12 saat kullanılmaması yeni bir zincir başlatır. Kaydedilmiş çağrı argümanları proje bilgisi içerebilir; dosyanı özel tut.

### Audit günlüğü rotasyonu

Günlük dosyası `audit.maxSegmentBytes` (varsayılan **64 MiB**, `0` = hiç bölme) değerine ulaşınca mühürlenir (`segment_end`) ve kayıt `<ad>.s<n>.jsonl` dosyasında sürer; yeni dosyanın ilk kaydı (`segment_start`) önceki dosyanın son hash'ini ve kayıt sayısını taşır. Her segment kendi başına sıradan bir zincirdir (`seq` 0'dan başlar), bu yüzden tek bir segmenti doğrulamak eskisi gibi çalışır.

- Tüm zinciri doğrulamak için **ilk** segmenti ver: `node bundle/index.js --verify <ilk-dosya>`. Doğrulayıcı `segment_end` bağlantılarını izler; eksik, değiştirilmiş, başka bir segmentle yer değiştirilmiş dosyayı veya günlük klasörü dışına işaret eden bağlantıyı reddeder. Çıktıda birden çok segment varsa `segments` alanı görünür.
- `--expect-head` **son** segmente uygulanır.
- `audit.keepSegments` varsayılan **0**'dır: hiçbir dosya silinmez. `N > 0` verirsen yalnızca bu zincirin en yeni `N` segmenti kalır, eskiler **silinir** (ve `segments_pruned` kaydı düşülür). Bu, eski kanıtı bilerek atmaktır; sonraki bir segmentten doğrulamak mümkündür ve `anchoredAtSegment` ile belirtilir.
- `ht_status` dışa aktarması **geçerli segmenti** kapsar. Rotasyon olunca açık `audit_snapshot` değerleri geçersizleşir; yeni bir dışa aktarma başlat.
- Rotasyon başarısız olursa kayıt kaybolmaz (yazma mevcut dosyada sürer). `strict` gibi fail-closed profillerde o çağrı reddedilir.


### Kullanıcıya dosya ver: `ht_share`

- Projede zaten bulunan bir dosya: `{"source_path":"raporlar/özet.pdf","name":"Ozet.pdf","ttl_minutes":15}`. **Kaynak taşınmaz.** Paylaşılan kopya sonradan yapılan değişikliklerden etkilenmez.
- Aracın kendi çalışma klasörü **`/_tmp/hardtools-share/`** ilk proje kökündeki `_tmp/hardtools-share/` dizinine karşılık gelir; sistemin `/_tmp` dizinine yazma izni gerekmez. Örneğin `ht_write` ile `{"path":"_tmp/hardtools-share/not.txt","content":"Merhaba","mkdirp":true}`, ardından `ht_share` ile `{"path":"not.txt"}`. `source_path` ve `path` birlikte kullanılmaz.
- HTTP: kullanıcıya **“Dosyayı indir”** bağlantısını ilet. Bağlantıya sahip herkes o dosyayı indirebilir; MCP’ye erişim kazanmaz. Stdio: dışarıya sunucu açılmaz, dosya gerçek baytlarıyla MCP kaynağı olarak döner (istemcinin ek desteğine bağlıdır). İkisinde de yetkili istemci `resources/read` kullanabilir.
- `{"action":"list"}` kendi paylaşımlarının adını, boyutunu, SHA-256 özetini, bitişini ve `id`’sini verir. `{"action":"revoke","id":"<listeden alınan id>"}` sonraki indirmeleri durdurur; alınmış kopyaları geri alamaz. Varsayılan **10 dk**, aralık 1–60 dk. Dosya başına en fazla 2 MiB ve profil okuma limiti; süreç genelinde 32 dosya / 16 MiB. Sunucu yeniden başlarsa bağlantılar biter. Yalnızca açıkça seçilen izinli normal dosyalar paylaşılır; klasör yayını yoktur.

### Görsel ara ve göster: `ht_image_search`

`{"query":"Aydın Turkey","limit":4,"orientation":"landscape","file_type":"jpeg","thumbnail_width":250}`. API anahtarı gerekmez. Sonuçlar birer kaynak sayfası, boyutlar ve varsa eser sahibi/lisans ile döner. İlk üç uygun sonuç için yalnız URL değil, MCP `image` içeriği üretilir. Önizleme alınamazsa kaynak bağlantısı kalır. Kullanım koşullarını dosyanın kaynak sayfasında doğrula.

`limit`: 1–8; `thumbnail_width`: 120, 250 veya 500; `orientation`: `landscape`, `portrait`, `square`; `file_type`: `jpeg`, `png`, `webp`. Filtreler getirilen sayfaya uygulanır. `next_offset` varsa sonraki çağrıda `offset` olarak ver; yalnızca kaynak bilgisi için `previews:false` kullan. Ağ kapalıysa sorgu yapılmaz. Alan adı izin listesi kullanıyorsan arama için `commons.wikimedia.org`, küçük görseller için `thumb.wikimedia.org` ve `upload.wikimedia.org` gerekir. Genel arama metni Commons’a gönderilir. `{"query":"Fabric mod logo"}` bunun yerine `fabricmc.net` adresindeki [resmî Fabric projesinin](https://fabricmc.net/) 52×56 PNG logosunu kullanır; varsa izin listende bu alan adı da gerekir. Bu **Fabric API** veya rastgele bir modun ikonu değildir. Doğrulanmış mod logosu yoksa ya da önizleme doğrulanamazsa ilgisiz fotoğraf döndürülmez. Marka görseli için serbest kullanım lisansı varsayılmaz.

## Profiller

`strict` (`ht_fetch` ve görsel araması için `net.allowDomains` zorunlu, audit hatasında durur) · `balanced` (günlük geliştirme, `command` + `argv`) · `open` (`command` + `argv`). `strict` varsayılanı yalnız `argv`’dir. Mevcut özel `balanced` politikanda dolu `denyCommands`/`denyArgs` varsa açıkça `allowShellSyntax:true` demedikçe önceki `argv` davranışı korunur. **Profiller tek başına işletim sistemi sandbox’ı değildir.** Üçünde de varsayılan `shell.denyCommands` ve `shell.denyArgs` boştur. Bu, uzaktan kabuğu açmaz: `shell.enabled` ayrı bir ayardır.

Politika dosyası **yalnızca** `HARDTOOLS_CONFIG` veya `~/.hardtools/config.json` yolundan okunur, **asla çalışma alanından değil** (kötü niyetli bir repo kendi gevşek politikasını getiremesin). Bilinmeyen/typo anahtarlar hata verir. Örnek: `hardtools.config.example.json`. Öncelik: `--profile` > `HARDTOOLS_PROFILE` > dosya > `balanced`.

### `custom` profili: geliştirici odaklı, tamamen özelleştirilebilir

`"profile": "custom"` (ya da `--profile custom`). Taban: `balanced`'ın günlük geliştirme rahatlığı + `strict`'in yazma korumaları (`.git`, CI iş akışları…) + **audit hatasında durur** (`failClosed`). Başka bir yerleşik profilden başlamak için `custom.extends` ver (`strict`/`balanced`/`open`). Mevcut tüm ayarlar (`fs`, `shell`, `net`, `search`, `audit`) aynen geçerlidir; `custom` yalnızca şunları ekler. Hazır örnek: `hardtools.config.custom.example.json`.

| Ayar | Anlamı |
|---|---|
| `custom.extends` | Taban profil. Verilmezse `custom`'ın kendi geliştirici tabanı |
| `custom.tools.<araç>.enabled` | `false` → araç **operatör düzeyinde** kapanır: listelenmez, çağrılamaz, kullanıcı `ht_manage_tool` ile açamaz. `ht_status`, `ht_list_all_tools`, `ht_manage_tool` kapatılamaz |
| `custom.tools.<araç>.maxCallsPerMinute` | Süreç genelinde, aracın dakikadaki çağrı sınırı (kayan pencere); aşılınca `rate_limited` ile reddedilir ve audit'e yazılır |
| `custom.lock` | `true` iken yönetici paneli politika dosyasını **değiştiremez**; açmak yalnızca terminalden (`--policy unlock`) |
| `audit.maxSegmentBytes`, `audit.keepSegments` | Tüm profillerde geçerli, yukarıdaki rotasyon bölümüne bak |

Sıkı kurallar: kök olarak dosya sistemi kökü ya da çıplak ev dizini **her zaman** reddedilir (`custom.extends: "open"` olsa bile). `custom.tools`'ta bilinmeyen bir araç adı (typo) açılışta hata verir; yoksa o araç sessizce sınırsız kalırdı. `custom` bloğu yalnızca `profile: custom` iken geçerlidir. `custom` altında kullanıcının kendi komut/URL listesi (ayar sayfası) operatörün listesini **yalnızca daraltır** (kesişim); yerleşik profillerde bu liste operatörünkinin yerine geçer (aşağıdaki `SECURITY.md` notuna bak).

**Terminalden yönetim.** Politika dosyasını elle düzenlemek yerine (MCP aracı değildir, model erişemez):

```bash
node bundle/index.js --policy init                      # başlangıç custom politikası
node bundle/index.js --policy explain                   # etkin her ayar ve kaynağı (dosya | taban)
node bundle/index.js --policy set shell.timeoutMs 60000
node bundle/index.js --policy add fs.denyWrite 'secrets/**'
node bundle/index.js --policy set custom.tools.ht_fetch '{"maxCallsPerMinute":30}'
node bundle/index.js --policy validate                  # şema + lint
node bundle/index.js --policy lock                      # panel artık değiştiremez
```

Komutlar: `show`, `explain`, `get`, `set`, `unset`, `add`, `remove`, `validate`, `diff`, `init`, `lock`, `unlock`. Politikayı **gevşeten** bir değişiklik çıkış kodu `3` ile reddedilir; bilerek yapıyorsan `--allow-loosen` ekle. `add`/`remove` dosyada o anahtar yoksa **etkin diziden** başlar, taban girdiler silinmez. Her yazım atomiktir (geçici dosya + rename, `0600`), önceki dosya `config.json.bak-*` olarak saklanır (son 10), dosya başka biri tarafından değiştirildiyse yazılmaz. `shell.denyCommands`/`denyArgs`/`shellDenyPatterns` büyük/küçük harf duyarsız düzenli ifadelerdir ve geçersiz olanlar kaydedilmez. CLI, politika dosyası bozuk olsa bile çalışır (onarım için). Değişiklikler **sunucu yeniden başlayınca** geçerli olur.

**Yönetici panelinden.** HTTP modunda `HARDTOOLS_OPERATOR_TOKEN` tanımlı ve çalışan profil `custom` ise `/operator/policy` açılır: JSON editörü, önizleme (anahtar bazlı fark, gevşetme listesi, yeni lint bulguları), kaydet. Kaydetmek için yönetici oturumu **ve her kayıtta yönetici anahtarı** gerekir (hatalı denemeler girişle aynı sınıra tabidir); gevşeten değişiklik onay kutusu ister; sen düzenlerken dosya değiştiyse kayıt reddedilir; `custom.lock` açıksa hiç kaydedilmez. Audit'e yalnızca değişen anahtar yolları yazılır, değerler yazılmaz. Yerleşik profillerde bu sayfa yalnızca "custom profilde açıktır" notunu gösterir.

## Kurulum

```bash
npm ci && npm test               # kilitli bağımlılıklar + testler (derleme dahil)
npm run bundle                   # bundle/index.js (node_modules gerekmez)
```

### Pazar yerinden kurulum

**Eklentiler → Ekle → Pazar yeri ekle** penceresinde URL olarak `tickwarden/hardtools` girip **Eşitle**’yi seç. Katalog adı `hardtools-marketplace`, listelenen eklenti `hardtools`’dur. Bu alan GitHub depo adresini kullanır; buraya `/mcp` adresi, davet bağlantısı veya token yazılmaz.

Claude Code içinde aynı katalogdan yüklemek için:

```text
**Başkasına nasıl verilir:** [PAYLASIM.md](PAYLASIM.md) — plugin linki değil, `/mcp` adresi veya depo adresi paylaşılır.

/plugin marketplace add tickwarden/hardtools
/plugin install hardtools@hardtools-marketplace
```

Bu eklenti **yerel stdio** kullanır: çalıştırıldığı ortamda Node.js 20+ gerekir; paketlenmiş `${CLAUDE_PLUGIN_ROOT}/bundle/index.js` için `npm install` gerekmez. **Amacın claude.ai’yi çalışan uzak MCP’ye bağlamaksa** pazar yeri yerine **Bağdaştırıcılar → Özel bağdaştırıcı ekle**’yi kullan; o oturumun `BAGLAN.html` kartındaki **MCP adresini** (`…/mcp`) gir. [Bağlantı adımları aşağıda.](#github-actions-tek-dosyayla-bağlan)

Yerel geliştirmede bir proje klasöründen `claude --plugin-dir /hardtools/deposunun/yolu` ile de deneyebilirsin; yükleme sorunlarında `claude --debug` kullan. Kök dizin varsayılan olarak sunucunun çalışma dizinidir; `strict` ve `balanced` profilleri `/` ve ev dizininin kendisini reddeder.
**Önemli:** yerleşik `Bash/Edit/Write/WebFetch` kapatılmazsa Claude onları kullanmaya devam eder ve bu eklenti güvenliği artırmaz, sadece seçenek ekler. `claude-code-settings.example.json`'a bak (sözdizimini sürümünde doğrula).

#### Eklenti ayarları (`userConfig`)

Manifest artık yalnızca zorunlu alanları değil, **kullanıcıdan istenen ayarları ve iki MCP sunucusunu** bildirir. Claude Code eklentiyi etkinleştirirken bu alanları sorar; her seçenek `/config` panelinde satır olarak da görünür (`sensitive` ve çoklu seçim hariç). Değerler `settings.json` içindeki `pluginConfigs` altında, hassas olanlar platformun güvenli kimlik deposunda tutulur.

| Seçenek | Tip / varsayılan | Sunucudaki karşılığı | Nerede etkili |
|---|---|---|---|
| `profile` | `string`, `balanced` (`balanced`/`strict`/`open`/`custom`) | `HARDTOOLS_PROFILE` | Yerel ve uzak sunucu |
| `workspace_root` | `directory` (boş: çalışma dizini) | `HARDTOOLS_ROOTS` | Yerel sunucu |
| `allow_local_tools` | `boolean`, `true` | `HARDTOOLS_ALLOW_LOCAL_TOOLS` | **Kapalıyken salt okunur**: `ht_write`, `ht_edit`, `ht_shell` reddedilir |
| `allow_workspace_https` | `boolean`, `false` | `HARDTOOLS_WORKSPACE_HTTPS` | HTTP/izole çalışma modu; `ht_status.shell.network` |
| `workspace_name` | `string`, `project` | – (Actions girdisi) | Yalnızca `serve` yayını |
| `auto_renew` | `boolean`, `false` | – (Actions girdisi) | Yalnızca `serve` yayını |

Manifestteki sunucular:

- `hardtools` — yerel `stdio`, `node ${CLAUDE_PLUGIN_ROOT}/bundle/index.js`; yukarıdaki `env` değerleri `${user_config.…}` ile doldurulur. Bu kayıt `.mcp.json`'daki eşdeğerini eklenti içinde geçersiz kılar; `.mcp.json` eklenti dışı kullanım (düz `claude mcp add`, elle çalıştırma) için aynen durur.
- `hardtools-remote` — `http`, adresi `${user_config.server_url}` (varsayılan: `https://hardtools-mcp.fly.dev/mcp`; kurulumda değiştirilebilir). Kimlik doğrulama OAuth 2.1 ile keşfedilir (RFC 9728/8414/7591 + PKCE); manifestte statik başlık yok. Kendi sunucunu kullanacaksan `claude mcp add --transport http hardtools https://<senin-adresin>/mcp`.

**Not:** Uzak adres bir `user_config` şablonu olduğu için claude.ai özel bağdaştırıcı alanı bu kayıttan otomatik dolmayabilir. Web sohbetinde **Bağdaştırıcılar → Özel bağdaştırıcı ekle** ile `https://hardtools-mcp.fly.dev/mcp` (veya kendi adresin) elle girilmeli; OAuth akışı bağlanırken kendiliğinden başlar. Davranış değişikliği yalnızca açıkça kapatıldığında olur: `allow_local_tools` verilmezse sunucu eskisi gibi profil kurallarıyla yazma ve kabuk açar.

### Claude Desktop (stdio)
`claude_desktop_config.example.json` içeriğini Desktop'un MCP yapılandırmasına ekle. Desktop'ta çalışma dizini proje olmadığı için `HARDTOOLS_ROOTS` **zorunlu** pratikte.

### GitHub Actions: tek dosyayla bağlan

**Davet edildiysen:** Yayın sahibinin özelden gönderdiği kullanılmamış daveti Claude veya ChatGPT ile aynı tarayıcı profilinde bir kez aç. Açılan sayfa hangi `/mcp` adresini kullanacağını gösterir. 10 dakika içinde Claude → Settings → Connectors → Add custom connector (ChatGPT'de: Geliştirici modu açıkken Settings → Connectors → Add custom connector): ad `hardtools`, URL bu `/mcp` adresi; OAuth client ID ve secret boş. **Dosya, parola, terminal veya GitHub hesabı gerekmez.**

**Yayın sahibiysen:**

1. **Bir kez:** Repo → Settings → Secrets and variables → Actions → **New repository secret**. Adı **`HARDTOOLS_CONNECT_PASSWORD`** olsun. Parola yöneticisinden en az 20 rastgele karakter (en fazla 256; tek satır, başta/sonda boşluk yok) kullan ve kendine sakla. Bu GitHub hesap parolan değildir. Parolayı normal repo variable’a veya workflow girdisine yazma.
2. **Her yayın:** Actions → hardtools MCP → Run workflow → **`serve`**. Çalışan run’ın **Artifacts → hardtools-connect** ZIP’ini indir. İçinde yalnızca **`BAGLAN.html`** var. Windows’ta *Tümünü ayıkla*, dosyayı Edge, Chrome veya Firefox ile aç, bağlantı parolanı gir. Paket ya da PowerShell kurulmaz. Public ve private repolarda hiçbir düz metin token/davet yayımlanmaz.
3. **Daveti kopyala** → aynı tarayıcıda bir kez aç (veya bir kişiye özelden gönder). **MCP adresini kopyala** → Claude veya ChatGPT connector URL alanına yapıştır. Yalnızca yetkilendirme formu ayrıca *Access token* istiyorsa karttaki ilgili bölümü aç, sayfanın alan adını doğrula ve **yalın** token’ı kopyala. Header isteyen istemciler için `Authorization` değeri `Bearer ` önekiyle kopyalanır. Bağlantı parolası yalnızca yerel HTML’ye girilir, tünele değil.

Kabuk istiyorsan `serve` formunda **`allow_local_tools`** seç. Yayın sahibi `workspace_name` ile bu run’a özel **boş** çalışma klasörünün adını verir (varsayılan `project`; 1–48 ASCII harf/rakam, `_` veya `-`; harf ya da rakamla başlar). Bir host yolu, runner checkout’u veya önceki run’ın dosyaları seçilmez. `command` ve `argv` aynı alanda çalışır: komutun içinde `/work`, `cwd` için `.` veya alt klasör kullan. `auto_renew` seçimi ve klasör adını aktarır, dosyaları **taşımaz**. Bu seçenek `check-connection` için araçları açmaz.

**Komutlarda HTTPS çıkışı:** Yeni bir `serve` başlatırken `allow_local_tools` ile birlikte `allow_workspace_https` seç. İkincisi varsayılan olarak **kapalıdır**; mevcut oturumu değiştiren bir MCP komutu değildir. Açıkken `ht_status.shell.network` → `public-https-proxy`; kapalıyken etkin worker için `isolated`. Örnek: `ht_shell({"argv":["curl","-fsSI","https://example.com/"]})`. Git’in HTTPS taşıması da çalışır. `https_proxy` tanımayan yazılımların doğrudan internete çıkışı yoktur. Düz HTTP, SSH, UDP, yerel ağ ve metadata erişimi açılmaz. Proje dosyalarındaki veriler açık HTTPS üzerinden dışarı gönderilebilir; yalnız güvendiğin erişim sahipleriyle kullan. `auto_renew` zaten etkinse aynı seçimi aktarır; bekleme/kapanma sürelerini değiştirmez.

**Önceki sürümden geçiş:** Artık `age_recipient`, özel anahtar üretimi veya ayrı bir `connect.txt` yok. Eski `HARDTOOLS_AGE_RECIPIENT` yeni secret’ın yerini tutmaz. Önceden indirilmiş eski bir paketi açmak için [genel BAGLAN.html](bundle/BAGLAN.html) dosyasını **Download raw file (↓)** ile indir, kendi bilgisayarında aç. Eski ZIP’i seç veya “Eski connect.txt metnini yapıştır” bölümüne tam age metnini ya da yalnız `YWdl…` gövdesini yapıştır. Bu, access token değildir; şifreli eski paketi açmak için yine **o run’ın kendi özel anahtarı** gerekir. Yeni parola eski paketi açmaz. SSH alıcılı eski paketlerde o paketin terminal kılavuzunu kullan.

Kart canlılığı sorgulamaz. Run iptal edilirse/sonlanırsa eski URL ve token artık çalışmaz. `check-connection` yalnızca kısa bir doğrulamadır, yayın değildir. Manuel yayın ~5 saat 45 dakika açık kalır; `auto_renew` varsayılan olarak kapalıdır. Bir sonraki yayın yeni adres/token üretir. Parola değiştirilirse yeni paketler yeni parolayı, kaydedilmiş eskiler o run sırasındaki parolayı ister. Summary veya canlı log gerekmez.

### Uzak / HTTP modu (web dahil: **sınırlı**)
```bash
export HARDTOOLS_HTTP_TOKEN=$(openssl rand -hex 32)
node bundle/index.js --http --port 8787 --profile balanced      # 127.0.0.1'e bağlanır
```
- Statik bearer token (`Authorization: Bearer <HARDTOOLS_HTTP_TOKEN>`) **Claude Code / Desktop** için çalışır (başlık gönderebilirler).
- **claude.ai web / Claude uygulaması ve ChatGPT**: özel bağlayıcı penceresi başlık gönderemez; bu yüzden sunucu minimal, durumsuz bir **OAuth 2.1** sunucusu olarak çalışır (RFC 9728 + RFC 8414 keşfi, RFC 7591 dinamik istemci kaydı, PKCE S256). Bağlayıcıyı `/mcp` adresiyle ekle ve OAuth istemci alanlarını boş bırak; onay adımı yapılandırmaya bağlıdır: `HARDTOOLS_OAUTH_GITHUB_CLIENT_ID` (ve `HARDTOOLS_OAUTH_ALLOWED_LOGINS`/`_EMAILS`) ayarlıysa `/authorize` **GitHub girişi** başlatır — varsayılan olarak device flow (github.com/login/device adresinde tek kullanımlık kod, istemci sırrı saklanmaz); `HARDTOOLS_OAUTH_GITHUB_CLIENT_SECRET` de ayarlıysa yetkilendirme kodu yönlendirmesi kullanılır. Yalnızca izin listesindeki hesaplar kod alır. GitHub yapılandırması yoksa yedek sayfa `HARDTOOLS_HTTP_TOKEN` ister. Kullanılmış bir davet oturumu da bu token'ı girmeden yetkilendirebilir (erişim token'ları 1 saat, yenileme token'ları 12 saat yaşar; sunucu yeni bir sırla yeniden başladığında hepsi geçersiz olur). Yönlendirme adresleri `https://claude.ai|claude.com/api/mcp/auth_callback`, ChatGPT bağlayıcı callback'leri (`https://chatgpt.com/connector_platform_oauth_redirect` ve `https://chatgpt.com/connector/oauth/{callback_id}`) ve loopback ile sınırlıdır; `HARDTOOLS_OAUTH_REDIRECT_URIS` (virgülle ayrılmış, tam eşleşme) ile ekleme yapabilirsin.
- Bu deponun testleri ve resmi MCP SDK OAuth istemcisiyle doğrulandı; **canlı claude.ai penceresinde henüz doğrulanmadı**.
- **ChatGPT (özel MCP bağlayıcısı)**: aynı `/mcp` adresi ve aynı OAuth akışı kullanılır. ChatGPT, OAuth callback'ini `https://chatgpt.com/connector/oauth/{callback_id}` olarak gönderir (sunucu RFC 9207 `iss` döndürmediği için sabit `connector_platform_oauth_redirect` yerine bu kullanılır); sunucu chatgpt.com üzerindeki yalnızca bu iki callback biçimini (sabit `connector_platform_oauth_redirect` ve `connector/oauth/{callback_id}`) kabul eder. Geliştirici modu açık olmalı; ChatGPT tarafında kayıt ve gerçek bağlantı **henüz canlı doğrulanmadı**.
- HTTP’de yazma ve kabuk varsayılan **kapalı**. Kendi sunucunda `HARDTOOLS_HTTP_ALLOW_LOCAL_TOOLS=1` ile ve **tek, özel bir `HARDTOOLS_ROOTS` proje klasörü** seçerek aç. Proje, audit/konfig ve yönetim dosyalarından ayrı olmalı; içine sır, host soketi veya başka bağlama noktası koyma. Bu alan aynı yayına erişenlerce paylaşılır.
- HTTP kabuğu için Linux (Debian/Ubuntu birleşik `/usr` düzeni), procfs, `--ro-bind-fd` destekleyen `/usr/bin/bwrap` ve çalışan kullanıcı ad alanları gerekir. GitHub işi dağıtım paketini kullanır. Başlangıç sınaması başarısız olursa sunucu **host kabuğuna geçmez**. Kabuksuz, yalnız dosya yazılabilen HTTP kullanımı için politikada `shell.enabled:false` ayarlanabilir. Yerel stdio bu bağımlılığı gerektirmez.
- Worker’a proje `/work`, salt okunur sistem araçları/kütüphaneleri ve Node bağlanır. `/tmp` çağrıya özeldir; host ağı hiçbir zaman paylaşılmaz. Varsayılan olarak internet çıkışı da yoktur. Kendi sunucunda izole kabuğa ek olarak `HARDTOOLS_WORKSPACE_HTTPS=1` verildiğinde yalnız proxy üzerinden genel HTTPS hedeflerine çıkılabilir. Runner’ın evi, workflow dosyaları, yönetim soketleri, token’ları ve yönetim ortamı aktarılmaz. Web verisi için `ht_fetch` kendi politikasını kullanır. TLS sonlandırma (ters vekil/tünel) ve `HARDTOOLS_ALLOWED_HOSTS` yapılandırması yayın sahibine aittir.


### Public modlar: girişsiz bağlanma ya da giriş zorunlu (0.5.2)

`HARDTOOLS_PUBLIC` sunucunun kimlik davranışını belirler. Girişsiz modlarda MCP adresi hiç 401 dönmez ve OAuth keşif belgeleri yayınlanmaz; bu yüzden claude.ai bağlayıcı eklerken **"Oturum açma gerekli"** satırını göstermez, **Ekle** ile doğrudan eklenir.

| Mod | Bağlayıcı adresi | Giriş | Araçlar |
|---|---|---|---|
| `open` | `https://<host>/mcp` | **zorunlu** — statik bearer ya da OAuth oturumu (keşif yayınlanır, 401 + `www-authenticate` döner) | **tüm araçlar (21)** |
| `open` + `HARDTOOLS_PUBLIC_TOOLS=safe` | `https://<host>/mcp` | yok | güvenli küme: `ht_read`, `ht_glob`, `ht_search`, `ht_status`, `ht_user_input`, `ht_image_search`, `ht_fetch`, `ht_share` |
| `open` + `HARDTOOLS_PUBLIC_TOOLS="ht_read,ht_glob,…"` | `https://<host>/mcp` | yok | yalnız listelenen araçlar |
| `key` | `https://<host>/c/<anahtar>` | yok — anahtar (≥32 karakter) adreste kimlik yerine geçer | **tüm araçlar (21)** |

```bash
# Fly: tüm araçlar + giriş zorunlu (claude.ai'de "Bağlan"a basınca giriş akışı çıkar)
fly secrets set HARDTOOLS_PUBLIC=open HARDTOOLS_HTTP_TOKEN=$(openssl rand -hex 32) -a hardtools-mcp
# tüm araçlar, giriş istemez (adres anahtarlı):
fly secrets set HARDTOOLS_PUBLIC=key HARDTOOLS_PUBLIC_KEY=$(openssl rand -hex 32) -a hardtools-mcp
# girişsiz ama yalnız okuma (0.5.1'in open davranışı):
fly secrets set HARDTOOLS_PUBLIC=open HARDTOOLS_PUBLIC_TOOLS=safe -a hardtools-mcp
```

- **`open` + tam araç seti kasten anonim bir kapı değildir.** Yazma, silme ve kabuk araçları ancak kimlik doğrulandıktan sonra listelenir. Token ya da GitHub OAuth tanımlı değilse sunucu açılışta uyarır ve her MCP isteği 401 döner (`/healthz` → `"login":"required"`).
- claude.ai istemcisi özel başlık gönderemediği için `open` modunda giriş **OAuth ile** yapılır: `HARDTOOLS_OAUTH_GITHUB_CLIENT_ID` + `HARDTOOLS_OAUTH_ALLOWED_LOGINS` (sır gerekmez, device flow) ya da GitHub'sız kurulumda `/authorize` sayfasındaki token formu. Ayrıntı: yukarıdaki OAuth bölümü.
- **Girişsiz modlar** (`key`, `open` + araç listesi): `/.well-known/oauth-*`, `/authorize`, `/register`, `/token` **404** döner, `www-authenticate` hiç gönderilmez, `GET /connect` (ve `GET /c/<anahtar>`) yapıştırılacak adresi gösteren Türkçe sayfayı döner.
- Girişsiz modlarda statik bearer ve OAuth akışı yine çalışır: aynı sunucu hem oturumsuz bağlayıcıya hem yetkili istemciye hizmet eder.
- `key` modunda adresi bilen tam yetkiye sahiptir; adresi paylaşacaksan `open` + araç listesi daha güvenli.

### İzole kabuk: kalıcı `/tmp`, `apt` ve büyük indirmeler (0.5.3)

- **`/tmp` artık oturum boyunca kalıcı**: proje hacminde `<kök>/.hardtools/{tmp,home,bin,root}` tutulur ve `/tmp`, `$HOME` olarak bağlanır. Aynı oturumdaki `ht_shell` çağrıları arasında indirdiğin dosyalar, `pip install --user` ve açtığın arşivler kaybolmaz. Uçucu davranış için `HARDTOOLS_SESSION_TMP=0`.
- **`apt` kaynakları artık görünür**: `/etc/apt` kopyası kazı alanına yazılır ve `http://` adresleri `https://`'e çevrilir (izole kabuğun çıkışı yalnız HTTPS:443 CONNECT). Böylece `apt-get update` ve `apt-get download` çalışır; `lists` ve `archives` yazılabilir.
- **Sistem geneline kurulum yine yapılamaz**: kök dosya sistemi salt okunur, `dpkg` veritabanı salt okunur. Paket kullanmak için: `apt-get download <paket>` → `dpkg -x <paket>.deb /work/.hardtools/root` → `/work/.hardtools/root/usr/bin` zaten `PATH`'te. Tek seferlik araçlar için `/work/.hardtools/bin` de `PATH`'te.
- **Büyük indirmeler kesilmez**: çıkış vekilinin bütçesi çağrı başına **4 GiB** (eski 64 MB) ve boşta kalma sınırı **120 sn** (eski 15 sn — yavaş aynada "Proxy CONNECT aborted" buna takılıyordu). Ayarlar: `HARDTOOLS_WORKSPACE_EGRESS_MB`, `HARDTOOLS_WORKSPACE_EGRESS_IDLE_S`.

### Sunucu düşerse: gözcü + keepalive (0.5.1)

- **Konteyner gözcüsü** (`deploy/fly/entrypoint.sh`): node süreci çıkarsa üstel geri çekilmeyle (1→30 sn, 60 sn'den uzun çalışmadan sonra sıfırlanır) yeniden başlatır; `/healthz` üst üste 3 kez yanıtsız kalırsa süreci öldürüp geri getirir. Her yeniden başlatma `/data/supervisor.log` ve `/data/restarts` dosyasına yazılır.
- **Süreç içi watchdog (0.5.2)**: olay döngüsü **iki ölçüm üst üste** 30 saniyeden fazla kilitlenirse süreç kendini kapatır (`audit: watchdog_exit`); tek seferlik kısa donmalar (host taşıması, CPU kıtlığı) yeniden başlatma sebebi olmaz.
- **Keepalive** (`scripts/keepalive.sh` + `.github/workflows/keepalive.yml`): 5 dakikada bir `/healthz` yoklanır. Trial hesapta makine boşta duruyorsa bu istek onu uyandırır; üç deneme de başarısız olursa `FLY_API_TOKEN` varsa machines API'siyle makine yeniden başlatılır.
  ```bash
  HARDTOOLS_URL=https://hardtools-mcp.fly.dev FLY_APP=hardtools-mcp FLY_API_TOKEN=... scripts/keepalive.sh
  ```

### `ht_user_input` v2 (0.5.1)

- `fields[]` ile **tek formda birden çok soru** (8'e kadar). Yanıtlar `$HT_USER_INPUT` (JSON) ve her alan için `$HT_USER_INPUT_<AD>` olarak komutlara geçer.
- `choices` → açılır liste, `default` → önceden dolu değer, `placeholder`/`help` → form içi açıklama, `required` → boş bırakılamaz.
- `action=get` + `wait_seconds` (**1–120**) → **uzun yoklama**: model tek çağrıda kullanıcıyı bekler, "bir daha get çağır" turu gerekmez.
- `dedupe_key` → açık bir formu yeniden kullanır (ikinci bağlantı üretmez); `action=list` açık istekleri sayar.
- Tarayıcıda **Vazgeç** düğmesi (`action=cancel` → model `status=cancelled` görür), kalan süre bilgisi ve mobil uyumlu form.
- Sır alanları: modele `<secret>` döner, denetim kaydına yazılmaz, komut çıktısında `[redacted:HT_USER_INPUT]` ile maskelenir; yanıt sayfası sırrı bir daha göstermez.
- Örnek: `ht_user_input {title:"Yeni servis", fields:[{name:"ad",title:"Ad"},{name:"port",title:"Port",kind:"number",default:"8080"},{name:"mod",title:"Mod",choices:["dev","prod"]},{name:"token",title:"Token",secret:true,required:false}], wait_seconds:60}`

### `ht_ask` (0.5.4) — tek çağrıda soru

`ask_user_input` benzeri, ama MCP üzerinden çalışır ve cevap aynı turda gelir:

```json
{"question": "Hangi ortamlar?",
 "options": [{"label": "dev", "description": "hızlı"}, "stage", "prod"],
 "multi": true, "allow_custom": true, "wait_seconds": 90}
```

- `options` 2–12 seçenek; nesne verilirse açıklama seçeneğin yanında görünür.
- `multi: true` → onay kutuları, cevap dizi olarak (`selected: ["dev","prod"]`).
- `allow_custom` (varsayılan açık) → "Başka bir şey" kutusu; doluysa `custom` alanı döner.
- **İlk çağrı beklemez** (0.5.6): `status: "pending"` + `url` + `message` döner; model `message`'ı yanıta yapıştırır, kullanıcı tek dokunuşla açıp yanıtlar, sonra `request_id` ile tekrar çağrılır. `wait_seconds` yalnızca bağlantı önceden gösterildiyse verilir (0–120).
- `action=cancel` açık soruyu iptal eder (model `cancelled` görür).
- Cevap `ht_user_input`'un aynı form motorundan gelir: aynı oturum, aynı `$HT_USER_INPUT` değişkenleri.

### 0.5.3 değişiklikleri

- İzole kabukta `/tmp` **oturum boyunca kalıcı** (proje hacminde `.hardtools/`), `apt-get update`/`apt-get download` çalışır, büyük indirmeler 4 GiB bütçe ve 120 sn boşta sınırıyla kesilmez.
- `PATH` içine `/work/.hardtools/bin` ve `/work/.hardtools/root/usr/bin` eklendi; `HOME` kalıcı kazı alanına taşındı.

### Herkese açık GitHub girişi (0.5.5)

Varsayılan davranış allowlist'tir. **Her GitHub hesabının** bağlanmasını istiyorsan:

```bash
fly secrets set HARDTOOLS_OAUTH_ALLOW_ANY=1 -a hardtools-mcp
# eşdeğeri: HARDTOOLS_OAUTH_ALLOWED_LOGINS="*"
```

- `*` verilirse veya `HARDTOOLS_OAUTH_ALLOW_ANY=1` ise allowlist tamamen yok sayılır: GitHub'ın doğruladığı her hesap oturum açar (kimlik yine GitHub'dan gelmek zorunda; boş login kabul edilmez).
- **Uyarı:** bu ayarla adresi bilen herkes, GitHub hesabıyla giriş yapıp **tüm araçları** (yazma, silme, kabuk dahil) kullanabilir. Sadece "kimlik doğrulaması olmayan botlar girmesin" istiyorsan uygundur; gerçek bir erişim sınırı istiyorsan allowlist kullan.
- Açılışta günlükte `uyarı: HARDTOOLS_OAUTH_ALLOW_ANY açık — … HER hesap bağlanabilir` satırı görünür.
- Boş allowlist + `CLIENT_ID` hâlâ reddedilir (herkesin girişinin sessizce kapanmasını önlemek için).

### Form cevapları yeniden başlatmaya dayanıklı (0.5.7)

`ht_ask` / `ht_user_input` istekleri artık hacimde saklanır: `${audit dizini}/../state/inputs.json` (atomik yazma, 0600).

- Sunucu yeniden başlarsa **cevaplanmış formlar kaybolmaz**: `request_id` ile okunabilir.
- **Sır içeren formlar diske hiç yazılmaz** (bilinçli sınır): yeniden başlatmadan sonra sır formu kaybolur.
- Bilinmeyen/eski `request_id` artık hata değil, `{"status":"lost"}` + "soruyu yeniden sor" yönlendirmesi döner — modelin çağrısı kilitlenmez.
- Fly deneme hesabı makineyi 5 dakikada bir yeniden başlattığı için bu, form akışının çalışması için gerekli.

### Oturum bazlı çalışma alanı (0.5.8)

Her kimlik **kendi `/work` kökünü** alır; bir oturumda klonlanan depo başka oturumlarda görünmez.

- Kök: `<HARDTOOLS_ROOTS[0]>/u-<sha256(kimlik)[:16]>` (0700). Kimlik = OAuth oturumu, `/c/<anahtar>` ya da anonim bağlantı.
- `static` (operatörün `HARDTOOLS_HTTP_TOKEN`'ı) taban kökte kalır; sunucu yönetimi ve mevcut dosyalar oradadır.
- Formlar (`ht_user_input`/`ht_ask`) ve paylaşım bağlantıları ortak kalır (kimlikle ayrılır) — tarayıcıdan açılan link her oturumda çalışır.
- `HARDTOOLS_PER_SESSION_WORKSPACE=0` eski tek-paylaşılan-kök davranışına döner.
- Oturum kökleri hacimde birikir; `ht_status` hangi kökte olduğunuzu gösterir.

### Sunucu yanlışlıkla silinirse (Fly panosu → Machines → Destroy)

Veri **/data hacminde** durur; makineyi silmek hacmi silmez. Geri getirmek için:

```bash
flyctl deploy -a hardtools-mcp --remote-only --ha=false     # yeni makine, aynı hacim
flyctl volumes list -a hardtools-mcp                        # hacim "created" ve bağlanmış olmalı
curl -s https://hardtools-mcp.fly.dev/healthz               # {"ok":true,...}
```

- Sırlar (`HARDTOOLS_OPERATOR_TOKEN`, `HARDTOOLS_HTTP_TOKEN`) uygulama düzeyinde olduğu için
  yeni makineye otomatik gelir; hesaplar, çalışma alanları, ayarlar ve denetim kaydı korunur.
- Hacim de silindiyse `flyctl volumes create hardtools_data --region fra --size 3` ile yeni hacim
  açılır; eski veri kurtarılamaz (yalnızca snapshot varsa geri yüklenebilir).
- **Otomatik onarım:** `.github/workflows/keepalive.yml` 5 dakikada bir `/healthz`'i yoklar;
  makine uykuya dalmışsa yeniden başlatır, **bütün makineler silinmişse `flyctl deploy` ile
  yeniden dağıtır** (hacim yeniden bağlanır). `KEEPALIVE_RECREATE=0` ile kapatılabilir.

### 1.5.45 — npm paketi tam kaynağı içerir

- **npm paketi:** `src/` ve derlenmiş `dist/` yanında `reader/`, `bundle/` (bağlantı kartı sayfası dahil), `scripts/`, `deploy/`, `chatgpt-plugin/`, `test/`, örnek yapılandırmalar ve belgeler de paketlendi. Böylece paket, Fly imajındaki gibi kaynaktan yeniden derlenebilir.
- **Sürüm:** 1.5.44 zaten yayınlı, bu yüzden 1.5.45.

### 1.5.44 — npm paketi kaynak kodunu içerir

- **npm paketi:** `files` alanına `src/` ve `tsconfig.json` eklendi; yalnızca `dist/` içeren paket yarım kalıyordu.
- **Sürüm:** 1.5.43 zaten yayınlı olduğu için 1.5.44. Sürüm bilgisi `package.json`, `src/version.ts`, eklenti manifestleri ve bundle'da aynıdır.

### 1.5.43 — Türkçe metinler ve npm yayın iş akışı

- **Türkçeleştirme:** kod yorumları, hata mesajları, araç açıklamaları, panel ve dokümantasyon Türkçeye çevrildi. OAuth hata kodları, HTTP başlıkları, ortam değişkenleri, araç adları ve RFC/protokol tanımlayıcıları İngilizce kaldı; araç adları ve parametreleri değişmedi.
- **npm yayını:** `publish-npm.yml`, `main`'e push edildiğinde ve `workflow_dispatch` ile (confirm alanına `PUBLISH`) çalışır. Sürüm npm'de zaten yayınlıysa push'ta yayın atlanır; elle çalıştırmada iş durur.

### 1.5.42 — Kaydırmalı oturum: uzun süre kullanılmazsa kopmaz

**Sorun:** oturum çerezi ömrü sabit 12 saat ve istek başına tazelenmiyordu — 12 saat kullanılmazsa
çerez erkekleyip kullanıcı tekrar giriş yapıyordu. Operator panel çerezi de sabit 1 saat, OAuth
refresh token 12 saatti.

**Çözüm: kaydırmalı oturum (sliding session).** Geçerli çerezle gelen **her** istek çerez ömrünü
tazelenir: kullanıcı aralıklarla kullandığı sürece oturum "N gün boyunca sürekli kullanılmazsa"
değil, "N gün boyunca hiç kullanılmazsa" biter.

| Değişken | Varsayılan | Etkisi |
|---|---|---|
| `HARDTOOLS_SESSION_TTL_HOURS` | **7 gün** (168) | `/settings`, `/local`, panel oturum çerezi ömrü (saniye cinsinden ayarlanır) |
| `HARDTOOLS_OP_TTL_HOURS` | **12 saat** (43200) | Yönetici panel (`ht_op`) oturum çerezi ömrü |
| `HARDTOOLS_REFRESH_TTL_HOURS` | **30 gün** | OAuth refresh token ömrü (MCP bağlantısı uzun süre kullanılmazsa düşer) |

- Oturumsuz istek çerez tazelenmez; çıkış (`Max-Age=0`) tazelenişi ezmez.
- Parola değişimi / çıkarılan hesap / çıkış iptalleri still geçerli çerezi düşürür.
- 1.5.41 — `ht_fetch_html`: HTML'i ham getir, script'ler ve CSS korunur

`ht_fetch` düz metin döndürürken `ht_fetch_html` sayfayı **HTML olarak** getirir: `<script>`,
`<style>`, yorumlar, öznitelikler ve işaretleme korunur — inspect etme, dosyaya yazma veya
çevrimdışı önizleme için.

- **Güvenlik modeli `ht_fetch` ile AYNI ağ katmanında:** şema/port/alan adı allowlist, özel +
  loopback + metadata adres reddi (bağlantı anında DNS doğrulama, DNS rebinding'e karşı), her
  yönlendirmede yeniden doğrulama, boyut/süre bütçesi, açma bombası sınırı. **Sunucu HTML'i
  hiç çalıştırmaz** — çıktı `<untrusted_html>` içine sarılır ve veri olarak işlenir.
- **CSS desteği:** `css:"keep"` (varsayılan, bağlantılar korunur) · `css:"inline"` (harici
  stylesheet'lar aynı korumalarla alınıp `<style>` içine gömer — sayfa çevrimdışı çalışır,
  CSS içindeki kapanış etiketleri kaçırılır) · `css:"strip"` (CSS tamamen atılır).
- **Script kontrolü:** `scripts:"keep"` (varsayılan — "script'ler dahil") · `scripts:"strip"`.
  `sanitize:true` script, `on*` olay işleyicileri, `javascript:` URL'leri, iframe/object/embed/base,
  meta refresh ve form hedeflerini nötrler — **dosyayı tarayıcıda açacaksan bunu kullan.**
- **Uyarılar her seferinde çıkar:** script sayısı, `on*` işleyiciler, `javascript:`, iframe, form,
  prompt-injection sezgileri, HTTP hataları, kesme. `headers:true` ile yanıt başlıkları da yazılır.
- **Yalnızca HTML** kabul edilir; JSON/görsel için hata belirtiler (düz metin için `ht_fetch`).
  `max_chars` (varsayılan 60k) + `start_index` ile sayfalama.

### 1.5.40 — `ht_operator`: panelin yaptığı her şey sohbetten

`/operator` panelini açmadan yönetici işlemleri (davet kodu, hesap açma, parola sıfırlama, silme,
kilidi açma, MCP anahtarı yenileme, kayıt modu) MCP aracıyla yapılır.

- **`HARDTOOLS_OPERATOR_TOKEN` yoksa araç hiç duyurulmaz ve çalışmaz** (16+ karakter şart).
- `action:"login"` → 15 dakika geçerli **tek kullanımlık bağlantı**; tarayıcıda anahtarı yazınca
  30 dakikalık **araç oturumu** açılır (panel çerezi de verilir). Sonraki çağrılar anahtarsız çalışır.
  (Alternatif: çağrıya `token` alanı eklersen oturum gerekmez.)
- `action:"get"` → hesap listesi/detayı ya da `invite:true` ile **davet kodu**; kod ve MCP anahtarı
  **sensürlü** yazılır (`ABCD••••••`), tamamı yalnızca 5 dakikalık tek seferlik bağlantıda açılır.
- `action:"set"` → hesap aç (boş parola = üret), parola sıfırla, sil, kilidi aç, bağlantı anahtarını
  yenile, `signup:"first|open|off|env"` ile kayıt modunu değiştir.
- `action:"logout"` → araç oturumu + panel çerezi kapanır.
- **`confirm`** zorunlu: hesap silme (`confirm:"<kullanıcı>"`), parola sıfırlama (aynı),
  anahtar yenileme (aynı), `signup:"off"` (`confirm:"off"`), çıkış (`confirm:"logout"`).
- Panel ile **tam parite**: kayıt modu panelde de görünür/değiştirilir, panelden çıkış araç
  oturumunu da kapatır, araç oturumu panelde "Araç oturumu: N sn" olarak görünür.
- Sırlar sohbete düşmez; her hassas değer tek seferlik `/operator/r/<id>` bağlantısında açılır.

Örnekler:
```jsonc
{"action":"login"}
{"action":"get"}                                   // hesaplar + bekleyen kod + kayıt modu
{"action":"get","invite":true,"ttl_minutes":1440}  // kod sensürlü + tek seferlik bağlantı
{"action":"set","user":"ali","password":""}        // hesap aç, güçlü parola üret
{"action":"set","user":"ali","confirm":"ali"}      // parola sıfırla
{"action":"set","user":"ali","confirm":"ali"}      // ...ya da sil (parola verilmezse siler)
{"action":"set","signup":"open"}
{"action":"logout","confirm":"logout"}
```

### 1.5.39 — yönetici paneli (tarayıcıdan davet kodu)

Fly.io panosunda web terminal yok (kaldırıldı); davet kodu üretmek, hesap açmak ve parola
sıfırlamak yalnızca `flyctl ssh console` ile mümkündü. Artık tarayıcıdan:

- `/operator` sayfası: `HARDTOOLS_OPERATOR_TOKEN` (Fly panosu → Secrets, en az 16 karakter) ile giriş.
- Davet kodu üret (30 dk / 24 saat / 7 gün / 30 gün), kodsuz hesap aç, parola sıfırla (güçlü parola
  üretir ve bir kez gösterir), kilidi aç, hesap sil.
- Üretilen kod/parola POST yanıtında değil, kısa ömürlü `?reveal=` bağlantısında gösterilir:
  sayfa yenilenince ikinci kod üretilmez.
- Güvenlik: MCP bearer'ından **ayrı** anahtar, HMAC imzalı `HttpOnly` çerez (jti ile sunucu tarafı
  iptal), 6 hatalı denemeden sonra 10 dakika kilit, çapraz origin reddi, denetim kaydı.
- Anahtar tanımlı değilse panel açılmaz; sayfa yalnızca nasıl tanımlanacağını anlatır (kısa anahtar
  da paneli açmaz).

### 1.5.38 — çalışma alanı: hesap başına TEK kök (varsayılan)

Bir hesaba bağlı **tüm Claude ve ChatGPT sohbetleri aynı dosyaları görür**: kök `<HARDTOOLS_ROOTS[0]>/a-<sha256(hesap)[:16]>`.
Böylece "her yeni sohbet boş geldi, dosyalarım kayboldu" durumu biter. Hesaplar birbirinden tamamen ayrıdır;
bir hesabın kökü başka hesaba ne listelenir ne devralınabilir.

- Katı sohbet izolasyonu isteyen kurulum: `HARDTOOLS_PER_SESSION_WORKSPACE=1` (her sohbet ayrı `u-<hash>`).
- Eski sürümlerden kalan `u-…` dizinleri `/workspaces` sayfasında görünür; **Devral** dosyaları hesap köküne taşır
  (var olanın üzerine yazmaz, `.hardtools`/geri dönüşüm kutusu taşınmaz).
- `/workspaces` "Devral" işlemi model aracıyla **aynı sahiplik doğrulamasını** kullanır; başka hesabın dizini reddedilir.
- Operatör bearer'ı (`static`) taban kökte kalır.

### Yerel hesap yönetimi (1.5.36)

Kayıt varsayılan olarak `first` (yalnız ilk hesap). Sonraki hesaplar ve unutulan parolalar için operatör komutları
(sunucu başlatmadan çalışır, `flyctl ssh console -a <app> -C "node /app/bundle/index.js …"`):

```bash
node bundle/index.js --local-user list
node bundle/index.js --local-user invite --ttl 1440      # tek kullanımlık kayıt kodu
node bundle/index.js --local-user add <ad> --password-stdin
node bundle/index.js --local-user passwd <ad> --password-stdin
node bundle/index.js --local-user del <ad>
```

- Kayıt kapalıyken `/local` sayfası **davet kodu** alanı gösterir; kod tek kullanımlıktır ve sürelidir.
- Oturum içinden **parola değiştirme** (`/local`) ve **bağlantı anahtarını yenileme** var.
- Oturum çerezi imzalıdır (kimlik + veriliş zamanı + tür); parola değişimi, hesap silme ve çıkış o çerezleri anında düşürür.
- CLI değişiklikleri çalışan sunucuda **anında** geçerlidir (dosya damgası izlenir); hatalı deneme kilidi de açılır.

### Sohbet bazlı çalışma alanı (0.5.9)

0.5.8'de kök **hesap** başına ayrıldı; aynı hesabın iki sohbeti hâlâ aynı `/work`'ü görüyordu. 0.5.9 kökü **MCP oturumu** (sohbet) başına ayırır:

- `initialize` isteğinde sunucu bir `Mcp-Session-Id` üretir; sonraki istekler aynı kimlikle aynı köke düşer: `<HARDTOOLS_ROOTS[0]>/u-<hash(oturum)>`.
- İstemci oturum kimliği göndermezse (eski davranış) hesap köküne düşer: `<HARDTOOLS_ROOTS[0]>/a-<hash(hesap)>`.
- Eşleme `/data/state/sessions.json` içinde: yeniden başlatmadan sonra aynı kimlik yine aynı dizini bulur.
- `static` (operatör bearer) taban kökte kalır. `HARDTOOLS_PER_SESSION_WORKSPACE=0` her şeyi kapatır.
- **Değişkenler (`ht_add_var`) sahiplik düzeyinde**: sohbet değişse de aynı hesabın sırları yerinde kalır (dosyalar sohbet bazlı, sırlar hesap bazlı).
- `ht_status` artık `session` alanını gösterir: iki sohbette farklı `s-…` görüyorsan kökler ayrı.

### 0.5.11 — ayar sayfası, ortak arayüz, bot kapısı, arka plan komut

**Arayüz (`src/ui.ts`)** — tüm tarayıcı sayfaları (OAuth, davet, form, bağlan, ayarlar) tek ortak CSS ve tek script setini kullanır:
- **Koyu mod** (varsayılan) ve **kör mod** (aşırı beyaz olmayan sıcak açık tema) düğmeleri; seçim `localStorage`'da.
- Form gönderen **buton hemen `disabled` olur**, "İşleniyor…" yazar, iş bitince (ya da 20 sn sonra) geri açılır; çift gönderim engellenir.
- CSP: `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'` — dış kaynak yok.

**Bot kapısı** — GitHub girişi bittikten sonra, yetki kodu üretilmeden önce `/oauth/human`: aritmetik soru + gizli tuzak alanı + en az 900 ms. Durum imzalı token'da, sunucu belleğine bağlı değil. Sadece GitHub akışlarına uygulanır (operatör token formu etkilenmez).

**Ayar sayfası `/settings`** — kullanıcı bazlı (GitHub login / operatör):
- Araçları tek tek aç/kapat (kapalı araç MCP listesinde görünmez ve çağrılamaz).
- Ağ isteklerini aç/kapat, allowlist'i aç/kapat, izinli komut ve URL ekle/çıkar.
- **Çıkış**: sunucu o kullanıcının grant'larını iptal eder (MCP bağlantısı 401 ile düşer); Claude veya ChatGPT tarafındaki kaydı silme adımı sayfada yazar.
- Ayarlar `<audit>/state/settings.json` (0600); çerez HMAC ile imzalı, `HttpOnly; SameSite=Lax`.

**Yeni araçlar**
- `ht_list_all_tools` — etkin / devre dışı / tüm araçlar.
- `ht_manage_tool` — `{tool, enabled}`; `ht_list_all_tools`, `ht_manage_tool`, `ht_status` kapatılamaz.

**`ht_shell` `is_bg`** — `true` ise komut arka planda çalışır, araç hemen döner; çıktı `/work/home/tmp/hardtools-bg-out-<oturum>-<sıra>.txt` dosyasına yazılır, sonuna `# bitti: exit=…` satırı eklenir.

### 0.5.2 değişiklikleri

- **`HARDTOOLS_PUBLIC=open` artık tüm araçları açar ama girişi zorunlu tutar**: kimliksiz istek 401 + `www-authenticate`, OAuth keşfi yayınlanır, `/healthz` içinde `"login":"required"`. Girişsiz okuma modu `HARDTOOLS_PUBLIC_TOOLS=safe` (ya da kendi listeniz) ile korunur.
- **Watchdog iki ardışık kilitlenme ölçümü ister** (30 sn × 2); tek seferlik donma yeniden başlatmaya yol açmaz.
- **`open` + tam araç seti, giriş yapılandırılmamışsa açılışta uyarır** ve istekleri reddeder — yanlışlıkla "herkese açık tam yetki" durumuna düşülmez.

### 0.5.1'de düzeltilen hatalar

- **Konteyner girişi tek süreçti** (`exec node …`): node çökerse konteyner yeniden başlayana kadar sunucu kapalı kalıyordu. Artık gözcü döngüsü içinde çalışır (bkz. yukarısı).
- **IP başına hız sınırı tablosu hiç temizlenmiyordu**: uzun ömürlü sunucuda her yeni istemci IP'si kalıcı bir kayıt bırakıyordu (bellek sızıntısı). Süresi dolmuş pencereler artık atılıyor.
- **`clear` sırları unutuyordu**: çok alanlı formda alan alan sırlar maskeleme listesinden düşmüyordu; artık `clear` hem tek değeri hem form sırlarını listeden çıkarır.
- **Durum bilgisi eksikti**: süresi dolan/iptal edilen istek "pending" gibi görünüyordu; `status` artık `pending | ready | cancelled | expired`, ayrıca `filled` bayrağı sır dolu mu sorusunu değer sızdırmadan yanıtlar.
- **`/healthz` public modu bildirmiyordu**: izleme tarafı "oturum açma isteyen" ve "istemeyen" sunucuyu ayırt edemiyordu.

## GitHub Action (kök `action.yml`)

Depo kökündeki `action.yml`, hardtools MCP sunucusunu bir GitHub Actions job’unda açar. Claude Code, başka bir MCP istemcisi, bir skill ya da kendi workflow’unuz bu adresi kullanabilir. Varsayılanlar güvenlidir: `balanced` profil, yerel araç kapalı, rastgele token, tünel kapalı.

```yaml
jobs:
  mcp:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - name: hardtools'u başlat
        id: ht
        uses: tickwarden/hardtools@main          # üretimde bir commit ya da sürüm etiketi sabitleyin
        with:
          mode: http
          http_token: ${{ secrets.HARDTOOLS_HTTP_TOKEN }}   # boşsa her çalıştırmada rastgele üretilir
      - name: MCP istemcisini bağla
        run: |
          # Token'ı maskele, sonra yapılandırma dosyasını istemciye ver (ör. Claude Code):
          TOKEN="$(cat "${{ steps.ht.outputs.token_file }}")"; echo "::add-mask::$TOKEN"
          claude --mcp-config "${{ steps.ht.outputs.mcp_config }}" -p "Dosyaları listele"
      - name: Kapat
        if: always()
        uses: tickwarden/hardtools@main
        with:
          mode: stop
```

| `mode` | Ne yapar |
|---|---|
| `http` (varsayılan) | Yerel `http://127.0.0.1:<port>/mcp` sunucusunu başlatır; token ile başlatmayı doğrular. |
| `stdio` | Sunucu başlatmaz; istemcinin kendi süreci olarak başlatacağı `mcp_config` dosyasını yazar. |
| `check` | Yalnızca paketlenmiş sürümü döndürür (`version`). |
| `stop` | Önceki `http` çalıştırmasının sunucusunu (ve tünelini) durdurur. |

**Önemli girdiler:** `port` (8787), `profile` (`balanced`), `workspace` (mutlak mevcut dizin; boşsa geçici boş dizin), `allow_local_tools` (`false`; `true` ise çalışma alanına yazma ve izole kabuk açılır), `allow_workspace_https` (yalnız `allow_local_tools` ile), `terminal_level` (`normal`; `root` yalnız `profile: open`), `terminal_allow_domains`, `operator_token` (yalnız secret olarak), `tunnel` (`none` veya `cloudflare`).

**Çıktılar:** `endpoint` (MCP adresi), `public_url` (tünel kökü), `token_file` (0600 dosya; token çıktıda yazılmaz), `mcp_config` (MCP yapılandırma dosyası; http kipinde token içerir, 0600), `version`.

**Sınırlar ve dikkat edilecekler:**

- Bu action yalnızca bearer token ile korunan `/mcp` uç noktası sunar. claude.ai ve ChatGPT web bağlayıcıları özel `Authorization` başlığı gönderemediği için bu adrese doğrudan bağlanamaz; onlar için `serve` workflow’undaki yerel hesap / OAuth akışı kullanılır.
- `tunnel: cloudflare` sunucuyu internete açar (geçici adres). Token sızarsa erişim sağlanır; token’ı yalnız secret olarak verin.
- `stdio` kipinde araçlar runner kullanıcısının yetkileriyle çalışır.
- `allow_local_tools: true` ile bu sunucuya bağlanan istemci proje klasöründe yazabilir ve izole kabukta komut çalıştırabilir.
- Fork’lardan gelen `pull_request` çalıştırmalarında secret’lar yoktur; token üretilir, operatör paneli kapalı kalır.
- Action, `serve` workflow’unun yerine geçmez: `serve` ile yayınlanan ortak/hesaplı bağlantılar (`/lc/…`, OAuth) bu action ile üretilmez.

Duman testi: `.github/workflows/action-smoke.yml` her kipi gerçek bir runner’da dener.

## Yayınlama

- **Fly.io (asıl dağıtım)**: `flyctl deploy -a hardtools-mcp --remote-only --ha=false`. Gözcü, `/healthz`, volume ve sırlar aynı kalır; dağıtımdan sonra `curl -s https://hardtools-mcp.fly.dev/healthz` ile sürümü doğrula.
- **Bundle artifact**: `test-and-bundle` işi `npm run build` + `npm run bundle` çalıştırıp `bundle/` çıktısını GitHub Actions artifact'i olarak yükler; tek dosyalık `bundle/index.js` doğrudan kullanılabilir.
- **npm yayını kaldırıldı (0.5.2)**: `publish-npm` işi silindi. Sebep: paket npm'de hiç kayıtlı değildi ve OIDC *trusted publishing* var olmayan bir paketi oluşturamıyor — her `v*` tag'inde `PUT https://registry.npmjs.org/hardtools` `404` dönüyordu. npm yayını ileride istenirse: npmjs.com'da adı bir kez elle yayınla (token'lı `npm publish --access public`), sonra **Paket > Settings > Trusted Publisher > GitHub Actions** tanımla ve işi geri ekle.

## Bilinen sınırlar (özet; ayrıntı `SECURITY.md`)
Windows'ta yerel `argv` doğrudan yürütülebilir dosya ister (`.cmd` shim yok), `command` ise `cmd.exe` kullanır, süreç ağacı `taskkill` ile öldürülür; asıl hedef Linux/macOS/WSL. `balanced` içindeki `npm test` gibi komutlar **proje betiklerini** çalıştırır. `open` profili sandbox değildir. Yol denetimi check-then-use (TOCTOU) artığı taşır.
