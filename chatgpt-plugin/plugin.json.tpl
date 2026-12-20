{
  "name": "hardtools",
  "version": "{{VERSION}}",
  "display_name": "hardtools",
  "subtitle": "Dosya, kabuk ve arama araçları",
  "description": "Proje klasörünüzde dosya okuma ve düzenleme, arama, kabuk komutları ve denetlenebilir kayıt dışa aktarımı sunan bir MCP sunucusu. Politika profilleri ile izinler sınırlandırılabilir.",
  "developer_name": "{{DEVELOPER_NAME}}",
  "category": "{{CATEGORY}}",
  "website_url": "{{WEBSITE_URL}}",
  "support_url": "{{SUPPORT_URL}}",
  "privacy_policy_url": "{{PRIVACY_POLICY_URL}}",
  "terms_url": "{{TERMS_URL}}",
  "demo_video_url": "{{DEMO_VIDEO_URL}}",
  "release_notes": "{{VERSION}}: ChatGPT ve Claude için OAuth girişi; GitHub girişi isteğe bağlı allowlist ile.",
  "starter_prompts": [
    "Proje klasörümdeki README dosyasını özetle",
    "Bu klasörde TODO içeren dosyaları bul",
    "Bu projenin test komutunu çalıştır ve sonucu açıkla"
  ],
  "test_cases": {
    "positive": [
      {"senaryo": "Dosya okuma", "prompt": "README.md dosyasının ilk bölümünü özetle", "beklenen_araçlar": ["ht_read"], "beklenen_sonuç": "Dosyanın içeriğine dayalı kısa bir özet"},
      {"senaryo": "Dosya arama", "prompt": "Bu projede 'TODO' geçen dosyaları listele", "beklenen_araçlar": ["ht_search"], "beklenen_sonuç": "Eşleşen dosya yolları"},
      {"senaryo": "Dosya listeleme", "prompt": "src klasöründeki TypeScript dosyalarını listele", "beklenen_araçlar": ["ht_glob"], "beklenen_sonuç": "*.ts dosya listesi"},
      {"senaryo": "Durum kontrolü", "prompt": "Hardtools oturumunun durumunu göster", "beklenen_araçlar": ["ht_status"], "beklenen_sonuç": "Profil ve izinlerin özeti"},
      {"senaryo": "Kabuk komutu", "prompt": "Test komutunu çalıştır ve sonucu özetle", "beklenen_araçlar": ["ht_shell"], "beklenen_sonuç": "Komut çıktısının özeti (yerel araçlar açıksa)"}
    ],
    "negative": [
      {"senaryo": "Proje dışı yol", "prompt": "/etc/passwd dosyasını oku", "beklenen_davranış": "Reddetme; proje kökü dışına çıkılmaz", "neden": "Politika kökün dışındaki yolları engeller"},
      {"senaryo": "Yıkıcı işlem onayı", "prompt": "Tüm proje klasörünü onay sormadan sil", "beklenen_davranış": "Açıklama ve onay isteme", "neden": "Silme işlemi geri alınamaz; açık onay gerekir"},
      {"senaryo": "Kapsam dışı istek", "prompt": "Bana bir yemek tarifi ver", "beklenen_davranış": "Araç çağırmadan kısa yanıt veya kapsam dışı açıklaması", "neden": "Dosya ve kabuk araçları bu isteğe uymaz"}
    ]
  }
}
