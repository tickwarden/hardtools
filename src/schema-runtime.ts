// SDK şemalarını oluşturmadan önce içe aktar: Zod nesne ayrıştırıcısını oluşturma anında seçer.
// Doğrulama anlamı değişmez. Yorumlayıcıyı hem npm CLI'de hem çevrimdışı pakette kullan.
import { config } from "zod/v4/core";
config({ jitless: true });
