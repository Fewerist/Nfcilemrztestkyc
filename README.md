# Kimlik Doğrula (Android)

Seri no, doğum tarihi ve son geçerlilik tarihi girilir; kimlik kartının veya pasaportun
çipi NFC ile okunup ICAO 9303 kontrollerinden geçirilir.

## 1. Ülke sertifikaları (zorunlu)
Depoda sertifika listesi YOKTUR (ICAO koşulları yeniden yayımlamayı kısıtlar). Uygulamada
**Sertifika listesi yükle** düğmesiyle kendi indirdiğiniz dosyaları seçin:

1. https://www.icao.int/icao-pkd/icao-master-list : Master List (`.ml`). Yalnızca imzası uygulamaya
   gömülü BM kök parmak izine bağlanan liste kabul edilir. Bu izler 22-12-2026 tarihli listeden
   alınmıştır; ICAO'nun yayımladığıyla ayrıca karşılaştırın.
2. https://download.pkd.icao.int/ : "CRL, DSC" (`.ldif`). Yalnızca iptal listeleri alınır.

3. **T.C. kimlik kartı için:** https://sbdepo.tckk.gov.tr/ adresindeki "T.C. Seyahat Belgesi Kök ... Sürüm 2"
   sertifikasını (`CSCA_TR_v2.crt`) indirip aynı düğmeyle yükleyin. Bu kök ICAO listesinde yoktur.
   İptal listesi (`.crl`) http://depo.tckk.gov.tr/ sayfasındadır.

Zip inerse önce açın. İptal listesi olmadan sonuç en fazla KISMEN olur.

## 2. Derleyin
- Android Studio: klasörü açın, telefonu bağlayıp Run'a basın.
- Veya projeyi bir GitHub deposuna yükleyin: Actions sekmesindeki "build" işi APK üretir.

## Yapılan kontroller
| Kontrol | Yakaladığı sahtecilik |
|---|---|
| PACE (yoksa BAC) | Girilen bilgilerle açılmayan çip; PACE sunan çipte BAC'a düşülmez |
| EF.CardAccess = DG14 | Bağlantı güvenliğini zayıflatma |
| SOD imzası | Sahte veya bozulmuş imza |
| CSCA zinciri (yalnız sizin eklediğiniz kökler) | Kendi sertifikasıyla imzalanmış sahte çip |
| İmzalayan ülke = belgenin ülkesi | Başka ülkenin anahtarıyla üretilen belge |
| CRL | İptal edilmiş imzacı |
| DG özetleri | Değiştirilmiş bilgi veya fotoğraf |
| Chip / Active Authentication | Kopyalanmış (klon) çip, gizlenen güvenlik anahtarı |
| MRZ ve tarih | Karttaki baskıyla uyuşmayan çip, süresi dolmuş belge |

## Sonuçlar
- **DOĞRULANDI**: tüm kontroller geçti.
- **KISMEN**: sahtelik bulgusu yok ama eksik var (CRL yok, klon koruması yok, zayıf algoritma).
- **DOĞRULANAMADI**: kanıt eksik (örn. ülke sertifikası yok). Kabul etmeyin.
- **REDDEDİLDİ**: bir kontrol başarısız.

## Sınırlar
- Kartı getirenin kart sahibi olduğu otomatik denetlenmez; fotoğrafı siz karşılaştırın.
- Kartın baskısındaki (optik) güvenlik öğeleri incelenmez.
- Root'lu veya kötü amaçlı yazılımlı bir telefonda sonuç değiştirilebilir. Banka/KYC gibi
  işlerde doğrulama (ve AA/CA sorusu) sunucuda yapılmalıdır.
- Parmak izi (DG3) devlet yetkisi gerektirir, okunmaz.
- Kayıt tutulmaz, internet izni yoktur, ekran görüntüsü engellenir.

## Test durumu
- `core`: 19 test geçti (`gradle :core:test`), BouncyCastle 1.77 ile. Sahte kök, değiştirilmiş
  veri/fotoğraf, klon, gizlenen anahtar, iptal, ülke uyuşmazlığı ve bozuk veri senaryoları var.
  Chip Authentication protokolünün kendisi test edilmedi.
- `app`: yalnızca taklit (stub) kütüphane arayüzlerine karşı tip denetiminden geçti.
  Gerçek bağımlılıklarla derlenmedi, gerçek telefon ve kartla denenmedi.

## Kullanılan kütüphaneler
JMRTD ve SCUBA (LGPL), Bouncy Castle, JP2ForAndroid.
