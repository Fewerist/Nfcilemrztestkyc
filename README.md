# Kimlik NFC Doğrulama (TC Kimlik Kartı)

Kimlik kartının arkasındaki **MRZ** (kamera ile) ile **NFC çipindeki** veri birbiriyle doğrulanır.

## Akış

1. **MRZ okuma** (`MrzScanActivity`): CameraX + ML Kit OCR. Aynı MRZ iki ardışık karede tutarlı çıkmadan kabul edilmez. Check digit'ler doğrulanır.
2. **NFC okuma** (`NfcReadActivity` + `EmrtdVerifier`):
   - **BAC**: MRZ'deki belge no, doğum ve geçerlilik tarihinden türetilen anahtarla çip açılır. Yani çip, MRZ'yi bilen fiziksel karta aittir.
   - **DG1 ↔ MRZ çapraz doğrulama** (zorunlu): Çipteki MRZ kopyası ile kameradan okunan MRZ alan alan karşılaştırılır (belge no, doğum, geçerlilik, cinsiyet, ad, soyad).
   - **DG2**: Yüz verisi okunur.
   - **PA hash**: SOD içindeki DG1/DG2 hash'leri, çipten okunan ham baytlarla karşılaştırılır.
   - **PA imza zinciri** (DSC → CSCA): CSCA sertifikaları olmadan yapılamaz. Atlanır ve rapora yazılır.
   - **Active Authentication**: Çip DG15 yayınlıyorsa uygulanmalıdır. Bu sürümde **TODO**, atlanır.
3. **Sonuç**: `DOĞRULANDI` / `KISMİ` / `DOĞRULANAMADI`. Atlanan adımlar hiçbir zaman "başarılı" gösterilmez.

### Ek doğrulamalar (chip üzerinde)

| Yöntem | Durum | Not |
|---|---|---|
| BAC | Uygulandı | JMRTD ile |
| DG1 ↔ kamera MRZ | Uygulandı | Zorunlu eşleşme |
| SOD hash (DG1/DG2) | Uygulandı | Ham bayt üzerinden |
| SOD imza (CSCA zinciri) | **Atlanır** | CSCA sertifikaları gerekli |
| Active Authentication | **TODO** | DG15 varsa challenge-response |
| Chip Authentication (DG14) | Uygulanmadı | Çipin desteğine göre eklenebilir |
| TC kimlik no algoritması | Hazır (`TcKimlikNo.isValid`) | Çipte TCKN'nin hangi veri grubunda olduğu kart spesifikasyonundan teyit edilmeli |

## Proje yapısı

```
core/                      Android bağımsız Java (MRZ, check digit, BAC anahtar türetme, TCKN, DG1 karşılaştırma)
  src/main/java/tr/kimlik/mrz/      CheckDigit, MrzParser, MrzData, BacKeys
  src/main/java/tr/kimlik/verify/   TcKimlikNo, MrzNfcVerifier
  src/test/java/tr/kimlik/          CoreSelfTest (JUnit gerektirmez)
app/                       Android uygulaması
  src/main/java/tr/kimlik/app/      MainActivity, MrzScanActivity, NfcReadActivity, EmrtdVerifier
```

## Test

Çekirdek mantık Android olmadan test edilebilir:

```bash
cd core
javac -encoding UTF-8 -d build/classes $(find src/main/java -name "*.java") src/test/java/tr/kimlik/CoreSelfTest.java
java -cp build/classes tr.kimlik.CoreSelfTest
```

Beklenen: `Sonuç: 21 geçti, 0 başarısız`

- BAC anahtarları, bağımsız bir Python/`hashlib` referans hesabıyla karşılaştırılmıştır.
- MRZ parse, check digit ve bileşik check digit ICAO 9303 TD1 örneğiyle test edilmiştir.
- TCKN algoritması test edilmiştir.

**Test edilmeyenler:** NFC okuma ve kamera OCR'ı. Bunlar gerçek telefon ve gerçek TC kimlik kartı gerektirir.

## APK üretme

### GitHub üzerinden (bilgisayara kurulum gerekmez)

Her `main` güncellemesinde **Actions > APK derle** çalışır. Biten çalışmanın altındaki **kimlik-nfc-debug-apk** dosyasını indirip zip'ten `app-debug.apk` dosyasını telefona kurun (GitHub hesabıyla giriş gerekir).

### Bilgisayarda

Gereksinimler: Android Studio (Koala veya üstü), JDK 17, Android SDK 34.

1. Android Studio'da `kimlik-nfc` klasörünü açın. Gradle wrapper otomatik oluşturulur.
2. **Build > Build Bundle(s) / APK(s) > Build APK(s)** veya terminalde:
   ```bash
   ./gradlew :app:assembleDebug
   ```
3. APK: `app/build/outputs/apk/debug/app-debug.apk`

Yayın için `app/build.gradle.kts` içindeki `signingConfig`'i kendi keystore'unuzla değiştirin.

### Bağımlılık sürümleri

`app/build.gradle.kts` içindeki sürümler (CameraX 1.3.4, ML Kit 16.0.1, JMRTD 0.7.36, scuba 0.0.23, BouncyCastle 1.78.1, appcompat 1.7.0) ilk derlemede Maven Central / Google Maven üzerinden doğrulanmalıdır. Uyumsuzluk olursa en güncel kararlı sürümlere çekin.

## Bilinen sınırlamalar ve gerekli girdiler

1. **CSCA sertifikaları**: SOD imza zinciri doğrulaması için Türkiye'nin CSCA sertifikaları gerekir. Bunlar kamuya açık değildir. Temin edilip `app/src/main/assets/csca/` altına konmalıdır. Konulana kadar sonuç en fazla `KISMİ` olur.
2. **TC kimlik no'nun çipteki konumu**: Kodda TCKN okuma yapılmadı. Konum kart spesifikasyonundan teyit edilmelidir.
3. **Active Authentication**: DG15 public key ile challenge-response uygulanmalıdır (TODO).
4. **JMRTD API çağrıları**: `PassportService`, `BACKey`, `DG1File`, `DG2File`, `SODFile` çağrıları bilinen JMRTD API'sine göre yazıldı. Derleme sırasında sürüme göre doğrulanmalıdır.
5. **Kart uyumluluğu**: Türk kimlik kartının hangi PACE/BAC modunu ve hangi veri gruplarını desteklediği gerçek kartta test edilmelidir.
6. **Mağdur/yetkisiz kullanım**: Uygulama yalnızca kart sahibinin rızasıyla ve yasal bir doğrulama amacıyla kullanılmalıdır. Yüz fotoğrafı ve kimlik verisi kişisel veridir (KVKK kapsamında). Saklama ve loglama politikası ayrıca tasarlanmalıdır.
