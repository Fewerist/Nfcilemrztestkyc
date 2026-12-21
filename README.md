# Kimlik NFC Doğrulama

Kimlik kartı ve pasaportun **MRZ**'si (kamera) ile **NFC çipindeki** veriyi karşılaştıran Android SDK'sı ve örnek uygulaması.

- SDK kullanımı: [docs/SDK.md](docs/SDK.md)
- Hazır APK ve SDK paketi: [en son sürüm](https://github.com/Fewerist/Nfcilemrztestkyc/releases/latest) (`main` dalına her push'ta yayımlanır)

## Yapı

```
core/   Android'den bağımsız Java (MRZ, check digit, DG1 karşılaştırma); SDK ile birlikte derlenir
sdk/    Android kütüphanesi (tr.kimlik.sdk)
app/    SDK'yı kullanan örnek uygulama
```

## Test ve derleme

```bash
cd core
javac -encoding UTF-8 -d build/classes $(find src/main/java -name "*.java") src/test/java/tr/kimlik/CoreSelfTest.java
java -cp build/classes tr.kimlik.CoreSelfTest

cd .. && gradle :app:assembleDebug    # Gradle 8.9, JDK 17, Android SDK 34
```

Kamera ve NFC okuma gerçek telefon ve belge gerektirir; otomatik testler bunları kapsamaz.

## Bilinen sınırlamalar

- CSCA sertifika zinciri doğrulanmıyor, Active / Chip Authentication yok. Sonuç en fazla `KISMİ` olur.
- APK debug anahtarıyla imzalıdır; yayın için kendi keystore'unuzu tanımlayın.
- Yüz fotoğrafı ve kimlik verisi kişisel veridir (KVKK); yalnızca sahibinin rızasıyla okuyun.
