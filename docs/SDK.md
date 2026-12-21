# Kimlik SDK (Android)

Kimlik kartı ve pasaport için MRZ tarama ve NFC çip okuma kütüphanesi. Paket adı: `tr.kimlik.sdk`.
Çalışan örnek: `app/src/main/java/tr/kimlik/app/MainActivity.java`.

## Projeye ekleme

[En son sürümden](https://github.com/Fewerist/Nfcilemrztestkyc/releases/latest) `kimlik-sdk-maven.zip` dosyasını indirip projenizde `kimlik-repo/` klasörüne açın.

```kotlin
// settings.gradle.kts
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven { url = uri("kimlik-repo") }
    }
}

// app/build.gradle.kts
dependencies {
    implementation("tr.kimlik:kimlik-sdk:1.0.0")
}
```

Uygulama modülüne ayrıca `app/build.gradle.kts` içindeki `configurations.all { exclude ... }` ve `packaging { ... }` bloklarını kopyalayın.
En düşük Android sürümü: API 24.

## 1. Kamera görünümü

```xml
<tr.kimlik.sdk.ProcessCamera
    android:id="@+id/camera"
    android:layout_width="match_parent"
    android:layout_height="match_parent" />
```

## 2. MRZ tarama

Activity `AppCompatActivity` olmalı. Kamera iznini uygulama ister, sonra `start()` çağrılır.

```java
ProcessCamera camera = findViewById(R.id.camera);
camera.setCardType(CardType.IdCard);          // veya CardType.Passport
camera.setScanResultInterface(model -> nfc.setPassportModel(model));
camera.start();
```

## 3. NFC okuma

```java
NfcConnection nfc = NfcConnection.getInstance();

// onCreate
nfc.init(getApplicationContext(), this);
nfc.setNfcInterface(new NfcInterface() {
    public void result(PassportModel data) { /* sonuç */ }
    public void steps(String file, String status) { /* Start / Finish */ }
    public void error(Exception ex, String message) { /* hata */ }
});

@Override protected void onResume() { super.onResume(); nfc.onResume(); }
@Override protected void onPause()  { nfc.onPause(); super.onPause(); }
@Override protected void onNewIntent(Intent i) { super.onNewIntent(i); nfc.onNewIntent(i); }
```

Manifest'te Activity için `android:launchMode="singleTop"` verin.

## 4. Sonucu değerlendirme

`result()` çağrılması belgenin doğrulandığı anlamına **gelmez**. `data.getVerification().getStatus()` değerine bakın:

| Durum | Anlamı |
|---|---|
| `FAILED` | En az bir kontrol başarısız. Belgeyi kabul etmeyin. |
| `PARTIAL` | Yapılan kontroller geçti, bazıları atlandı. |
| `VERIFIED` | Tüm kontroller yapıldı ve geçti. |

Bu sürüm CSCA imza zinciri ve Active Authentication yapmadığı için en iyi sonuç `PARTIAL`'dır. Kopyalanmış veya sahte üretilmiş bir çip bu kontrollerden geçebilir.

## PassportModel

Ad, soyad, belge no, tarihler, uyruk, çipteki fotoğraf (`getBiometricImage()`) ve çipte varsa DG11/DG12 alanları. Çipte bulunmayan alanlar `null` kalır; `getPassportImage()` bu sürümde doldurulmaz.

Kişisel veriler KVKK kapsamındadır. SDK veriyi diske yazmaz; saklama ve loglama sorumluluğu uygulamanındır.
