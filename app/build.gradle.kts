plugins {
    id("com.android.application")
}

android {
    namespace = "tr.kimlik.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "tr.kimlik.app"
        minSdk = 24            // NFC IsoDep + CameraX için
        targetSdk = 34
        versionCode = 1
        versionName = "1.0.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("debug") // yayın için kendi keystore'unuzu tanımlayın
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":core"))
    implementation("androidx.appcompat:appcompat:1.7.0")

    // Kamera + MRZ OCR
    val cameraxVersion = "1.3.4"
    implementation("androidx.camera:camera-core:$cameraxVersion")
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-view:$cameraxVersion")
    implementation("com.google.mlkit:text-recognition:16.0.1")

    // ICAO 9303 eMRTD (BAC/PACE, Passive/Active/Chip Authentication)
    implementation("org.jmrtd:jmrtd:0.7.36")
    implementation("net.sf.scuba:scuba-smartcards:0.1.2") // IsoDepCardService için
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
}
