plugins {
    id("com.android.application")
}

// Kotlin stdlib-jdk7/jdk8 artık kotlin-stdlib içinde; çakışmayı önlemek için dışarıda bırakılır.
configurations.all {
    exclude(group = "org.jetbrains.kotlin", module = "kotlin-stdlib-jdk7")
    exclude(group = "org.jetbrains.kotlin", module = "kotlin-stdlib-jdk8")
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

    packaging {
        resources {
            // BouncyCastle multi-release jar'ları aynı manifest'i iki kez içeriyor
            excludes += setOf(
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/DEPENDENCIES",
                "META-INF/INDEX.LIST",
                "META-INF/LICENSE*",
                "META-INF/NOTICE*"
            )
        }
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
