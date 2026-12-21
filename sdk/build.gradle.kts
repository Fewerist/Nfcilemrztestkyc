plugins {
    id("com.android.library")
    `maven-publish`
}

android {
    namespace = "tr.kimlik.sdk"
    compileSdk = 34

    defaultConfig {
        minSdk = 24
        consumerProguardFiles("consumer-rules.pro")
    }

    // Android'e bağımlı olmayan çekirdek, tek AAR çıksın diye SDK ile birlikte derlenir
    sourceSets["main"].java.srcDir("../core/src/main/java")

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    publishing {
        singleVariant("release")
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")

    val cameraxVersion = "1.3.4"
    implementation("androidx.camera:camera-core:$cameraxVersion")
    implementation("androidx.camera:camera-camera2:$cameraxVersion")
    implementation("androidx.camera:camera-lifecycle:$cameraxVersion")
    implementation("androidx.camera:camera-view:$cameraxVersion")
    implementation("com.google.mlkit:text-recognition:16.0.1")

    implementation("org.jmrtd:jmrtd:0.7.36")
    implementation("net.sf.scuba:scuba-smartcards:0.1.2")
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    implementation("org.bouncycastle:bcpkix-jdk18on:1.78.1")
    // Çipteki yüz fotoğrafı çoğunlukla JPEG2000'dir
    implementation("com.gemalto.jp2:jp2-android:1.0.3")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                groupId = "tr.kimlik"
                artifactId = "kimlik-sdk"
                version = "1.0.0"
            }
        }
        repositories {
            maven { url = uri(layout.buildDirectory.dir("repo")) }
        }
    }
}
