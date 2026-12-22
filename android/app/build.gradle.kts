plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val appVersion = "0.0.1"

android {
    namespace = "dev.pvk.pixelvpnkit"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.pvk.pixelvpnkit"
        minSdk = 29
        targetSdk = 35
        versionCode = 1
        versionName = appVersion
        resValue("string", "app_title", "PixelVpnKit v$appVersion")
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            // Release artifacts are unsigned until signed with the distribution key.
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        buildConfig = true
        viewBinding = true
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    implementation("com.github.MuntashirAkon:libadb-android:3.1.1") {
        // Replace JNI spake2-android (legacy libspake2.so) with 100% pure-Java spake2-java
        exclude(group = "com.github.MuntashirAkon.spake2-java", module = "spake2-android")
    }
    implementation("com.github.MuntashirAkon.spake2-java:spake2-java:3.0.0")
    implementation("org.conscrypt:conscrypt-android:2.10.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}
