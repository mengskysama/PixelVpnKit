# Keep libadb-android, pure-Java SPAKE2, and Conscrypt TLS classes
-keep class io.github.muntashirakon.** { *; }
-keep class org.conscrypt.** { *; }
-dontwarn io.github.muntashirakon.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
