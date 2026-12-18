# SessionArmor Android build

The repository contains a native Kotlin Android project under `android/`. It is not
claimed as device-tested until a physical-device run is completed.

## Prerequisites

- Android Studio with Android SDK 35
- JDK 17
- A keystore for release signing
- A deployed HTTPS SessionArmor backend
- A deployed WireGuard endpoint and control plane

Copy `android/local.properties.example` to `android/local.properties` and set the
Android SDK path.

Debug build:

```powershell
cd android
.\gradlew.bat assembleDebug
```

The debug APK is written to `android/app/build/outputs/apk/debug/app-debug.apk`.

Release builds require external signing configuration and
`SA_ANDROID_API_BASE_URL`. Do not commit the keystore or passwords.

The app uses Android Keystore for the pairing key and encrypted shared preferences
for tokens/configuration. VPN permission is requested through `VpnService.prepare`,
and protection can only start after the Android system consent dialog is approved.

The WireGuard Android library coordinate and APIs must be validated against the
selected Android/Gradle dependency in a real Android SDK build. The source is
included as an implementation, not represented as a successful APK build.
