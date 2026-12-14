<div align="center">

# SENTINEL

### Security visibility. Clear evidence. Your Android device.

A local-first Android cybersecurity toolkit for inspecting files, reviewing device security, examining suspicious links, and understanding DNS activity — from one focused interface.

<p>
  <img src="https://img.shields.io/badge/Platform-Android-3DDC84?style=for-the-badge&logo=android&logoColor=white" alt="Android" />
  <img src="https://img.shields.io/badge/Language-Kotlin-7F52FF?style=for-the-badge&logo=kotlin&logoColor=white" alt="Kotlin" />
  <img src="https://img.shields.io/badge/UI-Jetpack%20Compose-4285F4?style=for-the-badge&logo=jetpackcompose&logoColor=white" alt="Jetpack Compose" />
  <img src="https://img.shields.io/badge/Design-Material%203-6750A4?style=for-the-badge" alt="Material 3" />
</p>
<p>
  <img src="https://img.shields.io/badge/Min%20SDK-26%20(Android%208.0)-brightgreen?style=flat-square" alt="Minimum Android API 26" />
  <img src="https://img.shields.io/badge/Target%20SDK-36-blue?style=flat-square" alt="Target SDK 36" />
  <img src="https://img.shields.io/badge/Architecture-Single%20Module-lightgrey?style=flat-square" alt="Single module architecture" />
  <img src="https://img.shields.io/badge/Approach-Local--first-2E8B57?style=flat-square" alt="Local first" />
</p>

[Features](#-features) · [Architecture](#-architecture) · [Build](#-getting-started) · [Verification](#-verification-status) · [Limitations](#-limitations) · [Contributing](#-contributing)

</div>

---

> [!IMPORTANT]
> **SENTINEL is an inspection and visibility toolkit — not a complete antivirus.** It does not execute suspicious files, provide a general-purpose malware sandbox, guarantee that a device is uncompromised, or prove that a file or URL is safe. Findings must be interpreted in context.

## What is SENTINEL?

SENTINEL brings several practical security-inspection workflows together in a native Android application. Its design prioritizes on-device processing, bounded operations, understandable findings, and an honest account of what Android allows an ordinary app to observe.

Instead of presenting every signal as a threat, SENTINEL distinguishes **observed facts**, **heuristic indicators**, **unavailable checks**, and **incomplete analysis**. Technical evidence is available when you need to investigate further.

## ✦ Features

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🗂️ FileSleuth</h3>
      <strong>File inspection &amp; static forensics</strong>
      <ul>
        <li>SHA-256, SHA-1, and MD5 hashing with streaming reads.</li>
        <li>File-type detection using signatures, with extension and MIME comparisons.</li>
        <li>Printable strings, byte offsets, entropy, hex inspection, and local IOC extraction.</li>
        <li>Bounded static APK inspection, manifest details, DEX/ABI inventory, and signature verification.</li>
        <li>Deep APK parsing in an isolated Android service process.</li>
        <li>Sequential batch analysis and a manual SHA-256 integrity watchlist.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🛡️ Device Security</h3>
      <strong>App &amp; permission review</strong>
      <ul>
        <li>Review launcher-visible installed applications.</li>
        <li>Classify sensitive permissions and observable security signals.</li>
        <li>Compare saved audits to identify changes since the previous check.</li>
        <li>Show when Android restricts or does not expose a particular check.</li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🔎 PhishLens</h3>
      <strong>URL &amp; QR inspection</strong>
      <ul>
        <li>Inspect suspicious URL structure, including IDN/Punycode and homograph-related signals.</li>
        <li>Explain contributing indicators instead of relying on an unexplained score.</li>
        <li>Show URL structure and redirect-chain information.</li>
        <li>Optional active URL inspection through SafeFetcher with user consent and network-safety controls.</li>
        <li>Scan QR codes with CameraX and ML Kit, or decode images selected with Photo Picker.</li>
        <li>Preview QR contents before action; links are not opened and Wi-Fi networks are not joined automatically.</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h3>🌐 NetWatch</h3>
      <strong>Connectivity &amp; DNS visibility</strong>
      <ul>
        <li>Review connectivity, transport, Private DNS state, and VPN conflicts.</li>
        <li>Start local DNS monitoring through Android's VPN permission flow.</li>
        <li>Apply the app's domain blocklist and return synthetic NXDOMAIN responses for blocked domains.</li>
        <li>Use bounded DNS caching and conservative resolver attribution.</li>
      </ul>
    </td>
  </tr>
</table>

### 📊 Investigations &amp; diagnostics

- Keep local findings and indicators in a shared Room database.
- Correlate matching indicators across modules without treating correlation as proof of causation.
- Review activity trends and operation-stage timing.
- Create investigation cases and attach evidence snapshots from supported modules.
- Export redacted case reports in JSON, Markdown, and HTML.
- Review diagnostic events, run self-tests, verify the local tamper-evident audit chain, and export redacted diagnostic reports.
- Use the two-step local data-wipe workflow in Settings.

### File-processing limits

File import and analysis use a **50 MiB default limit** and a **100 MiB hard cap**. Processing limits also apply to parsing, IPC payloads, redirects, and other resource-intensive operations.

## Design principles

| Principle | What it means in SENTINEL |
|---|---|
| **Local-first** | Core inspection and application records are designed to remain on the device. |
| **User-controlled network activity** | Active URL fetching requires consent; DNS monitoring is started by the user through Android's VPN permission flow. |
| **Evidence over assumptions** | Results distinguish observations, heuristics, unavailable checks, and incomplete analysis. |
| **Progressive disclosure** | Clear summaries come first; technical evidence is available when needed. |
| **Bounded processing** | File sizes, parsers, IPC, redirects, and resource-intensive operations use explicit limits. |

This source snapshot does not include an analytics SDK, crash-reporting service, or background threat-intelligence upload.

## ⚙️ Technology stack

| Area | Technologies |
|---|---|
| Language | Kotlin |
| UI | Jetpack Compose, Material 3, Navigation Compose |
| Async | Kotlin Coroutines and Flow |
| Local storage | Room, SQLite, DataStore Preferences |
| File &amp; APK inspection | Kotlin parsers, Android `apksig` |
| URL inspection | OkHttp for opt-in fetching |
| QR scanning | CameraX, ML Kit Barcode Scanning |
| Testing | JUnit, Robolectric, Compose UI testing |
| Build | Gradle Kotlin DSL, Android Gradle Plugin, KSP |

## 🧩 Architecture

SENTINEL is a **single-module Android application** (`:app`) with a Clean Architecture-inspired package layout, MVVM, and unidirectional UI state flow.

```mermaid
flowchart TB
    UI[Feature UI\nCompose screens and ViewModels]
    DOMAIN[Domain\nEntities, contracts and use cases]
    ENGINE[Engine\nAnalysis, policy, parsing and correlation]
    DATA[Data\nRoom, DataStore and repositories]
    PLATFORM[Platform\nAndroid services and system integrations]

    UI --> DOMAIN
    DOMAIN --> ENGINE
    DOMAIN <--> DATA
    DOMAIN <--> PLATFORM
```

### Project structure

```text
app/src/main/java/com/example/sentinel/
├── core/       Shared UI components, navigation and utilities
├── engine/     Platform-independent analysis engines and models
├── domain/     Entities, contracts and use cases
├── data/       Room, DataStore, repositories and persistence
├── platform/   Android services and platform integrations
├── feature/    Compose screens and ViewModels
└── di/         Application dependency composition
```

The `engine` and `domain` layers are intended to remain independent of Android framework APIs. Architecture-boundary tests help enforce this separation.

## 📱 Android compatibility

| Setting | Value |
|---|---|
| Minimum Android version | Android 8.0 (API 26) |
| Target SDK | API 36 |
| Compile SDK | API 36, minor API level 1 |
| Java compatibility | Java 11 |

A feature's availability can vary with Android version, manufacturer customizations, granted permissions, network configuration, and device hardware. The minimum SDK is the installation floor; it does **not** guarantee identical feature behavior on every device.

## 🚀 Getting started

### Requirements

- JDK 17 or newer.
- Android SDK with the platform configured for this project (API 36, minor API level 1).
- Android SDK build tools and platform tools.
- Network access on the first build so Gradle can download its distribution and dependencies.

Set `ANDROID_HOME` or `ANDROID_SDK_ROOT` to your local Android SDK location. Do not commit your machine-specific `local.properties` file.

### Clone

```bash
git clone https://github.com/SamarjeetSunil2005/sentinel-android.git
cd sentinel-android
```

### Build a debug APK

```bash
./gradlew :app:assembleDebug
```

The APK is generated at:

```text
app/build/outputs/apk/debug/app-debug.apk
```

### Run tests

```bash
./gradlew :app:testDebugUnitTest --console=plain
```

### Run Android Lint

```bash
./gradlew :app:lintDebug
```

The first Gradle invocation may take longer while the wrapper and dependencies are downloaded.

## ✅ Verification status

> **Treat these as recorded project results, not a fresh verification of the current GitHub checkout.**

| Check | Recorded status |
|---|---|
| JVM / Robolectric tests | **175 / 175 passing**, across 26 suites in the supplied project snapshot; not independently rerun after repository cleanup. |
| Physical-device validation | **0 / 36 checks executed** in the supplied checklist. |
| Real-device APK analysis | Not yet verified. |
| Camera and QR workflow | Not yet verified on physical devices. |
| VPN and DNS forwarding | Not yet verified on physical devices. |
| Android lifecycle and OEM-specific behavior | Not yet verified. |

For the detailed status, see:

- [`BUILD_STATUS.md`](BUILD_STATUS.md) — recorded build and test status.
- [`FEATURE_COMPLETION_MATRIX.md`](FEATURE_COMPLETION_MATRIX.md) — implementation and verification status by feature.
- [`PHYSICAL_DEVICE_VALIDATION.md`](PHYSICAL_DEVICE_VALIDATION.md) — manual device-validation checklist.

## ⚠️ Limitations &amp; release considerations

- **Static analysis only:** SENTINEL does not execute inspected files or provide a general-purpose malware sandbox.
- **Limited file-format depth:** Deep parsers for PDF, EXIF, PE, and ELF are not included in this snapshot.
- **No external threat-intelligence lookups:** API-based reputation lookups are not implemented.
- **Android visibility restrictions:** Some installed-app details and device settings are unavailable to ordinary third-party apps.
- **DNS visibility is not complete network inspection:** NetWatch cannot inspect HTTPS contents, direct-IP connections, or DNS hidden inside DoH. Private DNS/DoT and other VPN configurations can also limit visibility. DNS activity cannot be reliably attributed to an individual app on every device.
- **Physical-device testing remains:** Camera, isolated-process, VPN, SAF, notification, and background-lifecycle behavior require validation on real devices and relevant Android/OEM versions.
- **Play distribution:** Review current Google Play `VpnService` and foreground-service requirements before planning Play Store distribution. This README is not a Play Console policy assessment.
- **Application identifiers:** The current Gradle configuration still uses temporary development package identifiers. Choose a permanent reverse-DNS namespace and `applicationId` before a release; changing `applicationId` later changes the app's installation identity.
- **Release signing:** Configure release signing with your own keystore. Never commit keystores, passwords, or signing credentials.

## 🤝 Contributing

Contributions are welcome once the project license and contribution process are defined. Before submitting a change:

1. Preserve boundaries between `engine`, `domain`, `data`, `platform`, and `feature`.
2. Add or update unit/Robolectric tests for behavior changes.
3. Add sequential Room migrations for schema changes; do not use destructive migration fallbacks.
4. Keep parsing, file sizes, IPC, and network operations bounded.
5. Do not describe a heuristic as a confirmed malware verdict or a correlation as proof of causation.
6. Update feature and physical-device validation documents when implementation or verification status changes.

## License

The supplied source archive does not include a `LICENSE` file. Add the license you intend to use at the repository root before accepting contributions or permitting redistribution. GitHub hosting alone does not grant reuse rights.

---

<div align="center">

**SENTINEL** · Android security inspection toolkit

*Built to make security signals easier to inspect — and harder to overstate.*

</div>
