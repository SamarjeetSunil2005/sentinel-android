# SENTINEL

**A local-first Android cybersecurity toolkit for device security auditing, file forensics, phishing inspection, and network visibility.**

SENTINEL brings several practical security inspection tools into one Android app. It is designed around on-device analysis, clear explanations, and evidence-based results. It distinguishes observed facts from heuristics and tells you when Android restrictions or missing device validation limit what a check can establish.

> **Important:** SENTINEL is an inspection and visibility toolkit. It is not a complete antivirus, a dynamic malware sandbox, a root or exploit detector, or a guarantee that a device or file is safe.

## Features

### FileSleuth — File inspection and static forensics

- Import files through Android's Storage Access Framework into app-private quarantine storage.
- Calculate SHA-256, SHA-1, and MD5 hashes using streaming reads.
- Identify file formats using file signatures and compare detected types with extensions and MIME types.
- Inspect printable strings, byte offsets, entropy, hexadecimal data, and locally extracted indicators.
- Perform bounded, static APK inspection, including manifest information, DEX/ABI inventory, and APK signature verification.
- Run deep APK parsing in an isolated Android service process; the app does not execute the inspected APK.
- Queue multiple files for sequential batch analysis.
- Maintain a manual SHA-256 file-integrity watchlist and compare files against saved baselines.

File import and analysis are subject to configured size limits: a 50 MiB default limit and a 100 MiB hard cap.

### Device Security — App and permission review

- Review launcher-visible installed applications.
- Classify sensitive permissions and inspect observable device-security posture signals.
- Compare saved audits to highlight changes since the previous check.
- Disclose checks that Android does not make available to ordinary third-party apps.

App visibility is intentionally limited by Android package-visibility rules. This is not a complete inventory of every installed package or every device security setting.

### PhishLens — Link and QR inspection

- Inspect URLs for suspicious structure, including IDN/Punycode and homograph-related indicators.
- Explain the factors behind a result instead of presenting an unexplained score alone.
- Display URL structure and redirect-chain information.
- Offer optional active URL inspection through `SafeFetcher`, with explicit user consent and network-safety controls.
- Scan QR codes using CameraX and bundled ML Kit barcode scanning.
- Decode QR codes from images selected through Android Photo Picker.
- Preview QR contents before taking action; links are not opened and Wi-Fi networks are not joined automatically.

A heuristic result is an indicator for further review, not proof that a URL is malicious or safe.

### NetWatch — Connectivity and DNS visibility

- Review active network connectivity, transport, Private DNS state, and VPN conflicts.
- Start a local DNS-monitoring VPN service after the user reviews the disclosure and grants Android's VPN permission.
- Apply the app's security-focused domain blocklist and return synthetic NXDOMAIN responses for blocked domains.
- Use bounded DNS caching and report resolver attribution conservatively.

NetWatch does **not** inspect HTTPS contents, direct-IP connections, or DNS traffic hidden inside DoH. Android Private DNS/DoT and other VPN configurations can also limit visibility. DNS activity is not reliably attributable to an individual app on all Android versions and devices.

### Activity, investigations, and diagnostics

- Store local findings and indicators in a shared Room database.
- Correlate matching indicators across modules without claiming that correlation proves causation.
- Review activity trends and operation-stage timing.
- Create investigation cases and attach evidence snapshots from supported modules.
- Export redacted case reports in JSON, Markdown, and HTML formats.
- Review diagnostic events, run self-tests, verify the local tamper-evident audit chain, and export redacted diagnostic reports.
- Use the two-step local data-wipe workflow in Settings.

## Design principles

- **Local-first:** Core inspection and application records are designed to remain on the device.
- **User-controlled network activity:** Active URL fetching requires consent; DNS monitoring is user-started and uses Android's VPN permission flow.
- **Evidence over assumptions:** Results distinguish observations, heuristics, unsupported checks, and incomplete analysis.
- **Progressive disclosure:** Everyday summaries are shown first, with technical evidence available when needed.
- **Bounded processing:** File sizes, parsing, IPC payloads, redirects, and other resource-intensive operations use explicit limits.

SENTINEL does not include an analytics SDK, crash-reporting service, or background threat-intelligence upload in this source snapshot.

## Technology stack

| Area | Technologies |
|---|---|
| Language | Kotlin |
| UI | Jetpack Compose, Material 3, Navigation Compose |
| Asynchronous work | Kotlin Coroutines and Flow |
| Local persistence | Room, SQLite, DataStore Preferences |
| File and APK inspection | Kotlin parsers, Android `apksig` |
| URL inspection | OkHttp for the opt-in fetch workflow |
| QR scanning | CameraX, ML Kit Barcode Scanning |
| Testing | JUnit, Robolectric, Compose UI testing |
| Build | Gradle Kotlin DSL, Android Gradle Plugin, KSP |

## Architecture

The project is a single-module Android application (`:app`) using a Clean Architecture-inspired package layout, MVVM, and unidirectional UI state flow.

```text
app/src/main/java/com/example/sentinel/
├── core/       Shared UI components, navigation, utilities
├── engine/     Platform-independent analysis engines and models
├── domain/     Entities, contracts, and use cases
├── data/       Room, DataStore, repositories, and persistence
├── platform/  Android services and platform integrations
├── feature/   Compose screens and ViewModels
└── di/         Application dependency composition
```

The `engine` and `domain` layers are intended to remain independent of Android framework APIs. Architecture-boundary tests help enforce the separation.

## Android compatibility

| Setting | Value |
|---|---|
| Minimum Android version | Android 8.0 (API 26) |
| Target SDK | API 36 (Android 16) |
| Compile SDK | API 36, minor API level 1 |
| Java source/target compatibility | Java 11 |

A feature's availability can depend on Android version, manufacturer customizations, granted permissions, network configuration, and the hardware present. The minimum SDK indicates the installation floor; it does not mean every feature behaves identically on every supported device.

## Getting started

### Requirements

- JDK 17 or newer.
- Android SDK with the platform configured for this project (API 36, minor API level 1).
- Android SDK build tools and platform tools available locally.
- Network access on the first build so Gradle can download the wrapper distribution and dependencies.

Set `ANDROID_HOME` or `ANDROID_SDK_ROOT` to your local Android SDK location. Do not commit your machine-specific `local.properties` file.

### Clone the repository

```bash
git clone https://github.com/SamarjeetSunil2005/sentinel-android.git
cd sentinel-android
```

### Build a debug APK

```bash
./gradlew :app:assembleDebug
```

The APK is generated under:

```text
app/build/outputs/apk/debug/app-debug.apk
```

### Run automated tests

```bash
./gradlew :app:testDebugUnitTest --console=plain
```

### Run Android Lint

```bash
./gradlew :app:lintDebug
```

The first Gradle invocation may take longer while the wrapper and dependencies are downloaded.

## Verification status

The supplied project snapshot records **175 of 175 JVM/Robolectric tests passing across 26 test suites**. That result is historical project-reported status and has **not been independently rerun after repository cleanup**.

Physical-device validation is still outstanding: the current checklist records **0 of 36 hardware checks executed**. In particular, real-device behavior for isolated APK analysis, camera operation, VPN/DNS forwarding, Android lifecycle handling, and file-provider/SAF workflows remains unverified.

See the project status documents for details:

- [`BUILD_STATUS.md`](BUILD_STATUS.md) — recorded build and test status.
- [`FEATURE_COMPLETION_MATRIX.md`](FEATURE_COMPLETION_MATRIX.md) — implementation and verification status by feature.
- [`PHYSICAL_DEVICE_VALIDATION.md`](PHYSICAL_DEVICE_VALIDATION.md) — manual device-validation checklist.

## Known limitations and release considerations

- File analysis is static. SENTINEL does not execute files or provide a general-purpose malware sandbox.
- Deep parsers for non-APK formats such as PDF, EXIF, PE, and ELF are not included in this snapshot.
- External threat-intelligence API lookups are not implemented.
- Android restricts access to some device settings and installed-app information; some checks will be marked unavailable or partially observable.
- DNS monitoring cannot see all DNS transports or encrypted application traffic, and it is not a replacement for a full network security gateway.
- Camera, isolated-process, VPN, SAF, notification, and background-lifecycle behavior must be validated on physical devices and relevant Android/OEM versions.
- Review current Google Play `VpnService` and foreground-service requirements before planning Play Store distribution. The project's own policy checklist is not a substitute for Play Console review.
- The Gradle configuration still uses temporary development package identifiers. Choose a permanent reverse-DNS namespace and `applicationId` before publishing a release. Changing `applicationId` later changes the app's installation identity.
- Configure and test release signing with your own keystore. Keep keystores, passwords, and signing credentials out of Git.

## Contributing

Contributions are welcome once the project license and contribution process are defined. For code changes:

1. Preserve the boundaries between `engine`, `domain`, `data`, `platform`, and `feature`.
2. Add or update unit/Robolectric tests for behavior changes.
3. Add sequential Room migrations for schema changes; do not use destructive migration fallbacks.
4. Keep parsing, file sizes, IPC, and network operations bounded.
5. Do not describe a heuristic as a confirmed malware verdict or a correlation as proof of causation.
6. Update the feature and physical-device validation documents when implementation or verification status changes.

## License

The cleaned source archive does not bundle a `LICENSE` file. If you selected the MIT License when creating the GitHub repository, keep the `LICENSE` file generated by GitHub at the repository root. Before publishing, confirm that the repository contains the license you intend to use; GitHub hosting alone does not grant reuse rights.
