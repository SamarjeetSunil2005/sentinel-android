# BUILD_STATUS.md

**Last Updated:** 2026-12-13  
**Room Schema Version:** `7` (explicit sequential migrations `MIGRATION_1_2` through `MIGRATION_6_7`; zero destructive fallback)  
**Build & Automated Test Status:** The supplied source snapshot reports a verified debug build and `175 / 175` JVM/Robolectric tests across `26` suites (`0` failures, `0` skipped). These results have not been independently rerun after repository cleanup.  
**Physical Device Validation Status:** `NOT_VERIFIED` / `NOT_RUN` (`0 / 36` checks executed — see [`PHYSICAL_DEVICE_VALIDATION.md`](PHYSICAL_DEVICE_VALIDATION.md))

## Implemented & Automated-Test-Verified Modules
- **Foundation & Architecture:** Single-activity (`MainActivity`), single-module (`:app`) Kotlin/Jetpack Compose application with Clean Architecture package boundaries (`core`, `engine`, `domain`, `data`, `platform`, `feature`, `di`) enforced by `ArchitectureBoundaryTest`.
- **FileSleuth (Static File Forensics):** SAF `OpenDocument` private quarantine import (`noBackupFilesDir/quarantine/<ulid>`, atomic `.part` staging, startup orphan cleanup), streaming SHA-256/SHA-1/MD5 hashing (`50 MiB` default / `100 MiB` hard cap), magic-byte detection, extension/MIME mismatch checks, strict UTF-8/UTF-16LE strings workbench + dedicated `FileStringsFullScreen` + byte-offset density strip, Shannon entropy profiler, paginated hex viewer, local IOC extraction, verified deletion, and Complete Wipe.
- **Isolated Deep APK Analysis:** Pure-Kotlin bounded `BinaryXmlManifestParser`, `ApkDeepAnalyzer`, and `ApkSignatureVerifier` (`apksig`) executing strictly inside `IsolatedApkAnalysisService` (`android:isolatedProcess="true"`) over read-only `ParcelFileDescriptor` + bounded `<= 64 KiB` JSON IPC with zero main-process fallback.
- **Batch File Scanning (Room v6):** Multi-file SAF selection (`OpenMultipleDocuments`), pre-scan cap review dialog, sequential execution (`concurrency = 1`), live queue card (skip/cancel/retry), process-death `INTERRUPTED` recovery, and parent/child diagnostic traces.
- **File Integrity Watchlist (Room v7):** Manual on-demand SHA-256 baseline verification streaming directly from SAF URIs without copying raw file bytes or storing BLOBs in Room. Reports `Baseline saved`, `Unchanged`, `Changed` (with signed byte-size delta and non-malware disclaimer), and `Unable to compare`, with cancellation safety.
- **Device Security:** Launcher-visible app inventory (`<queries>`, without `QUERY_ALL_PACKAGES`), sensitive permission classification, observable posture checks, and "Since your last check" snapshot comparison across persisted audits.
- **PhishLens (Link & QR Inspection):** Offline URL/IDN/Punycode/homograph analysis, "Why this link got this result" explainability panel, visual link anatomy, redirect timeline, opt-in SSRF-hardened `SafeFetcher`, live CameraX + bundled ML Kit QR scanner, and zero-permission Android Photo Picker QR decoding with preview-first Wi-Fi password masking.
- **NetWatch (Connectivity & Local Split-DNS VPN):** Active connectivity/Private DNS/VPN-conflict inspection, user-started local `VpnService` split-DNS monitor (`SentinelDnsVpnService`, pre-start disclosure dialog, security-only blocklist returning synthetic NXDOMAIN, bounded LRU TTL cache, `SYSTEM_RESOLVER` attribution), and unified non-causal cross-module correlation (`SHARES_INDICATOR`).
- **Investigation Case Manager & Report Export:** Transactional case creation and evidence attachment from all modules, duplicate protection, sample retention pinning, immutable redacted `snapshot_json` surviving source deletion, append-only notes with corrections, validated lifecycle transitions, and redacted JSON, Markdown, and XSS-safe static HTML export.
- **Observability & Diagnostics:** Operation-level stage telemetry with execution waterfall and 30-day slowest-stage summaries, verifiable self-tests, tamper-evident local SHA-256 audit hash chain, and redacted JSON/TXT diagnostic export with mandatory pre-share review.

## Automated Test Suites (Unit & Robolectric Only — `175 / 175` Passing)
- `Wave1VisualizationsTest` (10 tests — Unit + Robolectric Compose)
- `Wave2VisualizationsTest` (7 tests — Unit + Robolectric Compose)
- `Wave3BatchScanTest` (4 tests — Unit + Robolectric Compose)
- `Wave4CaseManagerTest` (4 tests — Unit + Robolectric Compose)
- `Wave5WatchlistTest` (4 tests — Unit + Robolectric Compose)
- `ApkDeepAnalysisTest` (6 tests — Unit + Robolectric)
- `QrScanningAndPayloadTest` (4 tests — Unit + Robolectric Compose)
- `NetWatchVpnEngineTest` (4 tests — Unit + Robolectric Compose)
- `ProgressiveDisclosureUiTest` (5 tests — Robolectric Compose)
- `SentinelUiRedesignTest` (17 tests — Robolectric Compose)
- `ApkStructureValidatorTest` (19 tests — Unit)
- `ObservabilityAndDiagnosticsTest` (11 tests — Robolectric)
- `PhishLensTest` (10 tests — Unit + Robolectric)
- `UiPolishAndVisualizationsTest` (9 tests — Robolectric Compose)
- `StreamingHasherTest` (8 tests — Unit)
- `DeviceSecurityTest` (7 tests — Unit + Robolectric)
- `FileSleuthIntegrationTest` (7 tests — Robolectric)
- `NetWatchAndCorrelationTest` (7 tests — Unit + Robolectric)
- `FileSleuthExpansionTest` (6 tests — Unit)
- `FileSleuthUseCaseTest` (6 tests — Unit)
- `Material3AndDiagnosticsRegressionTest` (5 tests — Robolectric)
- `VerdictPolicyTest` (5 tests — Unit)
- `ArchitectureBoundaryTest` (4 tests — Unit)
- `MagicByteDetectorTest` (4 tests — Unit)
- `DatabaseMigrationTest` (`v1 → v7`, 1 test — Robolectric)
- `ExampleRobolectricTest` (1 test — Robolectric)

## Unverified on Physical Hardware (`NOT_VERIFIED`)
See [`PHYSICAL_DEVICE_VALIDATION.md`](PHYSICAL_DEVICE_VALIDATION.md) (`0 / 36` executed):
- Isolated APK process OS PID separation & Binder IPC (`PD-APK-01..07`)
- CameraX rear preview, autofocus, torch LED, and Android Photo Picker (`PD-QR-01..06`)
- Live `VpnService` TUN forwarding, `VpnService.protect()`, DoT/DoH bypass, and OEM background behavior (`PD-VPN-01..08`)
- Display cutouts, gesture navigation, `2.0x` font scaling, TalkBack traversal, Sharesheet exports, and reboot persistence (`PD-UX-01..04`, `PD-DATA-01..03`)
- Multi-file SAF batching, process-death recovery, Case Sharesheet HTML rendering, and SAF URI revocation on Watchlist (`PD-RM-01..08`)

## Open Pre-Release Items
- **Package Identity:** Replace development identifiers (`applicationId = com.aistudio.sentinel.krmxvp`, `namespace = com.example`) with a confirmed permanent reverse-DNS identifier before public release.
- **Play Policy Reviews:** Complete Google Play `VpnService` policy review and Target-SDK 34–36 Foreground Service (`systemExempted`) declaration review prior to Play Store distribution.
