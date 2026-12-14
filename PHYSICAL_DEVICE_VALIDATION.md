# SENTINEL — Physical Device Validation Checklist (Realme 11x 5G, Android 13 / API 33)

> **Target Reference Device:** Realme 11x 5G (Android 13 / API 33, realme UI / ColorOS)  
> **Current Application ID:** `com.aistudio.sentinel.krmxvp` (development identifier — replace with permanent reverse-DNS ID before public release)  
> **Automated Build & Test Status:** The supplied source snapshot reports `./gradlew :app:testDebugUnitTest` **175 / 175 PASSED** across `26` suites (`UNIT_TESTED` + `ROBOLECTRIC_TESTED` only). Not independently rerun after repository cleanup.  
> **Physical Device Execution Status:** **0 / 36 executed — ALL ITEMS BELOW ARE `NOT_VERIFIED` / `NOT_RUN`.**  
> **Rule:** Never mark any item `PHYSICAL_DEVICE_VERIFIED` until executed on actual Android hardware with real evidence recorded in the Result/Notes column.

---

## Verification Taxonomy
- `UNIT_TESTED` — Pure JVM JUnit test (no Android runtime).
- `ROBOLECTRIC_TESTED` — Simulated Android framework / Room / Compose semantics in JVM.
- `PHYSICAL_DEVICE_VERIFIED` — Executed on real Android hardware (Realme 11x 5G, API 33).
- `NOT_VERIFIED` / `NOT_RUN` — Code implemented and compiled, not yet tested on physical hardware.

---

## Section A — FileSleuth Isolated Deep APK Analysis (`android:isolatedProcess="true"`)

| ID | Test Scenario | Procedure on Realme 11x 5G (API 33) | Expected Pass Criteria | Status |
| :--- | :--- | :--- | :--- | :--- |
| **PD-APK-01** | Isolated process PID separation | Import a real `.apk` via SAF, tap **Deep APK check**, and run `adb shell ps -A \| grep sentinel` during analysis. | `IsolatedApkAnalysisService` runs in a separate OS isolated process (`u0_i...` UID), distinct from the main app PID. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-APK-02** | Valid signed APK full inspection | Run Deep APK check on a real Play-signed or release-signed APK (e.g., F-Droid or test release APK). | `LayeredFileClassification` reports `APK_STRUCTURE_VERIFIED` + `VERIFIED`; `BinaryXmlManifestParser` extracts real package name, versionCode/Name, min/target SDK, permissions, components; `apksig` reports `VERIFIED` with v2/v3 scheme, 64-hex SHA-256 signer digest, and explicit honesty caveat ("does not prove the app is safe"). | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-APK-03** | Tampered & unsigned APKs | Modify 1 byte inside a signed APK and test both tampered and unsigned APKs. | Tampered APK reports `SignatureStatus.INVALID` + `FS-APK-005` (HIGH); unsigned APK reports `UNSIGNED_OR_UNKNOWN` + `FS-APK-005`. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-APK-04** | Renamed archive honesty | Rename a plain `.zip` to `fake.apk`, and rename a valid `.apk` to `hidden.zip`; run FileSleuth + Deep APK check. | `fake.apk` is classified `NOT_APK`; `hidden.zip` is structurally recognized as `APK_STRUCTURE_VERIFIED` without trusting filename extensions. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-APK-05** | Malformed/hostile APK & IPC bounds | Import truncated ZIP, corrupt AXML manifest, path-traversal ZIP, or oversized APK (`> 50 MiB` cap check / huge manifest). | No app crash; bounded error or `PARTIAL` report returned over Binder (`<= 64 KiB` JSON budget); `OperationDetail` logs exact stage failure/limit. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-APK-06** | Zero main-process fallback on isolation failure | Force-kill the isolated process (`adb shell kill -9 <isolated_pid>`) mid-analysis or deny binding. | UI displays clear isolated-service failure message; Diagnostics logs `FS_ISOLATED_PARSER_CRASHED` / `TIMED_OUT` / `UNAVAILABLE`; deep parsing NEVER silently falls back to the main process. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-APK-07** | Persistence across process death | Complete a deep APK check, swipe SENTINEL from Recents, reopen and open the saved analysis. | Deep APK manifest, DEX/ABI summary, signer SHA-256, and findings reload cleanly from Room (`report_json`). | `NOT_VERIFIED` (`NOT_RUN`) |

---

## Section B — PhishLens Live CameraX + ML Kit QR Scanner & Photo Picker

| ID | Test Scenario | Procedure on Realme 11x 5G (API 33) | Expected Pass Criteria | Status |
| :--- | :--- | :--- | :--- | :--- |
| **PD-QR-01** | Runtime `CAMERA` permission granted | Open PhishLens → QR tab → **Scan with camera**; grant camera permission. | Live CameraX rear preview starts smoothly with viewfinder framing overlay and zero layout overlap with display cutout/status bar. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-QR-02** | Runtime `CAMERA` permission denied & permanently denied | Deny camera permission once, then deny permanently ("Don't ask again"). | Clear rationale + working **Scan from image (Photo Picker)** fallback + **Open app settings** action; zero crash or infinite prompt loop. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-QR-03** | Live QR scanning (URL, Wi-Fi, SMS/TEL/GEO/vCard) | Point camera at printed/screen QR codes for HTTP/HTTPS URL, `WIFI:T:WPA;S:...;P:...;;`, `mailto:`, `tel:`, `smsto:`, `BEGIN:VCARD`, `geo:`. | Bundled ML Kit decodes accurately in normal & dim lighting; returns to PhishLens safe preview card without auto-opening browser, auto-connecting Wi-Fi, or dialing. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-QR-04** | Wi-Fi password masking | Scan a `WIFI:` QR code containing `P:MySecretPass`. | Raw payload and parsed password field both display masked (`••••••••`) by default; user must explicitly tap toggle to reveal. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-QR-05** | Torch toggle, duplicate throttle & lifecycle cleanup | Toggle flashlight on/off, hold steady on a QR code, rotate device, lock screen / background app. | Torch toggles hardware LED cleanly; duplicate scans do not spam; camera hardware releases immediately when leaving `QrScannerScreen` or backgrounding (camera indicator dot turns off). | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-QR-06** | Zero-permission Android Photo Picker QR decode | Select a QR screenshot and a non-QR photo via **Scan from image**. | System Photo Picker opens without requesting `READ_MEDIA_IMAGES` / `READ_EXTERNAL_STORAGE`; QR screenshot decodes into safe preview; non-QR photo shows honest `"No readable QR code was found in the selected image."`. | `NOT_VERIFIED` (`NOT_RUN`) |

---

## Section C — NetWatch Live Local `VpnService` Split-DNS Monitor

| ID | Test Scenario | Procedure on Realme 11x 5G (API 33) | Expected Pass Criteria | Status |
| :--- | :--- | :--- | :--- | :--- |
| **PD-VPN-01** | Pre-start disclosure & Android 13 permissions | Open NetWatch → tap **Start live DNS monitor**. | Explicit `VpnService` & limitations disclosure dialog appears FIRST; after tapping Continue, Android 13 `POST_NOTIFICATIONS` prompt (if not yet granted) and Android system VPN consent dialog appear cleanly. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-VPN-02** | Active split-DNS monitoring & allowed traffic | Start VPN on Wi-Fi and browse normal websites (`example.com`, `wikipedia.org`). | Persistent foreground notification (`systemExempted`) displays with working **Stop** action; hero card shows **Live DNS active**; websites load normally without latency regressions; queries appear in Recent DNS Activity with honest `SYSTEM_RESOLVER` attribution. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-VPN-03** | Security blocklist synthetic NXDOMAIN | Add a test domain (e.g., `blocked-test.invalid` or test host) to NetWatch Security Blocklist and trigger a lookup from browser/app. | `SentinelDnsVpnService` returns synthetic NXDOMAIN; NetWatch increments **Blocked**, logs `BLOCK_USER_LIST`, records `SecurityEvent` (deduplicated per session+domain), and feeds `CorrelationEngine` if domain also exists in PhishLens/FileSleuth. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-VPN-04** | IPv4 & IPv6 DNS + loop prevention | Test on dual-stack IPv4/IPv6 Wi-Fi and 5G cellular network. | Upstream UDP sockets are protected via `VpnService.protect()`, zero routing loops occur, and both IPv4 and IPv6 DNS queries resolve cleanly. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-VPN-05** | Strict Private DNS (DoT) & browser DoH honesty | Enable Android Settings → Private DNS → Private DNS provider hostname (e.g., `dns.google`), or enable Chrome Secure DNS (DoH). | NetWatch connectivity card detects Private DNS `STRICT` mode and clearly warns that DoT/DoH queries bypass local UDP DNS monitoring; never claims DoH/DoT inspection. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-VPN-06** | Network switching (Wi-Fi ↔ 5G ↔ Airplane mode) | Toggle Wi-Fi off to 5G, toggle Airplane mode on/off while NetWatch VPN is running. | `ConnectivityManager.NetworkCallback` refreshes upstream DNS resolvers without crashing; when offline, queries return SERVFAIL/clean failure without leaking threads. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-VPN-07** | Existing VPN conflict & revocation | Activate another VPN app (or revoke SENTINEL VPN in Android Settings → VPN) while NetWatch is running. | `onRevoke()` stops the service cleanly, closes the TUN interface, closes the Room monitoring session, removes the foreground notification, and updates UI to **Revoked** / **Stopped** cleanly. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-VPN-08** | ColorOS / realme UI background & Doze stability | Leave NetWatch VPN running for 30+ minutes with screen locked and moderate browsing. | Foreground service stays responsive or records clean stop/error telemetry if ColorOS kills background processes; zero runaway CPU/battery drain or unbounded memory growth. | `NOT_VERIFIED` (`NOT_RUN`) |

---

## Section D — Progressive Disclosure UX, Accessibility, Insets & Data Lifecycle

| ID | Test Scenario | Procedure on Realme 11x 5G (API 33) | Expected Pass Criteria | Status |
| :--- | :--- | :--- | :--- | :--- |
| **PD-UX-01** | Overview-first progressive disclosure | Inspect FileSleuth detail, FileStringsFullScreen, Device Security, PhishLens, NetWatch, Diagnostics, and OperationDetail. | Each screen opens with a clean 1-screen overview; technical evidence, charts, full logs, and raw hashes expand only on explicit user tap. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-UX-02** | Edge-to-edge cutouts & gesture navigation | Navigate all 5 tabs and every sub-screen in portrait and landscape with gesture navigation enabled. | Zero double top padding, zero status bar or punch-hole camera overlap, zero bottom navigation bar overlap. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-UX-03** | Font scaling (`1.3x`–`2.0x`) & Display size | Set Android Display → Font size to Largest (`2.0x`) and walk through all screens. | Zero text clipping, zero overlapping chips/buttons, all interactive touch targets remain >= `48dp`. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-UX-04** | TalkBack screen reader traversal | Enable Android TalkBack and traverse Home, FileSleuth, QR Scanner, NetWatch, and Diagnostics. | Every icon button, disclosure toggle, and status pill announces meaningful labels and expanded/collapsed state. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-DATA-01** | Room migration (`v1 → v7`) & persistence across reboot | Populate file checks, batch scans, cases, watchlist baselines, device audits, PhishLens scans, NetWatch rules, and diagnostic logs; reboot device. | All Room v7 data survives reboot with zero loss and passes Diagnostics audit hash-chain verification. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-DATA-02** | Diagnostic JSON/TXT export & Sharesheet | Open Diagnostics → Export JSON and Export TXT → review privacy preview dialog → share via Android Sharesheet. | `FileProvider` shares cleanly with zero secrets/file contents/Wi-Fi passwords leaked; temp export file size matches logged bytes. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-DATA-03** | Complete Wipe verification | Settings → Wipe all local data → confirm. | Room tables (including `scan_batches`, `cases`, `watchlist_entries`), `noBackupFilesDir/quarantine/`, DataStore prefs, and `cacheDir/diagnostics_exports/` are completely cleared and honest summary displays. | `NOT_VERIFIED` (`NOT_RUN`) |

---

## Section E — Feature & Visualization Roadmap (Waves 1–5: V1–V5 & F1–F3)

| ID | Test Scenario | Procedure on Realme 11x 5G (API 33) | Expected Pass Criteria | Status |
| :--- | :--- | :--- | :--- | :--- |
| **PD-RM-01** | V1 Home Activity Trend & date tap | Run file, link, and device checks across 2+ days; toggle `7d` / `30d` on Home and tap a populated day bar. | Stacked chart renders cleanly at `1.0x`–`2.0x` font scale without label collision; tapping a day navigates to Activity filtered to that date. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-RM-02** | V2 Device Security diff & V3 String density strip | Run two Device Security audits after installing/removing a test app; open a file check Static Workbench Strings tab. | Device Security shows accurate added/removed/permission-changed diff; String density strip aligns with real string offsets and does not claim density equals malware. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-RM-03** | V4 Operation Waterfall & V5 PhishLens explainability | Open Diagnostics → Operation Detail after a file/batch check; inspect a suspicious URL in PhishLens. | Stage waterfall spans match real monotonic step durations; PhishLens explainability panel lists concrete plain-English reasons matching the displayed verdict. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-RM-04** | F1 Multi-file SAF batch scanning (`OpenMultipleDocuments`) | Tap **Check multiple files**, select 5–10 mixed files (including one oversized file) from Android Documents UI, confirm in review dialog, skip 1 item, cancel remaining mid-run, then retry failed. | System multi-file picker returns URIs cleanly; review dialog enforces caps; sequential execution (`concurrency = 1`) updates live queue without OOM or UI jank; parent/child diagnostic logs match. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-RM-05** | F1 Batch process-death recovery | Start a multi-file batch scan and force-stop/kill the app mid-batch; relaunch SENTINEL. | Interrupted batch transitions cleanly to `INTERRUPTED` on startup without stuck spinners or orphan `.part` staging files. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-RM-06** | F2 Investigation Case Manager & source-deletion survival | Attach items from FileSleuth, PhishLens, Device Security, and NetWatch to a new case; add a note & correction; delete the original FileSleuth analysis; reopen the case. | Pinned evidence survives with `Snapshot only` badge and intact redacted metadata; append-only note & superseding correction preserve history; lifecycle transitions enforce valid states. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-RM-07** | F2 Case report export (JSON / Markdown / HTML) & Sharesheet | Export a case containing `<script>alert(1)</script>` in title/note as JSON, Markdown, and HTML; open HTML in browser via Android Sharesheet. | `FileProvider` shares all 3 formats cleanly; HTML escapes all untrusted text, includes strict CSP (`default-src 'none'`), executes zero script, and leaks zero secrets/paths. | `NOT_VERIFIED` (`NOT_RUN`) |
| **PD-RM-08** | F3 File Integrity Watchlist zero-copy & SAF revocation | Add a file baseline via SAF and from FileSleuth; verify unchanged; edit 1 byte of the file and re-verify; move/revoke file access and re-verify. | Zero raw bytes copied to `noBackupFilesDir/quarantine/`; displays `Unchanged`, then `Changed` with exact byte delta and non-malware disclaimer, then `Unable to compare` prompting re-selection. | `NOT_VERIFIED` (`NOT_RUN`) |

---

## Policy & Release Gate Reminders (Do Not Mark Resolved Without External Review)
- **Play `VpnService` Policy Review (OPEN):** Google Play `VpnService` policy review is required before Play Store distribution of `SentinelDnsVpnService`.
- **Foreground Service Declaration (OPEN):** Play Console Foreground Service (`systemExempted`) declaration review is required for Target SDK 34–36.
- **Package Identity (OPEN):** Replace development `applicationId` (`com.aistudio.sentinel.krmxvp`) and `namespace` (`com.example`) with a confirmed production reverse-DNS identifier before public release.
