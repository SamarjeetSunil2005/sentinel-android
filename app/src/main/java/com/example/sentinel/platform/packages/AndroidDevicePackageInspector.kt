package com.example.sentinel.platform.packages

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import androidx.core.app.NotificationManagerCompat
import com.example.sentinel.domain.platform.DevicePackageInspector
import com.example.sentinel.engine.device.AppPermissionSnapshot
import com.example.sentinel.engine.device.AppSnapshot
import com.example.sentinel.engine.device.AppSpecialAccessSnapshot
import com.example.sentinel.engine.device.DeviceInspectionInput
import com.example.sentinel.engine.device.DevicePostureCheck
import com.example.sentinel.engine.device.InventoryCompleteness
import com.example.sentinel.engine.device.PermissionClassifier
import com.example.sentinel.engine.device.PostureCheckState
import com.example.sentinel.engine.device.SpecialAccessState
import com.example.sentinel.engine.device.SpecialAccessType
import com.example.sentinel.engine.diagnostics.DiagnosticRedactor
import kotlinx.coroutines.CancellationException
import java.security.MessageDigest

/**
 * Genuine Android PackageManager, KeyguardManager, BiometricManager, AccessibilityManager,
 * DevicePolicyManager, and NotificationManagerCompat inspector.
 *
 * Honesty & Least-Privilege guarantees:
 * - Never requests QUERY_ALL_PACKAGES; respects Android 11+ <queries> package visibility and
 *   reports PARTIAL inventory honestly when visibility filtering applies.
 * - Never reads restricted Settings.Global ADB/Developer Options or DevicePolicyManager storage
 *   encryption to fabricate false negatives (Audit C-01 / C-02).
 * - Reports UNOBSERVABLE whenever Android does not expose another app's special-access grant.
 */
class AndroidDevicePackageInspector(
    private val context: Context
) : DevicePackageInspector {

    override suspend fun inspectDevice(): DeviceInspectionInput {
        val pm = context.packageManager

        val enabledAccessibilityPkgs = readEnabledAccessibilityPackages()
        val enabledNotificationListenerPkgs = readEnabledNotificationListenerPackages()
        val activeDeviceAdminPkgs = readActiveDeviceAdminPackages()

        val (completeness, completenessReason, apps) = inspectVisiblePackages(
            pm = pm,
            accessibilityPkgs = enabledAccessibilityPkgs,
            notificationListenerPkgs = enabledNotificationListenerPkgs,
            deviceAdminPkgs = activeDeviceAdminPkgs
        )

        val keyguardManager = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val screenLockSecure: Boolean? = runNonFatalOrNull { keyguardManager?.isDeviceSecure }

        val (biometricLabel, biometricState, biometricExplanation) = readBiometricStatus()
        val patchLevel = Build.VERSION.SECURITY_PATCH.takeIf { it.isNotBlank() }

        val postureChecks = buildList {
            add(
                DevicePostureCheck(
                    id = "posture_android_version",
                    title = "Android version",
                    valueLabel = "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
                    state = PostureCheckState.INFO,
                    explanation = "Current Android operating system release reported by this phone."
                )
            )
            add(
                DevicePostureCheck(
                    id = "posture_security_patch",
                    title = "Security update level",
                    valueLabel = patchLevel ?: "Not reported",
                    state = if (patchLevel != null) PostureCheckState.INFO else PostureCheckState.UNOBSERVABLE,
                    explanation = if (patchLevel != null) {
                        "Latest Android security patch date reported by the system (does not guarantee vendor or kernel patches are current)."
                    } else {
                        "This device did not report a security patch date."
                    }
                )
            )
            add(
                DevicePostureCheck(
                    id = "posture_screen_lock",
                    title = "Screen lock",
                    valueLabel = when (screenLockSecure) {
                        true -> "Protected"
                        false -> "Not set"
                        null -> "Can't check"
                    },
                    state = when (screenLockSecure) {
                        true -> PostureCheckState.PASS
                        false -> PostureCheckState.ATTENTION
                        null -> PostureCheckState.UNOBSERVABLE
                    },
                    explanation = when (screenLockSecure) {
                        true -> "Your device reports an active PIN, pattern, or password screen lock."
                        false -> "No secure screen lock was detected by Android."
                        null -> "Android KeyguardManager was unavailable."
                    },
                    remediation = if (screenLockSecure == false) {
                        "Set a PIN, pattern, or password in Android Settings > Security."
                    } else {
                        null
                    }
                )
            )
            add(
                DevicePostureCheck(
                    id = "posture_biometrics",
                    title = "Biometric unlock",
                    valueLabel = biometricLabel,
                    state = biometricState,
                    explanation = biometricExplanation
                )
            )
            // Mandatory UNOBSERVABLE Android restrictions (Audit C-01, C-02)
            add(
                DevicePostureCheck(
                    id = "posture_adb",
                    title = "USB debugging (ADB)",
                    valueLabel = "Restricted by Android",
                    state = PostureCheckState.UNOBSERVABLE,
                    explanation = "Android prevents regular apps from reliably reading USB debugging status. SENTINEL never assumes it is off."
                )
            )
            add(
                DevicePostureCheck(
                    id = "posture_dev_options",
                    title = "Developer options",
                    valueLabel = "Restricted by Android",
                    state = PostureCheckState.UNOBSERVABLE,
                    explanation = "Android restricts standard apps from checking whether Developer options are enabled."
                )
            )
            add(
                DevicePostureCheck(
                    id = "posture_storage_encryption",
                    title = "Storage encryption",
                    valueLabel = "Restricted by Android",
                    state = PostureCheckState.UNOBSERVABLE,
                    explanation = "Android does not expose storage encryption status to ordinary apps without device-policy administration."
                )
            )
            add(
                DevicePostureCheck(
                    id = "posture_play_protect",
                    title = "Google Play Protect",
                    valueLabel = "Restricted by Android",
                    state = PostureCheckState.UNOBSERVABLE,
                    explanation = "Android does not provide a public API for third-party apps to read Play Protect status."
                )
            )
        }

        return DeviceInspectionInput(
            completeness = completeness,
            completenessReason = completenessReason,
            androidVersion = Build.VERSION.RELEASE ?: "Unknown",
            apiLevel = Build.VERSION.SDK_INT,
            securityPatch = patchLevel,
            screenLockSecure = screenLockSecure,
            biometricStatus = biometricLabel,
            postureChecks = postureChecks,
            apps = apps
        )
    }

    private fun inspectVisiblePackages(
        pm: PackageManager,
        accessibilityPkgs: Set<String>?,
        notificationListenerPkgs: Set<String>?,
        deviceAdminPkgs: Set<String>?
    ): Triple<InventoryCompleteness, String, List<AppSnapshot>> {
        val packages: List<PackageInfo> = try {
            @Suppress("DEPRECATION")
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(flags)
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            val safeReason = DiagnosticRedactor.sanitizeText(t.message ?: "unavailable")
            return Triple(
                InventoryCompleteness.UNAVAILABLE,
                "Android did not allow inspecting installed packages ($safeReason).",
                emptyList()
            )
        }

        val ownPackage = context.packageName
        val ownCanDrawOverlays = runNonFatalOrNull { Settings.canDrawOverlays(context) }
        val ownCanInstallPackages = runNonFatalOrNull { pm.canRequestPackageInstalls() }

        val snapshots = packages.mapNotNull { pkgInfo ->
            val appInfo = pkgInfo.applicationInfo ?: return@mapNotNull null
            val pkgName = pkgInfo.packageName.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            val appName = runNonFatalOrNull { pm.getApplicationLabel(appInfo).toString() }
                ?.takeIf { it.isNotBlank() }
                ?: pkgName

            val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0 ||
                (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            val isDebuggable = (appInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
            val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                pkgInfo.longVersionCode
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.versionCode.toLong()
            }

            val installer = readInstallerPackage(pm, pkgName)
            val signingSha256 = readSigningCertSha256(pkgInfo)
            val permissions = extractPermissions(pkgInfo)
            val specialAccess = buildSpecialAccess(
                packageName = pkgName,
                isOwnPackage = pkgName == ownPackage,
                ownCanDrawOverlays = ownCanDrawOverlays,
                ownCanInstallPackages = ownCanInstallPackages,
                accessibilityPkgs = accessibilityPkgs,
                notificationListenerPkgs = notificationListenerPkgs,
                deviceAdminPkgs = deviceAdminPkgs
            )

            AppSnapshot(
                packageName = pkgName,
                appName = appName,
                versionName = pkgInfo.versionName,
                versionCode = versionCode,
                isSystemApp = isSystem,
                targetSdk = appInfo.targetSdkVersion,
                minSdk = appInfo.minSdkVersion,
                installedAtUtcMs = pkgInfo.firstInstallTime.takeIf { it > 0L },
                updatedAtUtcMs = pkgInfo.lastUpdateTime.takeIf { it > 0L },
                installerPackage = installer,
                signingCertSha256 = signingSha256,
                isDebuggable = isDebuggable,
                permissions = permissions,
                specialAccess = specialAccess
            )
        }.sortedWith(compareBy<AppSnapshot> { it.isSystemApp }.thenBy(String.CASE_INSENSITIVE_ORDER) { it.appName })

        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Triple(
                InventoryCompleteness.PARTIAL,
                "Android 11+ restricts package visibility by default. SENTINEL inspects launcher-visible apps without requesting broad QUERY_ALL_PACKAGES access.",
                snapshots
            )
        } else {
            Triple(
                InventoryCompleteness.FULL,
                "Full package inventory reported by Android PackageManager on API ${Build.VERSION.SDK_INT}.",
                snapshots
            )
        }
    }

    internal fun extractPermissions(pkgInfo: PackageInfo): List<AppPermissionSnapshot> {
        val requested = pkgInfo.requestedPermissions ?: return emptyList()
        val flags = pkgInfo.requestedPermissionsFlags
        return requested.mapIndexed { index, permName ->
            val granted: Boolean? = if (flags != null && index < flags.size) {
                (flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0
            } else {
                null
            }
            PermissionClassifier.toSnapshot(permissionName = permName, granted = granted)
        }
    }

    private fun buildSpecialAccess(
        packageName: String,
        isOwnPackage: Boolean,
        ownCanDrawOverlays: Boolean?,
        ownCanInstallPackages: Boolean?,
        accessibilityPkgs: Set<String>?,
        notificationListenerPkgs: Set<String>?,
        deviceAdminPkgs: Set<String>?
    ): List<AppSpecialAccessSnapshot> {
        return listOf(
            AppSpecialAccessSnapshot(
                type = SpecialAccessType.ACCESSIBILITY_SERVICE,
                state = when {
                    accessibilityPkgs == null -> SpecialAccessState.UNOBSERVABLE
                    packageName in accessibilityPkgs -> SpecialAccessState.GRANTED
                    else -> SpecialAccessState.NOT_GRANTED
                },
                detail = when {
                    accessibilityPkgs == null -> "AccessibilityManager unavailable."
                    packageName in accessibilityPkgs -> "Enabled in Android Accessibility settings."
                    else -> "Not listed among enabled Accessibility services."
                }
            ),
            AppSpecialAccessSnapshot(
                type = SpecialAccessType.NOTIFICATION_LISTENER,
                state = when {
                    notificationListenerPkgs == null -> SpecialAccessState.UNOBSERVABLE
                    packageName in notificationListenerPkgs -> SpecialAccessState.GRANTED
                    else -> SpecialAccessState.NOT_GRANTED
                },
                detail = when {
                    notificationListenerPkgs == null -> "Notification listener list unavailable."
                    packageName in notificationListenerPkgs -> "Enabled to read incoming notifications."
                    else -> "Not listed among enabled notification listeners."
                }
            ),
            AppSpecialAccessSnapshot(
                type = SpecialAccessType.DEVICE_ADMIN,
                state = when {
                    deviceAdminPkgs == null -> SpecialAccessState.UNOBSERVABLE
                    packageName in deviceAdminPkgs -> SpecialAccessState.GRANTED
                    else -> SpecialAccessState.NOT_GRANTED
                },
                detail = when {
                    deviceAdminPkgs == null -> "DevicePolicyManager active admins unavailable."
                    packageName in deviceAdminPkgs -> "Listed as an active Device Administrator."
                    else -> "Not listed as an active Device Administrator."
                }
            ),
            AppSpecialAccessSnapshot(
                type = SpecialAccessType.DISPLAY_OVER_APPS,
                state = if (isOwnPackage && ownCanDrawOverlays != null) {
                    if (ownCanDrawOverlays) SpecialAccessState.GRANTED else SpecialAccessState.NOT_GRANTED
                } else {
                    SpecialAccessState.UNOBSERVABLE
                },
                detail = if (isOwnPackage && ownCanDrawOverlays != null) {
                    if (ownCanDrawOverlays) "Allowed for this app." else "Not allowed for this app."
                } else {
                    "Android does not expose other apps' overlay grant status to standard apps."
                }
            ),
            AppSpecialAccessSnapshot(
                type = SpecialAccessType.USAGE_ACCESS,
                state = SpecialAccessState.UNOBSERVABLE,
                detail = "Android does not expose other apps' usage-access status without privileged permissions."
            ),
            AppSpecialAccessSnapshot(
                type = SpecialAccessType.INSTALL_UNKNOWN_APPS,
                state = if (isOwnPackage && ownCanInstallPackages != null) {
                    if (ownCanInstallPackages) SpecialAccessState.GRANTED else SpecialAccessState.NOT_GRANTED
                } else {
                    SpecialAccessState.UNOBSERVABLE
                },
                detail = if (isOwnPackage && ownCanInstallPackages != null) {
                    if (ownCanInstallPackages) "Allowed for this app." else "Not allowed for this app."
                } else {
                    "Android does not expose other apps' install-unknown-apps permission to standard apps."
                }
            )
        )
    }

    private fun readEnabledAccessibilityPackages(): Set<String>? {
        return runNonFatalOrNull {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
                ?: return null
            val enabled = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            enabled.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
        }
    }

    private fun readEnabledNotificationListenerPackages(): Set<String>? {
        return runNonFatalOrNull {
            NotificationManagerCompat.getEnabledListenerPackages(context)
        }
    }

    private fun readActiveDeviceAdminPackages(): Set<String>? {
        return runNonFatalOrNull {
            val dpm = context.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
                ?: return null
            dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()
        }
    }

    private fun readInstallerPackage(pm: PackageManager, packageName: String): String? {
        return runNonFatalOrNull {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        }
    }

    private fun readSigningCertSha256(pkgInfo: PackageInfo): String? {
        return runNonFatalOrNull {
            val certBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pkgInfo.signingInfo
                val sigs = when {
                    info == null -> null
                    info.hasMultipleSigners() -> info.apkContentsSigners
                    else -> info.signingCertificateHistory
                }
                sigs?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                pkgInfo.signatures?.firstOrNull()?.toByteArray()
            }
            certBytes?.let { bytes ->
                MessageDigest.getInstance("SHA-256")
                    .digest(bytes)
                    .joinToString("") { "%02x".format(it) }
            }
        }
    }

    private fun readBiometricStatus(): Triple<String, PostureCheckState, String> {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return Triple(
                "Not checked on Android ${Build.VERSION.RELEASE}",
                PostureCheckState.UNOBSERVABLE,
                "Public BiometricManager enrollment status requires Android 10 (API 29) or newer."
            )
        }
        return runNonFatalOrNull {
            val bm = context.getSystemService(BiometricManager::class.java)
                ?: return Triple(
                    "Unavailable",
                    PostureCheckState.UNOBSERVABLE,
                    "BiometricManager service was not reported by Android."
                )
            val result = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK)
            } else {
                @Suppress("DEPRECATION")
                bm.canAuthenticate()
            }
            mapBiometricCode(result, Build.VERSION.SDK_INT)
        } ?: Triple(
            "Can't check",
            PostureCheckState.UNOBSERVABLE,
            "Biometric enrollment could not be queried on this device."
        )
    }

    private inline fun <T> runNonFatalOrNull(block: () -> T): T? {
        return try {
            block()
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (DiagnosticRedactor.isFatalError(t)) throw t
            null
        }
    }

    companion object {
        internal fun mapBiometricCode(result: Int, sdkInt: Int): Triple<String, PostureCheckState, String> {
            return when {
                result == BiometricManager.BIOMETRIC_SUCCESS -> Triple(
                    "Enrolled",
                    PostureCheckState.PASS,
                    "At least one biometric credential is enrolled on this device."
                )
                result == BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> Triple(
                    "Not enrolled",
                    PostureCheckState.INFO,
                    "Biometric hardware is available, but no fingerprint or face unlock is enrolled."
                )
                result == BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> Triple(
                    "No hardware",
                    PostureCheckState.INFO,
                    "This device reports no biometric unlock hardware."
                )
                sdkInt >= Build.VERSION_CODES.R && result == BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED -> Triple(
                    "Security update required",
                    PostureCheckState.ATTENTION,
                    "Android reports a security update is required before biometric unlock can be used."
                )
                else -> Triple(
                    "Unavailable",
                    PostureCheckState.UNOBSERVABLE,
                    "Android reported biometric hardware is currently unavailable."
                )
            }
        }
    }
}
