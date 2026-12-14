package com.example.sentinel.engine.device

import com.example.sentinel.engine.model.Finding
import com.example.sentinel.engine.model.Severity

enum class DeviceAuditComparisonStatus {
    COMPARABLE,
    NO_PREVIOUS_AUDIT,
    NOT_COMPARABLE_UNAVAILABLE
}

enum class PermissionChangeDirection {
    NEWLY_GRANTED,
    NO_LONGER_GRANTED
}

data class AppVisibilityDelta(
    val packageName: String,
    val appName: String,
    val isSystemApp: Boolean,
    val existsInCurrentAudit: Boolean
)

data class AppPermissionChange(
    val packageName: String,
    val appName: String,
    val category: PermissionCategory,
    val permissionName: String,
    val direction: PermissionChangeDirection
)

data class SpecialAccessChange(
    val packageName: String,
    val appName: String,
    val type: SpecialAccessType,
    val previousState: SpecialAccessState,
    val currentState: SpecialAccessState
)

data class FindingDeltaItem(
    val code: String,
    val title: String,
    val severity: Severity,
    val packageName: String?
)

data class DeviceAuditComparisonSummary(
    val status: DeviceAuditComparisonStatus,
    val previousAuditId: String?,
    val previousCompletedAtUtcMs: Long?,
    val isPartialVisibility: Boolean,
    val newlyVisibleApps: List<AppVisibilityDelta> = emptyList(),
    val noLongerVisibleApps: List<AppVisibilityDelta> = emptyList(),
    val permissionChanges: List<AppPermissionChange> = emptyList(),
    val specialAccessChanges: List<SpecialAccessChange> = emptyList(),
    val unobservableTransitionsCount: Int = 0,
    val newFindings: List<FindingDeltaItem> = emptyList(),
    val resolvedFindings: List<FindingDeltaItem> = emptyList(),
    val honestyNotice: String? = null
) {
    val newlyGrantedPermissions: List<AppPermissionChange>
        get() = permissionChanges.filter { it.direction == PermissionChangeDirection.NEWLY_GRANTED }

    val noLongerGrantedPermissions: List<AppPermissionChange>
        get() = permissionChanges.filter { it.direction == PermissionChangeDirection.NO_LONGER_GRANTED }

    val hasAnyChanges: Boolean
        get() = newlyVisibleApps.isNotEmpty() ||
            noLongerVisibleApps.isNotEmpty() ||
            permissionChanges.isNotEmpty() ||
            specialAccessChanges.isNotEmpty() ||
            newFindings.isNotEmpty() ||
            resolvedFindings.isNotEmpty()
}

/**
 * Pure-Kotlin comparator between two persisted [DeviceAuditRecord] snapshots (V2).
 *
 * Honesty invariants:
 * - Returns [DeviceAuditComparisonStatus.NO_PREVIOUS_AUDIT] when no prior audit exists.
 * - Returns [DeviceAuditComparisonStatus.NOT_COMPARABLE_UNAVAILABLE] when either snapshot
 *   had [InventoryCompleteness.UNAVAILABLE] so misleading zero diffs are never shown.
 * - Flags [DeviceAuditComparisonSummary.isPartialVisibility] when either snapshot used
 *   [InventoryCompleteness.PARTIAL] so UI uses cautious visibility wording rather than
 *   claiming apps were installed or uninstalled.
 * - Compares ONLY permissions where `granted != null` in BOTH snapshots and special-access
 *   entries where `state != UNOBSERVABLE` in BOTH snapshots; unobservable transitions are
 *   counted separately and never reported as granted or revoked.
 */
object DeviceAuditComparisonCalculator {

    fun compare(
        current: DeviceAuditRecord,
        previous: DeviceAuditRecord?
    ): DeviceAuditComparisonSummary {
        if (previous == null) {
            return DeviceAuditComparisonSummary(
                status = DeviceAuditComparisonStatus.NO_PREVIOUS_AUDIT,
                previousAuditId = null,
                previousCompletedAtUtcMs = null,
                isPartialVisibility = current.completeness == InventoryCompleteness.PARTIAL,
                honestyNotice = "Run a second device check later to compare changes in visible apps, sensitive permissions, special access, and findings."
            )
        }

        if (current.completeness == InventoryCompleteness.UNAVAILABLE ||
            previous.completeness == InventoryCompleteness.UNAVAILABLE
        ) {
            return DeviceAuditComparisonSummary(
                status = DeviceAuditComparisonStatus.NOT_COMPARABLE_UNAVAILABLE,
                previousAuditId = previous.id,
                previousCompletedAtUtcMs = previous.completedAtUtcMs,
                isPartialVisibility = false,
                honestyNotice = "No comparable previous audit available because Android did not return an app inventory during one of the two checks."
            )
        }

        val isPartial = current.completeness == InventoryCompleteness.PARTIAL ||
            previous.completeness == InventoryCompleteness.PARTIAL

        val currentByPkg = current.apps.associateBy { it.packageName }
        val previousByPkg = previous.apps.associateBy { it.packageName }

        val newlyVisible = current.apps
            .filter { it.packageName !in previousByPkg }
            .sortedBy { it.appName.lowercase() }
            .map {
                AppVisibilityDelta(
                    packageName = it.packageName,
                    appName = it.appName,
                    isSystemApp = it.isSystemApp,
                    existsInCurrentAudit = true
                )
            }

        val noLongerVisible = previous.apps
            .filter { it.packageName !in currentByPkg }
            .sortedBy { it.appName.lowercase() }
            .map {
                AppVisibilityDelta(
                    packageName = it.packageName,
                    appName = it.appName,
                    isSystemApp = it.isSystemApp,
                    existsInCurrentAudit = false
                )
            }

        val permissionChanges = mutableListOf<AppPermissionChange>()
        val specialAccessChanges = mutableListOf<SpecialAccessChange>()
        var unobservableTransitions = 0

        for ((pkg, currApp) in currentByPkg) {
            val prevApp = previousByPkg[pkg] ?: continue

            val prevPerms = prevApp.permissions
                .filter { it.isSensitive }
                .associateBy { it.permissionName }
            val currPerms = currApp.permissions
                .filter { it.isSensitive }
                .associateBy { it.permissionName }

            val allPermNames = (prevPerms.keys + currPerms.keys).sorted()
            for (permName in allPermNames) {
                val prevPerm = prevPerms[permName]
                val currPerm = currPerms[permName]
                val prevGranted = prevPerm?.granted
                val currGranted = currPerm?.granted

                if (prevPerm != null && currPerm != null) {
                    if (prevGranted == null || currGranted == null) {
                        if (prevGranted != currGranted) {
                            unobservableTransitions++
                        }
                    } else if (prevGranted != currGranted) {
                        permissionChanges += AppPermissionChange(
                            packageName = pkg,
                            appName = currApp.appName,
                            category = currPerm.category,
                            permissionName = permName,
                            direction = if (currGranted) {
                                PermissionChangeDirection.NEWLY_GRANTED
                            } else {
                                PermissionChangeDirection.NO_LONGER_GRANTED
                            }
                        )
                    }
                } else if (prevPerm == null && currPerm != null) {
                    // Permission newly declared by updated app
                    if (currGranted == true) {
                        permissionChanges += AppPermissionChange(
                            packageName = pkg,
                            appName = currApp.appName,
                            category = currPerm.category,
                            permissionName = permName,
                            direction = PermissionChangeDirection.NEWLY_GRANTED
                        )
                    } else if (currGranted == null) {
                        unobservableTransitions++
                    }
                } else if (prevPerm != null && currPerm == null) {
                    if (prevGranted == true) {
                        permissionChanges += AppPermissionChange(
                            packageName = pkg,
                            appName = currApp.appName,
                            category = prevPerm.category,
                            permissionName = permName,
                            direction = PermissionChangeDirection.NO_LONGER_GRANTED
                        )
                    } else if (prevGranted == null) {
                        unobservableTransitions++
                    }
                }
            }

            val prevSpecial = prevApp.specialAccess.associateBy { it.type }
            val currSpecial = currApp.specialAccess.associateBy { it.type }
            for (type in SpecialAccessType.entries) {
                val prevState = prevSpecial[type]?.state ?: SpecialAccessState.UNOBSERVABLE
                val currState = currSpecial[type]?.state ?: SpecialAccessState.UNOBSERVABLE
                if (prevState == SpecialAccessState.UNOBSERVABLE || currState == SpecialAccessState.UNOBSERVABLE) {
                    if (prevState != currState) {
                        unobservableTransitions++
                    }
                } else if (prevState != currState) {
                    specialAccessChanges += SpecialAccessChange(
                        packageName = pkg,
                        appName = currApp.appName,
                        type = type,
                        previousState = prevState,
                        currentState = currState
                    )
                }
            }
        }

        val prevActionable = previous.findings.filter { it.severity != Severity.INFO }
        val currActionable = current.findings.filter { it.severity != Severity.INFO }

        val prevFindingMap = prevActionable.associateBy { findingKey(it) }
        val currFindingMap = currActionable.associateBy { findingKey(it) }

        val newFindings = currFindingMap
            .filterKeys { it !in prevFindingMap }
            .values
            .sortedBy { it.severity.ordinal }
            .map { it.toDeltaItem() }

        val resolvedFindings = prevFindingMap
            .filterKeys { it !in currFindingMap }
            .values
            .sortedBy { it.severity.ordinal }
            .map { it.toDeltaItem() }

        val honestyNotice = if (isPartial) {
            "At least one check used Android's partial app list. App differences show visibility changes rather than confirmed installs or uninstalls."
        } else {
            null
        }

        return DeviceAuditComparisonSummary(
            status = DeviceAuditComparisonStatus.COMPARABLE,
            previousAuditId = previous.id,
            previousCompletedAtUtcMs = previous.completedAtUtcMs,
            isPartialVisibility = isPartial,
            newlyVisibleApps = newlyVisible,
            noLongerVisibleApps = noLongerVisible,
            permissionChanges = permissionChanges.sortedWith(
                compareBy<AppPermissionChange> { it.direction.ordinal }
                    .thenBy { it.appName.lowercase() }
                    .thenBy { it.permissionName }
            ),
            specialAccessChanges = specialAccessChanges.sortedWith(
                compareBy<SpecialAccessChange> { it.appName.lowercase() }
                    .thenBy { it.type.ordinal }
            ),
            unobservableTransitionsCount = unobservableTransitions,
            newFindings = newFindings,
            resolvedFindings = resolvedFindings,
            honestyNotice = honestyNotice
        )
    }

    private fun findingKey(finding: Finding): String {
        val pkg = finding.params["package_name"].orEmpty()
        return "${finding.code}::$pkg"
    }

    private fun Finding.toDeltaItem(): FindingDeltaItem = FindingDeltaItem(
        code = code,
        title = title,
        severity = severity,
        packageName = params["package_name"]?.takeIf { it.isNotBlank() }
    )
}
