package com.example.sentinel.core.navigation

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.ui.graphics.vector.ImageVector

enum class SentinelTopDestination(
    val route: String,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
) {
    HOME(
        route = "home",
        label = "Home",
        selectedIcon = Icons.Filled.Home,
        unselectedIcon = Icons.Outlined.Home,
        testTag = "nav_home"
    ),
    ANALYZE(
        route = "analyze",
        label = "Scan",
        selectedIcon = Icons.Filled.Search,
        unselectedIcon = Icons.Outlined.Search,
        testTag = "nav_analyze"
    ),
    MONITOR(
        route = "monitor",
        label = "Protect",
        selectedIcon = Icons.Filled.Shield,
        unselectedIcon = Icons.Outlined.Shield,
        testTag = "nav_monitor"
    ),
    CASES(
        route = "cases",
        label = "Activity",
        selectedIcon = Icons.Filled.History,
        unselectedIcon = Icons.Outlined.History,
        testTag = "nav_cases"
    ),
    SETTINGS(
        route = "settings",
        label = "Settings",
        selectedIcon = Icons.Filled.Settings,
        unselectedIcon = Icons.Outlined.Settings,
        testTag = "nav_settings"
    )
}

object SentinelRoutes {
    const val FILE_DETAIL_PATTERN = "analyze/file/{analysisId}"
    const val FILE_STRINGS_PATTERN = "analyze/file/{analysisId}/strings"
    const val PHISH_LENS = "analyze/links"
    const val QR_SCANNER = "analyze/qr_scanner"
    const val WATCHLIST = "analyze/watchlist"
    const val DEVICE_AUDIT = "protect/device"
    const val DEVICE_APP_DETAIL_PATTERN = "protect/device/app/{auditId}/{packageName}"
    const val NETWATCH = "protect/network"
    const val CASE_DETAIL_PATTERN = "cases/{caseId}"
    const val DIAGNOSTICS = "settings/diagnostics"
    const val OPERATION_DETAIL_PATTERN = "settings/diagnostics/operation/{operationId}"

    fun fileDetail(analysisId: String): String = "analyze/file/$analysisId"
    fun fileStrings(analysisId: String): String = "analyze/file/$analysisId/strings"
    fun caseDetail(caseId: String): String = "cases/$caseId"
    fun deviceAppDetail(auditId: String, packageName: String): String =
        "protect/device/app/$auditId/${android.net.Uri.encode(packageName)}"
    fun operationDetail(operationId: String): String =
        "settings/diagnostics/operation/$operationId"
}
