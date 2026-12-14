package com.example.sentinel.core.navigation

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.example.sentinel.core.designsystem.LocalAppIconLoader
import com.example.sentinel.core.designsystem.LocalQrCameraPreview
import com.example.sentinel.core.designsystem.LocalSentinelLayout
import com.example.sentinel.core.designsystem.LocalVpnConsentLauncher
import com.example.sentinel.core.designsystem.rememberSentinelLayoutMetrics
import com.example.sentinel.di.SentinelAppContainer
import com.example.sentinel.domain.entity.ActionableAlertTargetKind
import com.example.sentinel.domain.usecase.CaseEvidenceDraftFactory
import com.example.sentinel.engine.cases.CaseEvidenceDraft
import com.example.sentinel.engine.url.UrlScanSource
import com.example.sentinel.feature.cases.AddToCaseDialog
import com.example.sentinel.feature.cases.CaseDetailScreen
import com.example.sentinel.feature.cases.CaseDetailViewModel
import com.example.sentinel.feature.cases.CasesScreen
import com.example.sentinel.feature.cases.CasesViewModel
import com.example.sentinel.feature.dashboard.DashboardScreen
import com.example.sentinel.feature.dashboard.DashboardViewModel
import com.example.sentinel.feature.deviceaudit.AppAuditDetailScreen
import com.example.sentinel.feature.deviceaudit.DeviceAuditScreen
import com.example.sentinel.feature.deviceaudit.DeviceAuditViewModel
import com.example.sentinel.feature.diagnostics.DiagnosticsScreen
import com.example.sentinel.feature.diagnostics.DiagnosticsViewModel
import com.example.sentinel.feature.diagnostics.OperationDetailScreen
import com.example.sentinel.feature.filesleuth.AnalyzeScreen
import com.example.sentinel.feature.filesleuth.FileAnalysisDetailScreen
import com.example.sentinel.feature.filesleuth.FileSleuthViewModel
import com.example.sentinel.feature.filesleuth.FileStringsFullScreen
import com.example.sentinel.feature.netwatch.MonitorScreen
import com.example.sentinel.feature.netwatch.NetWatchScreen
import com.example.sentinel.feature.netwatch.NetWatchViewModel
import com.example.sentinel.feature.phishlens.PhishLensMode
import com.example.sentinel.feature.phishlens.PhishLensScreen
import com.example.sentinel.feature.phishlens.PhishLensViewModel
import com.example.sentinel.feature.phishlens.QrScannerScreen
import com.example.sentinel.feature.settings.SettingsScreen
import com.example.sentinel.feature.settings.SettingsViewModel
import com.example.sentinel.feature.watchlist.FileIntegrityWatchlistScreen
import com.example.sentinel.feature.watchlist.WatchlistViewModel
import com.example.sentinel.platform.camera.CameraXQrPreview
import com.example.sentinel.platform.vpn.AndroidNetWatchVpnController
import android.app.Activity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext

@Composable
fun SentinelAppShell(
    container: SentinelAppContainer,
    initialSharedText: String? = null,
    onConsumeSharedText: () -> Unit = {},
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route

    val pendingVpnConsentCallback = remember { mutableStateOf<((Boolean) -> Unit)?>(null) }
    val vpnConsentActivityLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val granted = result.resultCode == Activity.RESULT_OK
        pendingVpnConsentCallback.value?.invoke(granted)
        pendingVpnConsentCallback.value = null
    }

    val dashboardViewModel: DashboardViewModel = viewModel(factory = container.dashboardViewModelFactory())
    val fileSleuthViewModel: FileSleuthViewModel = viewModel(factory = container.fileSleuthViewModelFactory())
    val deviceAuditViewModel: DeviceAuditViewModel = viewModel(factory = container.deviceAuditViewModelFactory())
    val phishLensViewModel: PhishLensViewModel = viewModel(factory = container.phishLensViewModelFactory())
    val netWatchViewModel: NetWatchViewModel = viewModel(factory = container.netWatchViewModelFactory())
    val casesViewModel: CasesViewModel = viewModel(factory = container.casesViewModelFactory())
    val caseDetailViewModel: CaseDetailViewModel = viewModel(factory = container.caseDetailViewModelFactory())
    val settingsViewModel: SettingsViewModel = viewModel(factory = container.settingsViewModelFactory())
    val diagnosticsViewModel: DiagnosticsViewModel = viewModel(factory = container.diagnosticsViewModelFactory())
    val watchlistViewModel: WatchlistViewModel = viewModel(factory = container.watchlistViewModelFactory())

    val casesUiState by casesViewModel.uiState.collectAsStateWithLifecycle()
    val pendingAddToCaseDraft = remember { mutableStateOf<CaseEvidenceDraft?>(null) }

    pendingAddToCaseDraft.value?.let { draft ->
        AddToCaseDialog(
            existingCases = casesUiState.cases,
            draft = draft,
            onAttachToExisting = { targetCaseId ->
                pendingAddToCaseDraft.value = null
                casesViewModel.attachItemToCase(targetCaseId, draft) { attachedCaseId ->
                    navController.navigate(SentinelRoutes.caseDetail(attachedCaseId))
                }
            },
            onCreateNewCase = { title, severity, summary ->
                pendingAddToCaseDraft.value = null
                casesViewModel.createCase(title, severity, summary, draft) { createdCaseId ->
                    navController.navigate(SentinelRoutes.caseDetail(createdCaseId))
                }
            },
            onDismiss = { pendingAddToCaseDraft.value = null }
        )
    }

    LaunchedEffect(initialSharedText) {
        val shared = initialSharedText?.trim()
        if (!shared.isNullOrBlank()) {
            phishLensViewModel.prefillLink(shared, UrlScanSource.SHARE_INTENT)
            onConsumeSharedText()
            navController.navigate(SentinelRoutes.PHISH_LENS) {
                launchSingleTop = true
            }
        }
    }

    val isTopLevelRoute = SentinelTopDestination.entries.any { it.route == currentRoute }

    fun navigateTopLevel(dest: SentinelTopDestination) {
        navController.navigate(dest.route) {
            popUpTo(navController.graph.findStartDestination().id) {
                saveState = true
            }
            launchSingleTop = true
            restoreState = true
        }
    }

    val navBarItemColors = NavigationBarItemDefaults.colors(
        selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
        selectedTextColor = MaterialTheme.colorScheme.primary,
        indicatorColor = MaterialTheme.colorScheme.primaryContainer,
        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
    )

    val navRailItemColors = NavigationRailItemDefaults.colors(
        selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
        selectedTextColor = MaterialTheme.colorScheme.primary,
        indicatorColor = MaterialTheme.colorScheme.primaryContainer,
        unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
        unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant
    )

    BoxWithConstraints(modifier = modifier.fillMaxSize()) {
        val layoutMetrics = rememberSentinelLayoutMetrics(maxWidth = maxWidth, maxHeight = maxHeight)
        val useRail = layoutMetrics.useNavigationRail

        CompositionLocalProvider(
            LocalSentinelLayout provides layoutMetrics,
            LocalAppIconLoader provides container.appIconLoader::loadIcon,
            LocalVpnConsentLauncher provides { onResult ->
                val consentIntent = AndroidNetWatchVpnController.prepareConsentIntent(context)
                if (consentIntent == null) {
                    onResult(true)
                } else {
                    pendingVpnConsentCallback.value = onResult
                    vpnConsentActivityLauncher.launch(consentIntent)
                }
            },
            LocalQrCameraPreview provides { torchEnabled, onQrDetected, onTorchAvail, onError, mod ->
                CameraXQrPreview(
                    torchEnabled = torchEnabled,
                    onQrCodeDetected = onQrDetected,
                    onTorchAvailableChanged = onTorchAvail,
                    onCameraError = onError,
                    modifier = mod
                )
            }
        ) {
            // Single-owner inset architecture:
            // - Outer shell Scaffold does NOT apply top status-bar insets (WindowInsets(0)), preventing
            //   double status-bar padding when child destinations render their own Material 3 TopAppBar.
            // - Outer shell owns only NavigationBar/NavigationRail insets and consumes innerPadding once.
            // - Top-level destinations apply statusBars padding exactly once; sub-screens let their own
            //   TopAppBar + Scaffold own statusBars and navigationBars/IME insets exactly once.
            Scaffold(
                containerColor = MaterialTheme.colorScheme.background,
                contentWindowInsets = WindowInsets(0, 0, 0, 0),
                bottomBar = {
                    if (!useRail && isTopLevelRoute) {
                        val navLabelStyle = if (layoutMetrics.isCompactSmall) {
                            MaterialTheme.typography.labelSmall
                        } else {
                            MaterialTheme.typography.labelMedium
                        }
                        NavigationBar(
                            containerColor = MaterialTheme.colorScheme.surfaceContainer,
                            tonalElevation = 0.dp,
                            windowInsets = WindowInsets.navigationBars,
                            modifier = Modifier.testTag("sentinel_nav_bar")
                        ) {
                            SentinelTopDestination.entries.forEach { dest ->
                                val selected = currentRoute == dest.route
                                NavigationBarItem(
                                    selected = selected,
                                    onClick = { navigateTopLevel(dest) },
                                    icon = {
                                        Icon(
                                            imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                            contentDescription = dest.label
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = dest.label,
                                            maxLines = 1,
                                            softWrap = false,
                                            overflow = TextOverflow.Ellipsis,
                                            style = navLabelStyle
                                        )
                                    },
                                    colors = navBarItemColors,
                                    modifier = Modifier.testTag(dest.testTag)
                                )
                            }
                        }
                    }
                }
            ) { innerPadding ->
                Row(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                        .consumeWindowInsets(innerPadding)
                ) {
                    if (useRail && isTopLevelRoute) {
                        NavigationRail(
                            containerColor = MaterialTheme.colorScheme.surfaceContainer,
                            windowInsets = WindowInsets.safeDrawing.only(
                                WindowInsetsSides.Vertical + WindowInsetsSides.Start
                            ),
                            modifier = Modifier
                                .fillMaxHeight()
                                .testTag("sentinel_nav_rail")
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxHeight()
                                    .verticalScroll(rememberScrollState())
                                    .padding(vertical = 8.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                SentinelTopDestination.entries.forEach { dest ->
                                    val selected = currentRoute == dest.route
                                    NavigationRailItem(
                                        selected = selected,
                                        onClick = { navigateTopLevel(dest) },
                                        icon = {
                                            Icon(
                                                imageVector = if (selected) dest.selectedIcon else dest.unselectedIcon,
                                                contentDescription = dest.label
                                            )
                                        },
                                        label = {
                                            Text(
                                                text = dest.label,
                                                maxLines = 1,
                                                softWrap = false,
                                                overflow = TextOverflow.Ellipsis,
                                                style = MaterialTheme.typography.labelMedium
                                            )
                                        },
                                        colors = navRailItemColors,
                                        modifier = Modifier.testTag(dest.testTag)
                                    )
                                }
                            }
                        }
                    }

                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .then(
                                if (isTopLevelRoute) {
                                    Modifier.windowInsetsPadding(WindowInsets.statusBars)
                                } else {
                                    Modifier
                                }
                            ),
                        contentAlignment = Alignment.TopCenter
                    ) {
                        val contentModifier = if (layoutMetrics.maxContentWidth != Dp.Unspecified) {
                            Modifier
                                .widthIn(max = layoutMetrics.maxContentWidth)
                                .fillMaxSize()
                        } else {
                            Modifier.fillMaxSize()
                        }

                        NavHost(
                            navController = navController,
                            startDestination = SentinelTopDestination.HOME.route,
                            modifier = contentModifier
                        ) {
                            composable(SentinelTopDestination.HOME.route) {
                                DashboardScreen(
                                    viewModel = dashboardViewModel,
                                    onOpenAnalyze = { navigateTopLevel(SentinelTopDestination.ANALYZE) },
                                    onOpenProtect = { navigateTopLevel(SentinelTopDestination.MONITOR) },
                                    onOpenDeviceAudit = {
                                        navController.navigate(SentinelRoutes.DEVICE_AUDIT)
                                    },
                                    onOpenLinkCheck = {
                                        phishLensViewModel.setMode(PhishLensMode.LINK)
                                        navController.navigate(SentinelRoutes.PHISH_LENS)
                                    },
                                    onOpenNetwork = {
                                        navController.navigate(SentinelRoutes.NETWATCH)
                                    },
                                    onOpenActivity = {
                                        casesViewModel.clearDateFilter()
                                        navigateTopLevel(SentinelTopDestination.CASES)
                                    },
                                    onOpenActivityForDate = { localDateIso ->
                                        casesViewModel.setDateFilter(localDateIso)
                                        navigateTopLevel(SentinelTopDestination.CASES)
                                    },
                                    onOpenAnalysisDetail = { analysisId ->
                                        navController.navigate(SentinelRoutes.fileDetail(analysisId))
                                    },
                                    onReviewAlert = { alert ->
                                        when (alert.targetKind) {
                                            ActionableAlertTargetKind.FILE_ANALYSIS -> {
                                                val id = alert.targetId
                                                if (!id.isNullOrBlank()) {
                                                    navController.navigate(SentinelRoutes.fileDetail(id))
                                                } else {
                                                    navigateTopLevel(SentinelTopDestination.CASES)
                                                }
                                            }
                                            ActionableAlertTargetKind.DEVICE_AUDIT -> {
                                                navController.navigate(SentinelRoutes.DEVICE_AUDIT)
                                            }
                                            ActionableAlertTargetKind.URL_SCAN -> {
                                                val id = alert.targetId
                                                if (!id.isNullOrBlank()) {
                                                    phishLensViewModel.selectScanById(id)
                                                } else {
                                                    phishLensViewModel.setMode(PhishLensMode.LINK)
                                                }
                                                navController.navigate(SentinelRoutes.PHISH_LENS)
                                            }
                                            ActionableAlertTargetKind.NETWORK_POLICY -> {
                                                navController.navigate(SentinelRoutes.NETWATCH)
                                            }
                                            ActionableAlertTargetKind.ACTIVITY_ALERTS -> {
                                                navigateTopLevel(SentinelTopDestination.CASES)
                                            }
                                        }
                                    }
                                )
                            }

                            composable(SentinelTopDestination.ANALYZE.route) {
                                AnalyzeScreen(
                                    viewModel = fileSleuthViewModel,
                                    onOpenAnalysisDetail = { analysisId ->
                                        navController.navigate(SentinelRoutes.fileDetail(analysisId))
                                    },
                                    onOpenLinkCheck = {
                                        phishLensViewModel.setMode(PhishLensMode.LINK)
                                        navController.navigate(SentinelRoutes.PHISH_LENS)
                                    },
                                    onOpenQrCheck = {
                                        phishLensViewModel.setMode(PhishLensMode.QR)
                                        navController.navigate(SentinelRoutes.PHISH_LENS)
                                    },
                                    onOpenWatchlist = {
                                        navController.navigate(SentinelRoutes.WATCHLIST)
                                    }
                                )
                            }

                            composable(SentinelRoutes.PHISH_LENS) {
                                PhishLensScreen(
                                    viewModel = phishLensViewModel,
                                    onNavigateBack = { navController.popBackStack() },
                                    onOpenQrCamera = {
                                        navController.navigate(SentinelRoutes.QR_SCANNER)
                                    },
                                    onAddToCase = { scan ->
                                        pendingAddToCaseDraft.value = CaseEvidenceDraftFactory.fromUrlScan(scan)
                                    }
                                )
                            }

                            composable(SentinelRoutes.QR_SCANNER) {
                                QrScannerScreen(
                                    onQrDecoded = { payload ->
                                        phishLensViewModel.onQrPayloadScanned(payload, sourceLabel = "camera")
                                        navController.popBackStack()
                                    },
                                    onPickQrImageUri = { uriString ->
                                        phishLensViewModel.decodeQrFromImageUri(uriString)
                                        navController.popBackStack()
                                    },
                                    onNavigateBack = { navController.popBackStack() }
                                )
                            }

                            composable(
                                route = SentinelRoutes.FILE_DETAIL_PATTERN,
                                arguments = listOf(navArgument("analysisId") { type = NavType.StringType })
                            ) { entry ->
                                val analysisId = entry.arguments?.getString("analysisId").orEmpty()
                                FileAnalysisDetailScreen(
                                    analysisId = analysisId,
                                    viewModel = fileSleuthViewModel,
                                    onNavigateBack = { navController.popBackStack() },
                                    onInspectLink = { extractedUrl ->
                                        phishLensViewModel.prefillLink(extractedUrl, UrlScanSource.FILE_IOC)
                                        navController.navigate(SentinelRoutes.PHISH_LENS)
                                    },
                                    onOpenAllStrings = {
                                        navController.navigate(SentinelRoutes.fileStrings(analysisId))
                                    },
                                    onAddToCase = { record ->
                                        pendingAddToCaseDraft.value = CaseEvidenceDraftFactory.fromFileAnalysis(record)
                                    },
                                    onAddToWatchlist = { record ->
                                        watchlistViewModel.addFromAnalysis(record) {
                                            navController.navigate(SentinelRoutes.WATCHLIST)
                                        }
                                    }
                                )
                            }

                            composable(SentinelRoutes.WATCHLIST) {
                                FileIntegrityWatchlistScreen(
                                    viewModel = watchlistViewModel,
                                    onNavigateBack = { navController.popBackStack() },
                                    onOpenAnalysisDetail = { analysisId ->
                                        navController.navigate(SentinelRoutes.fileDetail(analysisId))
                                    }
                                )
                            }

                            composable(
                                route = SentinelRoutes.FILE_STRINGS_PATTERN,
                                arguments = listOf(navArgument("analysisId") { type = NavType.StringType })
                            ) { entry ->
                                val analysisId = entry.arguments?.getString("analysisId").orEmpty()
                                FileStringsFullScreen(
                                    analysisId = analysisId,
                                    viewModel = fileSleuthViewModel,
                                    onNavigateBack = { navController.popBackStack() }
                                )
                            }

                            composable(SentinelTopDestination.MONITOR.route) {
                                val dashboardState by dashboardViewModel.uiState.collectAsStateWithLifecycle()
                                MonitorScreen(
                                    capabilities = dashboardState.summary?.capabilities.orEmpty(),
                                    latestDeviceAudit = dashboardState.summary?.latestDeviceAudit,
                                    onOpenDeviceAudit = {
                                        navController.navigate(SentinelRoutes.DEVICE_AUDIT)
                                    },
                                    onOpenNetwork = {
                                        navController.navigate(SentinelRoutes.NETWATCH)
                                    }
                                )
                            }

                            composable(SentinelRoutes.NETWATCH) {
                                NetWatchScreen(
                                    viewModel = netWatchViewModel,
                                    onNavigateBack = { navController.popBackStack() },
                                    onAddToCase = { obs ->
                                        pendingAddToCaseDraft.value = CaseEvidenceDraftFactory.fromDnsObservation(obs)
                                    }
                                )
                            }

                            composable(SentinelRoutes.DEVICE_AUDIT) {
                                DeviceAuditScreen(
                                    viewModel = deviceAuditViewModel,
                                    onOpenAppDetail = { auditId, packageName ->
                                        navController.navigate(SentinelRoutes.deviceAppDetail(auditId, packageName))
                                    },
                                    onNavigateBack = { navController.popBackStack() },
                                    onAddToCase = { audit ->
                                        pendingAddToCaseDraft.value = CaseEvidenceDraftFactory.fromDeviceAudit(audit)
                                    }
                                )
                            }

                            composable(
                                route = SentinelRoutes.DEVICE_APP_DETAIL_PATTERN,
                                arguments = listOf(
                                    navArgument("auditId") { type = NavType.StringType },
                                    navArgument("packageName") { type = NavType.StringType }
                                )
                            ) { entry ->
                                val auditId = entry.arguments?.getString("auditId").orEmpty()
                                val packageName = android.net.Uri.decode(
                                    entry.arguments?.getString("packageName").orEmpty()
                                )
                                AppAuditDetailScreen(
                                    auditId = auditId,
                                    packageName = packageName,
                                    viewModel = deviceAuditViewModel,
                                    onNavigateBack = { navController.popBackStack() }
                                )
                            }

                            composable(SentinelTopDestination.CASES.route) {
                                CasesScreen(
                                    viewModel = casesViewModel,
                                    onOpenAnalysisDetail = { analysisId ->
                                        navController.navigate(SentinelRoutes.fileDetail(analysisId))
                                    },
                                    onOpenScan = { navigateTopLevel(SentinelTopDestination.ANALYZE) },
                                    onOpenLinkCheck = { scanId ->
                                        if (!scanId.isNullOrBlank()) {
                                            phishLensViewModel.selectScanById(scanId)
                                        } else {
                                            phishLensViewModel.setMode(PhishLensMode.LINK)
                                        }
                                        navController.navigate(SentinelRoutes.PHISH_LENS)
                                    },
                                    onOpenDeviceAudit = {
                                        navController.navigate(SentinelRoutes.DEVICE_AUDIT)
                                    },
                                    onOpenNetwork = {
                                        navController.navigate(SentinelRoutes.NETWATCH)
                                    },
                                    onOpenCaseDetail = { caseId ->
                                        navController.navigate(SentinelRoutes.caseDetail(caseId))
                                    }
                                )
                            }

                            composable(
                                route = SentinelRoutes.CASE_DETAIL_PATTERN,
                                arguments = listOf(navArgument("caseId") { type = NavType.StringType })
                            ) { entry ->
                                val caseId = entry.arguments?.getString("caseId").orEmpty()
                                CaseDetailScreen(
                                    caseId = caseId,
                                    viewModel = caseDetailViewModel,
                                    onNavigateBack = { navController.popBackStack() },
                                    onOpenFileAnalysis = { analysisId ->
                                        navController.navigate(SentinelRoutes.fileDetail(analysisId))
                                    },
                                    onOpenUrlScan = { scanId ->
                                        phishLensViewModel.selectScanById(scanId)
                                        navController.navigate(SentinelRoutes.PHISH_LENS)
                                    },
                                    onOpenDeviceAudit = {
                                        navController.navigate(SentinelRoutes.DEVICE_AUDIT)
                                    },
                                    onOpenNetwork = {
                                        navController.navigate(SentinelRoutes.NETWATCH)
                                    }
                                )
                            }

                            composable(SentinelTopDestination.SETTINGS.route) {
                                SettingsScreen(
                                    viewModel = settingsViewModel,
                                    onOpenDiagnostics = {
                                        navController.navigate(SentinelRoutes.DIAGNOSTICS)
                                    }
                                )
                            }

                            composable(SentinelRoutes.DIAGNOSTICS) {
                                DiagnosticsScreen(
                                    viewModel = diagnosticsViewModel,
                                    onOpenOperationDetail = { opId ->
                                        navController.navigate(SentinelRoutes.operationDetail(opId))
                                    },
                                    onNavigateBack = { navController.popBackStack() }
                                )
                            }

                            composable(
                                route = SentinelRoutes.OPERATION_DETAIL_PATTERN,
                                arguments = listOf(navArgument("operationId") { type = NavType.StringType })
                            ) { entry ->
                                val opId = entry.arguments?.getString("operationId").orEmpty()
                                OperationDetailScreen(
                                    operationId = opId,
                                    viewModel = diagnosticsViewModel,
                                    onNavigateBack = { navController.popBackStack() }
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
