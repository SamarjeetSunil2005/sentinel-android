package com.example.sentinel.core.designsystem

import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Window-size layout tiers derived strictly from container constraints (`BoxWithConstraints`),
 * ensuring seamless adaptation across small phones, standard phones, landscape phones,
 * foldables, tablets, and large desktop/ChromeOS windows.
 */
enum class SentinelWidthClass {
    /** Very small / narrow phones or split-screen panes (< 360.dp). */
    COMPACT_SMALL,
    /** Standard portrait phones (360.dp .. 599.dp). */
    COMPACT,
    /** Landscape phones, unfolded foldables, small tablets (600.dp .. 839.dp). */
    MEDIUM,
    /** Large tablets, landscape foldables, desktop/ChromeOS (>= 840.dp). */
    EXPANDED
}

@Immutable
data class SentinelLayoutMetrics(
    val widthClass: SentinelWidthClass,
    val availableWidth: Dp,
    val availableHeight: Dp
) {
    val isCompactSmall: Boolean get() = widthClass == SentinelWidthClass.COMPACT_SMALL
    val useNavigationRail: Boolean get() = availableWidth >= 600.dp
    val isShortHeight: Boolean get() = availableHeight < 480.dp
    val useTwoColumnContent: Boolean get() = widthClass == SentinelWidthClass.EXPANDED

    val horizontalPadding: Dp
        get() = when (widthClass) {
            SentinelWidthClass.COMPACT_SMALL -> 12.dp
            SentinelWidthClass.COMPACT -> 20.dp
            SentinelWidthClass.MEDIUM -> 24.dp
            SentinelWidthClass.EXPANDED -> 28.dp
        }

    val verticalPadding: Dp
        get() = when {
            isShortHeight -> 12.dp
            widthClass == SentinelWidthClass.COMPACT_SMALL -> 14.dp
            else -> 20.dp
        }

    val cardPadding: Dp
        get() = when (widthClass) {
            SentinelWidthClass.COMPACT_SMALL -> 14.dp
            SentinelWidthClass.COMPACT, SentinelWidthClass.MEDIUM -> 16.dp
            SentinelWidthClass.EXPANDED -> 18.dp
        }

    val sectionSpacing: Dp
        get() = when (widthClass) {
            SentinelWidthClass.COMPACT_SMALL -> 12.dp
            SentinelWidthClass.COMPACT -> 16.dp
            SentinelWidthClass.MEDIUM -> 18.dp
            SentinelWidthClass.EXPANDED -> 20.dp
        }

    val maxContentWidth: Dp
        get() = when (widthClass) {
            SentinelWidthClass.COMPACT_SMALL, SentinelWidthClass.COMPACT -> Dp.Unspecified
            SentinelWidthClass.MEDIUM -> 760.dp
            SentinelWidthClass.EXPANDED -> 1140.dp
        }

    val screenPadding: PaddingValues
        get() = PaddingValues(horizontal = horizontalPadding, vertical = verticalPadding)
}

fun calculateSentinelLayoutMetrics(
    maxWidth: Dp,
    maxHeight: Dp
): SentinelLayoutMetrics {
    val widthClass = when {
        maxWidth < 360.dp -> SentinelWidthClass.COMPACT_SMALL
        maxWidth < 600.dp -> SentinelWidthClass.COMPACT
        maxWidth < 840.dp -> SentinelWidthClass.MEDIUM
        else -> SentinelWidthClass.EXPANDED
    }
    return SentinelLayoutMetrics(
        widthClass = widthClass,
        availableWidth = maxWidth,
        availableHeight = maxHeight
    )
}

@Composable
fun rememberSentinelLayoutMetrics(
    maxWidth: Dp,
    maxHeight: Dp
): SentinelLayoutMetrics = remember(maxWidth, maxHeight) {
    calculateSentinelLayoutMetrics(maxWidth, maxHeight)
}

val LocalSentinelLayout = staticCompositionLocalOf {
    SentinelLayoutMetrics(
        widthClass = SentinelWidthClass.COMPACT,
        availableWidth = 412.dp,
        availableHeight = 915.dp
    )
}
