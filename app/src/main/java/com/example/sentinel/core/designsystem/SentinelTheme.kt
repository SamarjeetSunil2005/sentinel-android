package com.example.sentinel.core.designsystem

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.example.R
import com.example.sentinel.engine.model.ThemePreference

// Calm, Modern Material 3 Consumer Security Palette — Light Theme
private val LightBg = Color(0xFFF7F9FC)
private val LightSurface = Color(0xFFF7F9FC)
private val LightSurfaceDim = Color(0xFFD8DCE3)
private val LightSurfaceBright = Color(0xFFFFFFFF)
private val LightSurfaceContainerLowest = Color(0xFFFFFFFF)
private val LightSurfaceContainerLow = Color(0xFFF1F4F9)
private val LightSurfaceContainer = Color(0xFFEBEEF5)
private val LightSurfaceContainerHigh = Color(0xFFE5E9F0)
private val LightSurfaceContainerHighest = Color(0xFFDFE4EC)
private val LightSurfaceVariant = Color(0xFFE1E6F0)
private val LightOutline = Color(0xFF727C8E)
private val LightOutlineVariant = Color(0xFFC4CCD9)
private val LightPrimary = Color(0xFF2352C8) // Calm indigo-blue
private val LightOnPrimary = Color(0xFFFFFFFF)
private val LightPrimaryContainer = Color(0xFFDCE5FF)
private val LightOnPrimaryContainer = Color(0xFF0A246A)
private val LightSecondary = Color(0xFF0E746B) // Restrained teal
private val LightOnSecondary = Color(0xFFFFFFFF)
private val LightSecondaryContainer = Color(0xFFC8F1EB)
private val LightOnSecondaryContainer = Color(0xFF033B36)
private val LightTertiary = Color(0xFF9A5006) // Warm amber
private val LightOnTertiary = Color(0xFFFFFFFF)
private val LightTertiaryContainer = Color(0xFFFFE5C2)
private val LightOnTertiaryContainer = Color(0xFF4B2400)
private val LightError = Color(0xFFBA1A1A)
private val LightOnError = Color(0xFFFFFFFF)
private val LightErrorContainer = Color(0xFFFFDAD6)
private val LightOnErrorContainer = Color(0xFF690005)
private val LightOnSurface = Color(0xFF151B26)
private val LightOnSurfaceVariant = Color(0xFF465164)
private val LightInverseSurface = Color(0xFF2A313D)
private val LightInverseOnSurface = Color(0xFFF0F3F8)
private val LightInversePrimary = Color(0xFFB3C7FF)

// Calm, Comfortable Material 3 Consumer Security Palette — Dark Theme
private val DarkBg = Color(0xFF101319)
private val DarkSurface = Color(0xFF101319)
private val DarkSurfaceDim = Color(0xFF101319)
private val DarkSurfaceBright = Color(0xFF353B46)
private val DarkSurfaceContainerLowest = Color(0xFF0B0E14)
private val DarkSurfaceContainerLow = Color(0xFF171C24)
private val DarkSurfaceContainer = Color(0xFF1C222B)
private val DarkSurfaceContainerHigh = Color(0xFF262D38)
private val DarkSurfaceContainerHighest = Color(0xFF313845)
private val DarkSurfaceVariant = Color(0xFF28303D)
private val DarkOutline = Color(0xFF8C96A9)
private val DarkOutlineVariant = Color(0xFF3B4454)
private val DarkPrimary = Color(0xFF90B3FF) // Soft calm blue
private val DarkOnPrimary = Color(0xFF09225C)
private val DarkPrimaryContainer = Color(0xFF1A3778)
private val DarkOnPrimaryContainer = Color(0xFFDCE5FF)
private val DarkSecondary = Color(0xFF5DD4C5) // Restrained teal
private val DarkOnSecondary = Color(0xFF003732)
private val DarkSecondaryContainer = Color(0xFF0E4F48)
private val DarkOnSecondaryContainer = Color(0xFFC8F1EB)
private val DarkTertiary = Color(0xFFF6BD6B) // Soft amber
private val DarkOnTertiary = Color(0xFF472500)
private val DarkTertiaryContainer = Color(0xFF643804)
private val DarkOnTertiaryContainer = Color(0xFFFFE5C2)
private val DarkError = Color(0xFFFFB4AB)
private val DarkOnError = Color(0xFF690005)
private val DarkErrorContainer = Color(0xFF7D1D1D)
private val DarkOnErrorContainer = Color(0xFFFFDAD6)
private val DarkOnSurface = Color(0xFFE6EBF3)
private val DarkOnSurfaceVariant = Color(0xFFA7B2C4)
private val DarkInverseSurface = Color(0xFFE6EBF3)
private val DarkInverseOnSurface = Color(0xFF1E242E)
private val DarkInversePrimary = Color(0xFF2352C8)

/**
 * Centrally defined, contrast-tested Material 3 semantic color extensions
 * for positive/verified, informational, attention/warning, serious risk, and neutral states.
 */
@Immutable
data class SentinelSemanticColors(
    val positiveBg: Color,
    val positiveFg: Color,
    val infoBg: Color,
    val infoFg: Color,
    val warningBg: Color,
    val warningFg: Color,
    val criticalBg: Color,
    val criticalFg: Color,
    val mutedBg: Color,
    val mutedFg: Color,
    val subtleSurface: Color
)

private val LightSemanticColors = SentinelSemanticColors(
    positiveBg = Color(0xFFDFF4F0),
    positiveFg = Color(0xFF0A635B),
    infoBg = Color(0xFFE6EEFF),
    infoFg = Color(0xFF1E48B3),
    warningBg = Color(0xFFFFF1D6),
    warningFg = Color(0xFF8C4704),
    criticalBg = Color(0xFFFCE8E8),
    criticalFg = Color(0xFFA61B1B),
    mutedBg = Color(0xFFE9EDF4),
    mutedFg = Color(0xFF465164),
    subtleSurface = Color(0xFFF1F4F9)
)

private val DarkSemanticColors = SentinelSemanticColors(
    positiveBg = Color(0xFF123632),
    positiveFg = Color(0xFF7CE0D2),
    infoBg = Color(0xFF1A2D54),
    infoFg = Color(0xFFA8C4FF),
    warningBg = Color(0xFF3E2B10),
    warningFg = Color(0xFFF7C673),
    criticalBg = Color(0xFF471B1E),
    criticalFg = Color(0xFFFFA3A3),
    mutedBg = Color(0xFF232A36),
    mutedFg = Color(0xFFA7B2C4),
    subtleSurface = Color(0xFF171C24)
)

val LocalSentinelColors = staticCompositionLocalOf { LightSemanticColors }

val InterFontFamily = FontFamily(
    Font(R.font.inter, FontWeight.Normal),
    Font(R.font.inter, FontWeight.Medium),
    Font(R.font.inter, FontWeight.SemiBold),
    Font(R.font.inter, FontWeight.Bold)
)

val SpaceGroteskFontFamily = FontFamily(
    Font(R.font.space_grotesk, FontWeight.Medium),
    Font(R.font.space_grotesk, FontWeight.SemiBold),
    Font(R.font.space_grotesk, FontWeight.Bold)
)

/**
 * Reserved exclusively for genuine byte/hex data, cryptographic digests, and diagnostic IDs.
 */
val JetBrainsMonoFontFamily = FontFamily(
    Font(R.font.jetbrains_mono, FontWeight.Normal),
    Font(R.font.jetbrains_mono, FontWeight.Medium)
)

val SentinelTypography = Typography(
    displaySmall = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 32.sp,
        lineHeight = 40.sp,
        letterSpacing = (-0.4).sp
    ),
    headlineLarge = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 28.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.3).sp
    ),
    headlineMedium = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 24.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.25).sp
    ),
    headlineSmall = TextStyle(
        fontFamily = SpaceGroteskFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 28.sp,
        letterSpacing = (-0.15).sp
    ),
    titleLarge = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 19.sp,
        lineHeight = 26.sp
    ),
    titleMedium = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 24.sp,
        letterSpacing = 0.1.sp
    ),
    titleSmall = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.1.sp
    ),
    bodyLarge = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 24.sp,
        letterSpacing = 0.15.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.15.sp
    ),
    bodySmall = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.25.sp
    ),
    labelLarge = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        letterSpacing = 0.1.sp
    ),
    labelMedium = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.3.sp
    ),
    labelSmall = TextStyle(
        fontFamily = InterFontFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 11.sp,
        lineHeight = 16.sp,
        letterSpacing = 0.35.sp
    )
)

val SentinelShapes = Shapes(
    extraSmall = RoundedCornerShape(4.dp),
    small = RoundedCornerShape(8.dp),
    medium = RoundedCornerShape(12.dp),
    large = RoundedCornerShape(16.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

private val SentinelLightColorScheme = lightColorScheme(
    primary = LightPrimary,
    onPrimary = LightOnPrimary,
    primaryContainer = LightPrimaryContainer,
    onPrimaryContainer = LightOnPrimaryContainer,
    secondary = LightSecondary,
    onSecondary = LightOnSecondary,
    secondaryContainer = LightSecondaryContainer,
    onSecondaryContainer = LightOnSecondaryContainer,
    tertiary = LightTertiary,
    onTertiary = LightOnTertiary,
    tertiaryContainer = LightTertiaryContainer,
    onTertiaryContainer = LightOnTertiaryContainer,
    error = LightError,
    onError = LightOnError,
    errorContainer = LightErrorContainer,
    onErrorContainer = LightOnErrorContainer,
    background = LightBg,
    onBackground = LightOnSurface,
    surface = LightSurface,
    onSurface = LightOnSurface,
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = LightOnSurfaceVariant,
    surfaceDim = LightSurfaceDim,
    surfaceBright = LightSurfaceBright,
    surfaceContainerLowest = LightSurfaceContainerLowest,
    surfaceContainerLow = LightSurfaceContainerLow,
    surfaceContainer = LightSurfaceContainer,
    surfaceContainerHigh = LightSurfaceContainerHigh,
    surfaceContainerHighest = LightSurfaceContainerHighest,
    outline = LightOutline,
    outlineVariant = LightOutlineVariant,
    inverseSurface = LightInverseSurface,
    inverseOnSurface = LightInverseOnSurface,
    inversePrimary = LightInversePrimary,
    scrim = Color(0xFF000000)
)

private val SentinelDarkColorScheme = darkColorScheme(
    primary = DarkPrimary,
    onPrimary = DarkOnPrimary,
    primaryContainer = DarkPrimaryContainer,
    onPrimaryContainer = DarkOnPrimaryContainer,
    secondary = DarkSecondary,
    onSecondary = DarkOnSecondary,
    secondaryContainer = DarkSecondaryContainer,
    onSecondaryContainer = DarkOnSecondaryContainer,
    tertiary = DarkTertiary,
    onTertiary = DarkOnTertiary,
    tertiaryContainer = DarkTertiaryContainer,
    onTertiaryContainer = DarkOnTertiaryContainer,
    error = DarkError,
    onError = DarkOnError,
    errorContainer = DarkErrorContainer,
    onErrorContainer = DarkOnErrorContainer,
    background = DarkBg,
    onBackground = DarkOnSurface,
    surface = DarkSurface,
    onSurface = DarkOnSurface,
    surfaceVariant = DarkSurfaceVariant,
    onSurfaceVariant = DarkOnSurfaceVariant,
    surfaceDim = DarkSurfaceDim,
    surfaceBright = DarkSurfaceBright,
    surfaceContainerLowest = DarkSurfaceContainerLowest,
    surfaceContainerLow = DarkSurfaceContainerLow,
    surfaceContainer = DarkSurfaceContainer,
    surfaceContainerHigh = DarkSurfaceContainerHigh,
    surfaceContainerHighest = DarkSurfaceContainerHighest,
    outline = DarkOutline,
    outlineVariant = DarkOutlineVariant,
    inverseSurface = DarkInverseSurface,
    inverseOnSurface = DarkInverseOnSurface,
    inversePrimary = DarkInversePrimary,
    scrim = Color(0xFF000000)
)

@Composable
fun SentinelTheme(
    themePreference: ThemePreference = ThemePreference.SYSTEM,
    dynamicColorEnabled: Boolean = false,
    content: @Composable () -> Unit
) {
    val darkTheme = when (themePreference) {
        ThemePreference.DARK -> true
        ThemePreference.LIGHT -> false
        ThemePreference.SYSTEM -> isSystemInDarkTheme()
    }
    val context = LocalContext.current
    val colorScheme = when {
        dynamicColorEnabled && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        darkTheme -> SentinelDarkColorScheme
        else -> SentinelLightColorScheme
    }
    val semanticColors = if (darkTheme) DarkSemanticColors else LightSemanticColors

    CompositionLocalProvider(LocalSentinelColors provides semanticColors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = SentinelTypography,
            shapes = SentinelShapes,
            content = content
        )
    }
}
