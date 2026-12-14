package com.example

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.sentinel.core.designsystem.SentinelTheme
import com.example.sentinel.core.navigation.SentinelAppShell
import com.example.sentinel.domain.entity.AppSettings

class MainActivity : ComponentActivity() {
    private val sharedTextState = mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        if (savedInstanceState == null) {
            captureSharedIntent(intent)
        }
        val container = (application as SentinelApplication).container
        setContent {
            val settings by container.settingsRepository.settings.collectAsStateWithLifecycle(
                initialValue = AppSettings()
            )
            SentinelTheme(
                themePreference = settings.themePreference,
                dynamicColorEnabled = settings.dynamicColorEnabled
            ) {
                SentinelAppShell(
                    container = container,
                    initialSharedText = sharedTextState.value,
                    onConsumeSharedText = { sharedTextState.value = null }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        captureSharedIntent(intent)
    }

    private fun captureSharedIntent(intent: Intent?) {
        val mime = intent?.type?.lowercase().orEmpty()
        if (intent?.action == Intent.ACTION_SEND && (mime == "text/plain" || mime.startsWith("text/plain;"))) {
            val shared = intent.getStringExtra(Intent.EXTRA_TEXT)?.trim()?.take(MAX_SHARED_TEXT_LENGTH)
            if (!shared.isNullOrBlank()) {
                sharedTextState.value = shared
            }
        }
    }

    companion object {
        private const val MAX_SHARED_TEXT_LENGTH = 4096
    }
}
