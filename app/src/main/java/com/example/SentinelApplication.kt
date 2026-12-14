package com.example

import android.app.Application
import com.example.sentinel.di.SentinelAppContainer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class SentinelApplication : Application() {
    lateinit var container: SentinelAppContainer
        private set

    private lateinit var appScope: CoroutineScope

    override fun onCreate() {
        super.onCreate()
        container = SentinelAppContainer(this)
        appScope = CoroutineScope(SupervisorJob() + container.dispatchers.io)
        appScope.launch {
            runCatching {
                container.diagnosticsRepository.recoverInterruptedOperations()
            }
            runCatching {
                container.batchScanRepository.recoverInterruptedBatches()
            }
            runCatching {
                container.sampleQuarantineStore.cleanupOrphanStagingFiles()
            }
        }
    }
}
