package com.example.sentinel.domain.platform

import com.example.sentinel.engine.network.NetworkConnectivitySnapshot

interface ConnectivityInspector {
    fun inspectCurrentNetwork(): NetworkConnectivitySnapshot
}
