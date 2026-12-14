package com.example.sentinel.domain.platform

import com.example.sentinel.engine.device.DeviceInspectionInput

/**
 * Platform-independent contract for inspecting installed packages, observable permissions,
 * public special-access state, and device posture indicators.
 */
interface DevicePackageInspector {
    suspend fun inspectDevice(): DeviceInspectionInput
}
