package com.example.sentinel.engine.device

/**
 * Pure Kotlin Android permission classifier.
 * Classifies standard Android permissions into understandable consumer categories while
 * preserving the distinction between requested and observable granted permissions.
 */
object PermissionClassifier {

    private val exactMap: Map<String, PermissionCategory> = mapOf(
        // Camera
        "android.permission.CAMERA" to PermissionCategory.CAMERA,
        // Microphone
        "android.permission.RECORD_AUDIO" to PermissionCategory.MICROPHONE,
        // Location
        "android.permission.ACCESS_FINE_LOCATION" to PermissionCategory.LOCATION,
        "android.permission.ACCESS_COARSE_LOCATION" to PermissionCategory.LOCATION,
        // Background location
        "android.permission.ACCESS_BACKGROUND_LOCATION" to PermissionCategory.BACKGROUND_LOCATION,
        // Contacts
        "android.permission.READ_CONTACTS" to PermissionCategory.CONTACTS,
        "android.permission.WRITE_CONTACTS" to PermissionCategory.CONTACTS,
        "android.permission.GET_ACCOUNTS" to PermissionCategory.CONTACTS,
        // SMS
        "android.permission.READ_SMS" to PermissionCategory.SMS,
        "android.permission.RECEIVE_SMS" to PermissionCategory.SMS,
        "android.permission.SEND_SMS" to PermissionCategory.SMS,
        "android.permission.RECEIVE_MMS" to PermissionCategory.SMS,
        "android.permission.RECEIVE_WAP_PUSH" to PermissionCategory.SMS,
        // Phone
        "android.permission.READ_PHONE_STATE" to PermissionCategory.PHONE,
        "android.permission.READ_PHONE_NUMBERS" to PermissionCategory.PHONE,
        "android.permission.CALL_PHONE" to PermissionCategory.PHONE,
        "android.permission.READ_CALL_LOG" to PermissionCategory.PHONE,
        "android.permission.WRITE_CALL_LOG" to PermissionCategory.PHONE,
        "android.permission.ANSWER_PHONE_CALLS" to PermissionCategory.PHONE,
        "android.permission.PROCESS_OUTGOING_CALLS" to PermissionCategory.PHONE,
        // Storage & media
        "android.permission.READ_EXTERNAL_STORAGE" to PermissionCategory.STORAGE,
        "android.permission.WRITE_EXTERNAL_STORAGE" to PermissionCategory.STORAGE,
        "android.permission.MANAGE_EXTERNAL_STORAGE" to PermissionCategory.STORAGE,
        "android.permission.READ_MEDIA_IMAGES" to PermissionCategory.STORAGE,
        "android.permission.READ_MEDIA_VIDEO" to PermissionCategory.STORAGE,
        "android.permission.READ_MEDIA_AUDIO" to PermissionCategory.STORAGE,
        "android.permission.READ_MEDIA_VISUAL_USER_SELECTED" to PermissionCategory.STORAGE,
        // Notifications
        "android.permission.POST_NOTIFICATIONS" to PermissionCategory.NOTIFICATIONS,
        // Special access declarations
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to PermissionCategory.ACCESSIBILITY,
        "android.permission.BIND_DEVICE_ADMIN" to PermissionCategory.DEVICE_ADMIN,
        "android.permission.SYSTEM_ALERT_WINDOW" to PermissionCategory.OVERLAY,
        "android.permission.PACKAGE_USAGE_STATS" to PermissionCategory.USAGE_ACCESS,
        "android.permission.REQUEST_INSTALL_PACKAGES" to PermissionCategory.INSTALL_UNKNOWN_APPS
    )

    fun classify(permissionName: String): PermissionCategory {
        return exactMap[permissionName] ?: PermissionCategory.OTHER
    }

    fun toSnapshot(permissionName: String, granted: Boolean?): AppPermissionSnapshot {
        val category = classify(permissionName)
        return AppPermissionSnapshot(
            permissionName = permissionName,
            category = category,
            requested = true,
            granted = granted,
            isSensitive = category.isSensitive
        )
    }
}
