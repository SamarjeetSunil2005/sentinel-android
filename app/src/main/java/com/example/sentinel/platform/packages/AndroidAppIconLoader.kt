package com.example.sentinel.platform.packages

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap

/**
 * Safe bounded icon loader for installed applications.
 * Renders PackageManager drawables into small 72px bitmaps cached in memory; never decodes untrusted files.
 */
class AndroidAppIconLoader(
    private val context: Context
) {
    private val cache = LruCache<String, ImageBitmap>(48)

    fun loadIcon(packageName: String): ImageBitmap? {
        cache.get(packageName)?.let { return it }
        return runCatching {
            val drawable = context.packageManager.getApplicationIcon(packageName)
            val sizePx = 72
            val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bitmap)
            drawable.setBounds(0, 0, sizePx, sizePx)
            drawable.draw(canvas)
            bitmap.asImageBitmap().also { cache.put(packageName, it) }
        }.getOrNull()
    }
}
