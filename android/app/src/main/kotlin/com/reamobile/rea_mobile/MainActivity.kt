package com.reamobile.rea_mobile

import android.app.Activity
import android.content.ContentValues
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import androidx.core.content.FileProvider
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.util.concurrent.Executors

class MainActivity : FlutterActivity() {
    companion object {
        private const val CHANNEL = "com.reamobile.rea/native"
        private const val PICK_FILE_REQUEST = 4041
        private const val PICK_SECONDARY_FILE_REQUEST = 4042
        private const val MAX_COPY_BYTES = 250L * 1024L * 1024L
    }

    private var pendingPickResult: MethodChannel.Result? = null
    private var methodChannel: MethodChannel? = null
    private var initialSharedPayload: Map<String, Any?>? = null
    private val executor = Executors.newCachedThreadPool()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        initialSharedPayload = extractSharedIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val payload = extractSharedIntent(intent)
        if (payload != null) {
            initialSharedPayload = payload
            methodChannel?.invokeMethod("onSharedFile", payload)
        }
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
        methodChannel = channel

        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "pickFile" -> {
                    if (pendingPickResult != null) {
                        result.error("BUSY", "A file picker is already active", null)
                        return@setMethodCallHandler
                    }
                    val secondary = call.argument<Boolean>("secondary") ?: false
                    pendingPickResult = result
                    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "*/*"
                    }
                    try {
                        startActivityForResult(
                            intent,
                            if (secondary) PICK_SECONDARY_FILE_REQUEST else PICK_FILE_REQUEST
                        )
                    } catch (e: Exception) {
                        pendingPickResult = null
                        result.error("PICK_ERROR", e.message, null)
                    }
                }

                "getInitialSharedFile" -> {
                    val payload = initialSharedPayload
                    initialSharedPayload = null
                    result.success(payload)
                }

                "getSelfApkPath" -> {
                    result.success(
                        mapOf(
                            "path" to applicationInfo.sourceDir,
                            "name" to "REA-Mobile-self.apk",
                            "size" to File(applicationInfo.sourceDir).length(),
                            "packageName" to packageName
                        )
                    )
                }

                "getAppInfo" -> {
                    try {
                        val pkgInfo = packageManager.getPackageInfo(packageName, 0)
                        val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            pkgInfo.longVersionCode
                        } else {
                            @Suppress("DEPRECATION")
                            pkgInfo.versionCode.toLong()
                        }
                        result.success(
                            mapOf(
                                "packageName" to packageName,
                                "versionName" to (pkgInfo.versionName ?: "1.0.0"),
                                "versionCode" to versionCode,
                                "sdkInt" to Build.VERSION.SDK_INT,
                                "deviceModel" to "${Build.MANUFACTURER} ${Build.MODEL}",
                                "abi" to (Build.SUPPORTED_ABIS.firstOrNull() ?: "unknown"),
                                "cacheDir" to cacheDir.absolutePath,
                                "filesDir" to filesDir.absolutePath
                            )
                        )
                    } catch (e: Exception) {
                        result.error("INFO_ERROR", e.message, null)
                    }
                }

                "getInstalledApps" -> {
                    executor.execute {
                        try {
                            val pm = packageManager
                            val packages = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(0))
                            } else {
                                @Suppress("DEPRECATION")
                                pm.getInstalledPackages(0)
                            }
                            val items = mutableListOf<Map<String, Any?>>()
                            for (pkg in packages) {
                                val app = pkg.applicationInfo ?: continue
                                val src = app.sourceDir ?: continue
                                val srcFile = File(src)
                                val isSystem = (app.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                                val label = try {
                                    pm.getApplicationLabel(app).toString()
                                } catch (_: Exception) {
                                    pkg.packageName
                                }
                                val versionCode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                                    pkg.longVersionCode
                                } else {
                                    @Suppress("DEPRECATION")
                                    pkg.versionCode.toLong()
                                }
                                val splitCount = app.splitSourceDirs?.size ?: 0
                                items.add(
                                    mapOf(
                                        "name" to label,
                                        "packageName" to pkg.packageName,
                                        "versionName" to (pkg.versionName ?: ""),
                                        "versionCode" to versionCode,
                                        "sourceDir" to src,
                                        "size" to (if (srcFile.exists()) srcFile.length() else 0L),
                                        "minSdk" to (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) app.minSdkVersion else 0),
                                        "targetSdk" to app.targetSdkVersion,
                                        "isSystem" to isSystem,
                                        "lastUpdateTime" to pkg.lastUpdateTime,
                                        "firstInstallTime" to pkg.firstInstallTime,
                                        "splitCount" to splitCount,
                                        "debuggable" to ((app.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0),
                                        "allowBackup" to ((app.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0)
                                    )
                                )
                            }
                            items.sortBy { (it["name"] as? String ?: "").lowercase() }
                            runOnUiThread { result.success(items) }
                        } catch (e: Exception) {
                            runOnUiThread { result.error("APPS_ERROR", e.message, null) }
                        }
                    }
                }

                "getAppIcon" -> {
                    val pkgName = call.argument<String>("packageName")
                    if (pkgName.isNullOrEmpty()) {
                        result.success(null)
                        return@setMethodCallHandler
                    }
                    executor.execute {
                        try {
                            val drawable = packageManager.getApplicationIcon(pkgName)
                            val bytes = drawableToPng(drawable, 96)
                            runOnUiThread { result.success(bytes) }
                        } catch (_: Exception) {
                            runOnUiThread { result.success(null) }
                        }
                    }
                }

                "shareFile" -> {
                    val path = call.argument<String>("path")
                    val mime = call.argument<String>("mimeType") ?: "application/octet-stream"
                    val title = call.argument<String>("title") ?: "Share via REA Mobile"
                    if (path.isNullOrEmpty()) {
                        result.error("ARG_ERROR", "Missing path", null)
                        return@setMethodCallHandler
                    }
                    try {
                        val file = File(path)
                        if (!file.exists()) {
                            result.error("NOT_FOUND", "File does not exist", null)
                            return@setMethodCallHandler
                        }
                        val uri = FileProvider.getUriForFile(
                            this,
                            "$packageName.fileprovider",
                            file
                        )
                        val shareIntent = Intent(Intent.ACTION_SEND).apply {
                            type = mime
                            putExtra(Intent.EXTRA_STREAM, uri)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        startActivity(Intent.createChooser(shareIntent, title))
                        result.success(true)
                    } catch (e: Exception) {
                        result.error("SHARE_ERROR", e.message, null)
                    }
                }

                "saveToDownloads" -> {
                    val srcPath = call.argument<String>("path")
                    val fileName = call.argument<String>("fileName") ?: "rea-export.bin"
                    val mime = call.argument<String>("mimeType") ?: "application/octet-stream"
                    if (srcPath.isNullOrEmpty()) {
                        result.error("ARG_ERROR", "Missing path", null)
                        return@setMethodCallHandler
                    }
                    executor.execute {
                        try {
                            val safeName = sanitizeFileName(fileName)
                            val srcFile = File(srcPath)
                            if (!srcFile.exists()) {
                                runOnUiThread { result.error("NOT_FOUND", "Source file missing", null) }
                                return@execute
                            }
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                                val values = ContentValues().apply {
                                    put(MediaStore.Downloads.DISPLAY_NAME, safeName)
                                    put(MediaStore.Downloads.MIME_TYPE, mime)
                                    put(MediaStore.Downloads.RELATIVE_PATH, "${Environment.DIRECTORY_DOWNLOADS}/REA")
                                }
                                val uri = contentResolver.insert(
                                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                                    values
                                ) ?: throw IllegalStateException("Failed to create Downloads entry")
                                contentResolver.openOutputStream(uri)?.use { out ->
                                    srcFile.inputStream().use { input -> input.copyTo(out) }
                                }
                                runOnUiThread { result.success("Downloads/REA/$safeName") }
                            } else {
                                @Suppress("DEPRECATION")
                                val dir = File(
                                    Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                                    "REA"
                                )
                                dir.mkdirs()
                                val dst = File(dir, safeName)
                                srcFile.copyTo(dst, overwrite = true)
                                runOnUiThread { result.success(dst.absolutePath) }
                            }
                        } catch (e: Exception) {
                            runOnUiThread { result.error("SAVE_ERROR", e.message, null) }
                        }
                    }
                }

                "clearCache" -> {
                    executor.execute {
                        try {
                            val importDir = File(cacheDir, "rea_imports")
                            if (importDir.exists()) importDir.deleteRecursively()
                            val exportDir = File(cacheDir, "rea_exports")
                            if (exportDir.exists()) exportDir.deleteRecursively()
                            runOnUiThread { result.success(true) }
                        } catch (e: Exception) {
                            runOnUiThread { result.error("CACHE_ERROR", e.message, null) }
                        }
                    }
                }

                else -> result.notImplemented()
            }
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == PICK_FILE_REQUEST || requestCode == PICK_SECONDARY_FILE_REQUEST) {
            val callback = pendingPickResult
            pendingPickResult = null
            if (resultCode != Activity.RESULT_OK || data?.data == null) {
                callback?.success(null)
                return
            }
            val uri = data.data!!
            executor.execute {
                try {
                    val info = copyUriToCache(uri)
                    runOnUiThread { callback?.success(info) }
                } catch (e: Exception) {
                    runOnUiThread { callback?.error("COPY_ERROR", e.message, null) }
                }
            }
        }
    }

    private fun extractSharedIntent(intent: Intent?): Map<String, Any?>? {
        if (intent == null) return null
        val uri: Uri? = when (intent.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
            }
            else -> null
        }
        if (uri == null) return null
        return try {
            copyUriToCache(uri)
        } catch (_: Exception) {
            null
        }
    }

    private fun copyUriToCache(uri: Uri): Map<String, Any?> {
        val displayName = resolveDisplayName(uri)
        val safeName = sanitizeFileName(displayName)
        val mime = contentResolver.getType(uri) ?: "application/octet-stream"
        val dir = File(cacheDir, "rea_imports").apply { mkdirs() }
        val target = File(dir, "${System.currentTimeMillis()}_$safeName")

        var totalBytes = 0L
        contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(target).use { output ->
                val buf = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    if (totalBytes + n > MAX_COPY_BYTES) {
                        throw IllegalStateException("File exceeds 250 MB safety limit")
                    }
                    output.write(buf, 0, n)
                    totalBytes += n
                }
            }
        } ?: throw IllegalStateException("Unable to open selected file stream")

        return mapOf(
            "path" to target.absolutePath,
            "name" to displayName,
            "size" to totalBytes,
            "mime" to mime
        )
    }

    private fun resolveDisplayName(uri: Uri): String {
        if (uri.scheme == "content") {
            try {
                contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                    if (c.moveToFirst()) {
                        val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                        if (idx >= 0) {
                            val name = c.getString(idx)
                            if (!name.isNullOrBlank()) return name
                        }
                    }
                }
            } catch (_: Exception) {}
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { "target.bin" } ?: "target.bin"
    }

    private fun sanitizeFileName(name: String): String {
        return name.replace(Regex("[^A-Za-z0-9._-]"), "_").take(120).ifBlank { "artifact.bin" }
    }

    private fun drawableToPng(drawable: Drawable, size: Int): ByteArray {
        val bitmap = if (drawable is BitmapDrawable && drawable.bitmap != null) {
            Bitmap.createScaledBitmap(drawable.bitmap, size, size, true)
        } else {
            val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bmp)
            drawable.setBounds(0, 0, size, size)
            drawable.draw(canvas)
            bmp
        }
        val out = ByteArrayOutputStream()
        bitmap.compress(Bitmap.CompressFormat.PNG, 90, out)
        return out.toByteArray()
    }
}
