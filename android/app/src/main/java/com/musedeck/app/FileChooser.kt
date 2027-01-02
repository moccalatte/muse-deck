package com.musedeck.app

import android.annotation.SuppressLint
import android.content.Intent
import android.os.Build
import android.provider.MediaStore

/**
 * Intent builder for the WebView page file chooser.
 *
 * Media-only accepts (image/video) open the gallery: the
 * system Photo Picker on Android 13+ for wildcard accepts,
 * ACTION_PICK against MediaStore otherwise (specific types,
 * older Android). Documents, mixed and generic accepts keep
 * ACTION_OPEN_DOCUMENT (DocumentsUI) so PDFs/zips stay
 * reachable.
 *
 * Photo Picker proxy URIs report an unstable last-modified
 * time and Chromium then refuses the File at upload time
 * (ERR_UPLOAD_FILE_CHANGED). That is why this used to route
 * everything to DocumentsUI -- users read that as "attach
 * opens the file manager, not the gallery". The fix is not
 * to hand the page the proxy URI: MainActivity stages every
 * picked file into the app cache (stable file, real name)
 * before answering the page callback.
 *
 * The spec logic is pure (no Android types) so JVM unit tests
 * can pin it; only [intent] touches the framework.
 */
object FileChooser {

    enum class Picker { GALLERY, DOCUMENTS }

    data class Spec(
        val type: String,
        val mimeTypes: List<String>,
        val multiple: Boolean,
        val picker: Picker = Picker.DOCUMENTS,
        // All resolved accepts, for gallery filtering.
        val accepts: List<String> = emptyList()
    )

    // Extension -> MIME for common attach types. Unknown
    // extensions keep the picker wide (*/*) rather than
    // silently making the file unpickable.
    private val extensionMime = mapOf(
        "png" to "image/png", "jpg" to "image/jpeg",
        "jpeg" to "image/jpeg", "gif" to "image/gif",
        "webp" to "image/webp", "heic" to "image/heic",
        "heif" to "image/heif", "avif" to "image/avif",
        "bmp" to "image/bmp", "svg" to "image/svg+xml",
        "mp4" to "video/mp4", "mov" to "video/quicktime",
        "webm" to "video/webm", "mp3" to "audio/mpeg",
        "wav" to "audio/wav", "ogg" to "audio/ogg",
        "pdf" to "application/pdf", "txt" to "text/plain",
        "md" to "text/markdown", "csv" to "text/csv",
        "json" to "application/json", "zip" to "application/zip",
        "doc" to "application/msword",
        "docx" to "application/vnd.openxmlformats-officedocument" +
            ".wordprocessingml.document",
        "xls" to "application/vnd.ms-excel",
        "xlsx" to "application/vnd.openxmlformats-officedocument" +
            ".spreadsheetml.sheet",
        "ppt" to "application/vnd.ms-powerpoint",
        "pptx" to "application/vnd.openxmlformats-officedocument" +
            ".presentationml.presentation"
    )

    private val mimeShape = Regex(
        "^[a-z0-9!#$&^_.+-]+/([a-z0-9!#$&^_.+-]+|\\*)$"
    )

    /** Sanitised MIME list; null means "any file" (wide). */
    fun mimeTypes(accept: Array<String>?): List<String>? {
        val out = LinkedHashSet<String>()
        for (raw in accept ?: emptyArray()) {
            for (part in raw.split(',')) {
                val item = part.trim().lowercase()
                when {
                    item.isEmpty() -> Unit
                    item == "*/*" || item == "*" -> return null
                    item.startsWith(".") -> {
                        val mime = extensionMime[item.removePrefix(".")]
                            ?: return null
                        out.add(mime)
                    }
                    mimeShape.matches(item) -> out.add(item)
                    else -> Unit
                }
            }
        }
        return out.toList()
    }

    fun spec(
        accept: Array<String>?,
        multiple: Boolean,
        host: String? = null
    ): Spec {
        // Bulk media attach: Muse's composer input is
        // single-mode; the page script arms multiple, and
        // this is the native belt — a media accept list
        // always allows picking many at once. A specific
        // document type stays single-purpose.
        // Host-gated like the page snippet: only muse.ai
        // gets the belt; a single-purpose upload elsewhere
        // (ID check, avatar) stays single.
        val onMuse = host == "muse.ai" ||
            host?.endsWith(".muse.ai") == true
        val parts = (accept ?: emptyArray())
            .flatMap { it.split(',') }
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() }
        val media = onMuse && (parts.isEmpty() || parts.any {
            it == "*/*" || it == "image/*" ||
                it == "video/*" || it == "audio/*" ||
                it in setOf(
                    ".png", ".jpg", ".jpeg", ".gif", ".webp",
                    ".heic", ".mp4", ".mov", ".webm",
                    ".mp3", ".wav"
                )
        })
        @Suppress("NAME_SHADOWING")
        val multiple = multiple || media
        val mimes = mimeTypes(accept)
        // Gallery only when every resolved accept is image
        // or video. Audio, documents, mixed and generic
        // (*/*, empty, unknown extension) stay DocumentsUI:
        // the gallery cannot show those files at all.
        val gallery = !mimes.isNullOrEmpty() && mimes.all {
            it.startsWith("image/") || it.startsWith("video/")
        }
        val picker = if (gallery) Picker.GALLERY
            else Picker.DOCUMENTS
        val accepts = mimes ?: emptyList()
        return when {
            mimes.isNullOrEmpty() ->
                Spec("*/*", emptyList(), multiple, picker, accepts)
            mimes.size == 1 ->
                Spec(mimes[0], emptyList(), multiple, picker, accepts)
            else -> Spec("*/*", mimes, multiple, picker, accepts)
        }
    }

    /** Safe cache file name for a staged pick. */
    fun stagedName(
        displayName: String?,
        mimeType: String?,
        index: Int
    ): String {
        val base = (displayName ?: "")
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .filter {
                it.code >= 32 && it.code != 127 &&
                    it.code !in 0x202A..0x202E &&
                    it.code !in 0x2066..0x2069
            }
            .trim()
            .trimStart('.')
            .trimEnd('.', ' ')
        val cleanMime = mimeType
            ?.substringBefore(';')?.trim()?.lowercase()
        val extFromMime = extensionMime.entries
            .firstOrNull { it.value == cleanMime }?.key
        var name = base.ifEmpty {
            "media-$index" +
                (extFromMime?.let { ".$it" } ?: "")
        }
        // No extension + known mime: append it, or the page
        // sees File.type "" and may reject a valid photo.
        if (!name.contains('.') && extFromMime != null) {
            name = "$name.$extFromMime"
        }
        // Cap by UTF-8 bytes, not chars: 120 CJK chars is
        // 360 bytes and the copy dies on the 255-byte limit.
        if (name.toByteArray(Charsets.UTF_8).size <= 180) {
            return name
        }
        val dot = name.lastIndexOf('.')
        val ext = if (dot > 0 && name.length - dot <= 12) {
            name.substring(dot)
        } else {
            extFromMime?.let { ".$it" } ?: ""
        }
        var stem = name.removeSuffix(ext)
        while (stem.isNotEmpty() &&
            (stem + ext).toByteArray(Charsets.UTF_8).size > 180
        ) {
            stem = stem.dropLast(1)
        }
        return stem + ext
    }

    fun intent(
        accept: Array<String>?,
        multiple: Boolean,
        host: String? = null,
        sdkInt: Int = Build.VERSION.SDK_INT
    ): Intent {
        val spec = spec(accept, multiple, host)
        if (spec.picker == Picker.GALLERY) {
            return galleryIntent(spec, sdkInt)
        }
        return Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            type = spec.type
            if (spec.mimeTypes.isNotEmpty()) {
                putExtra(
                    Intent.EXTRA_MIME_TYPES,
                    spec.mimeTypes.toTypedArray()
                )
            }
            if (spec.multiple) {
                putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            }
        }
    }

    // Photo Picker constants are only touched behind the
    // sdkInt >= 33 guard below.
    @SuppressLint("InlinedApi")
    private fun galleryIntent(spec: Spec, sdkInt: Int): Intent {
        val wildcardsOnly = spec.accepts.all {
            it == "image/*" || it == "video/*"
        }
        val imageOnly = spec.accepts.all {
            it.startsWith("image/")
        }
        val videoOnly = spec.accepts.all {
            it.startsWith("video/")
        }
        if (sdkInt >= 33 && wildcardsOnly) {
            // System Photo Picker: the gallery grid users
            // expect. Mixed image+video = no type filter.
            return Intent(MediaStore.ACTION_PICK_IMAGES).apply {
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                when {
                    imageOnly -> type = "image/*"
                    videoOnly -> type = "video/*"
                }
                if (spec.multiple) {
                    val max = try {
                        MediaStore.getPickImagesMaxLimit()
                    } catch (e: Exception) {
                        100
                    }
                    putExtra(
                        MediaStore.EXTRA_PICK_IMAGES_MAX,
                        max.coerceIn(2, 100)
                    )
                }
            }
        }
        // Older Android, or specific media types the Photo
        // Picker cannot filter exactly: ACTION_PICK against
        // MediaStore opens the device gallery app.
        val collection = when {
            imageOnly -> MediaStore.Images.Media.EXTERNAL_CONTENT_URI
            videoOnly -> MediaStore.Video.Media.EXTERNAL_CONTENT_URI
            else -> MediaStore.Files.getContentUri("external")
        }
        return Intent(Intent.ACTION_PICK, collection).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            type = spec.type
            if (spec.accepts.size > 1 ||
                (spec.accepts.size == 1 &&
                    !wildcardsOnly)
            ) {
                putExtra(
                    Intent.EXTRA_MIME_TYPES,
                    spec.accepts.toTypedArray()
                )
            }
            if (spec.multiple) {
                putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
            }
        }
    }
}
