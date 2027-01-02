package com.musedeck.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FileChooserTest {

    @Test
    fun `single type stays the intent type`() {
        val spec = FileChooser.spec(arrayOf("image/*"), false, "muse.ai")
        assertEquals("image/*", spec.type)
        assertEquals(emptyList<String>(), spec.mimeTypes)
        // Bulk media attach (2027-01-01): a media accept
        // list always allows picking many at once, even
        // when the page input is single-mode.
        assertEquals(true, spec.multiple)
    }

    @Test
    fun `specific document type stays single`() {
        val spec = FileChooser.spec(
            arrayOf("application/pdf"), false
        )
        assertEquals(false, spec.multiple)
        assertEquals(
            true,
            FileChooser.spec(arrayOf("video/*"), false, "muse.ai").multiple
        )
        assertEquals(
            true,
            FileChooser.spec(arrayOf(""), false, "muse.ai").multiple
        )
        // Native belt is host-gated; specific types single.
        assertEquals(
            false,
            FileChooser.spec(
                arrayOf("image/*"), false, "example.com"
            ).multiple
        )
        assertEquals(
            false,
            FileChooser.spec(
                arrayOf("image/png"), false, "muse.ai"
            ).multiple
        )
        assertEquals(
            false,
            FileChooser.spec(
                arrayOf("application/pdf", ""), false,
                "muse.ai"
            ).multiple
        )
    }

    @Test
    fun `multiple and many types`() {
        val spec = FileChooser.spec(
            arrayOf("image/png", "application/pdf"), true
        )
        assertEquals("*/*", spec.type)
        assertEquals(
            listOf("image/png", "application/pdf"), spec.mimeTypes
        )
        assertEquals(true, spec.multiple)
    }

    @Test
    fun `empty accept is any file`() {
        assertEquals("*/*", FileChooser.spec(null, false).type)
        assertEquals("*/*", FileChooser.spec(emptyArray(), false).type)
    }

    @Test
    fun `extensions map, unknown extension stays wide`() {
        assertEquals(
            listOf("image/png", "image/heic"),
            FileChooser.mimeTypes(arrayOf(".png", ".heic"))
        )
        assertNull(FileChooser.mimeTypes(arrayOf(".xyzunknown")))
    }

    @Test
    fun `junk accept entries dropped`() {
        assertEquals(
            listOf("image/*"),
            FileChooser.mimeTypes(
                arrayOf("image/*", "nonsense", "", "*/png")
            )
        )
    }

    @Test
    fun `media accepts open gallery, rest documents`() {
        fun picker(vararg accept: String) =
            FileChooser.spec(arrayOf(*accept), false, "muse.ai").picker
        assertEquals(
            FileChooser.Picker.GALLERY,
            picker("image/*", "video/*")
        )
        assertEquals(FileChooser.Picker.GALLERY, picker("image/*"))
        assertEquals(FileChooser.Picker.GALLERY, picker("video/*"))
        assertEquals(
            FileChooser.Picker.GALLERY, picker("image/png")
        )
        assertEquals(
            FileChooser.Picker.GALLERY, picker(".heic", ".mp4")
        )
        // Mixed / generic / audio / doc: gallery cannot show
        // those files, DocumentsUI stays.
        assertEquals(
            FileChooser.Picker.DOCUMENTS,
            picker("image/*", "application/pdf")
        )
        assertEquals(
            FileChooser.Picker.DOCUMENTS, picker("audio/*")
        )
        assertEquals(
            FileChooser.Picker.DOCUMENTS, picker("*/*")
        )
        assertEquals(FileChooser.Picker.DOCUMENTS, picker(""))
        assertEquals(
            FileChooser.Picker.DOCUMENTS, picker(".xyzunknown")
        )
        assertEquals(
            FileChooser.Picker.DOCUMENTS,
            FileChooser.spec(null, false).picker
        )
    }

    @Test
    fun `staged name is safe and keeps extension`() {
        assertEquals(
            "photo.jpg",
            FileChooser.stagedName("photo.jpg", "image/jpeg", 0)
        )
        assertEquals(
            "passwd",
            FileChooser.stagedName("../../etc/passwd", null, 0)
        )
        assertEquals(
            "media-2.png",
            FileChooser.stagedName(null, "image/png", 2)
        )
        assertEquals(
            "media-1",
            FileChooser.stagedName("...", null, 1)
        )
        val long = FileChooser.stagedName(
            "a".repeat(200) + ".mp4", "video/mp4", 0
        )
        assertTrue(long.toByteArray(Charsets.UTF_8).size <= 180)
        assertTrue(long.endsWith(".mp4"))
        val cjk = FileChooser.stagedName(
            "画".repeat(200) + ".jpg", "image/jpeg", 0
        )
        assertTrue(cjk.toByteArray(Charsets.UTF_8).size <= 180)
        assertTrue(cjk.endsWith(".jpg"))
    }
}
