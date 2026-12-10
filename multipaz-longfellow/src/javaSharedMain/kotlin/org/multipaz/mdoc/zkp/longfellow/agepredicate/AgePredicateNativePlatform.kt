package org.multipaz.mdoc.zkp.longfellow.agepredicate

import com.sun.jna.Native
import com.sun.jna.NativeLibrary
import com.sun.jna.NativeLong
import com.sun.jna.Platform

internal object AgePredicateNativePlatform {

    private const val AT_HWCAP = 16L

    private const val HWCAP_AES = 1L shl 3
    private const val HWCAP_PMULL = 1L shl 4
    private const val HWCAP_SHA2 = 1L shl 6

    private val requiredArmFeatures =
        HWCAP_AES or HWCAP_PMULL or HWCAP_SHA2

    fun requireSupported() {

        require(Native.POINTER_SIZE == 8)
        require(Native.LONG_SIZE == 8)

        val arch = System.getProperty("os.arch")
            .orEmpty()
            .lowercase()

        if (Platform.isAndroid()) {

            require(arch in setOf("aarch64", "arm64")) {
                "V9 currently requires Android ARM64"
            }

            val capabilities = NativeLibrary
                .getInstance("c")
                .getFunction("getauxval")
                .invokeLong(
                    arrayOf<Any>(NativeLong(AT_HWCAP))
                )

            require(
                (capabilities and requiredArmFeatures) ==
                    requiredArmFeatures
            ) {
                "V9 requires AES, PMULL and SHA2 CPU features"
            }

        } else {

            require(
                Platform.isLinux() &&
                    arch in setOf("amd64", "x86_64")
            ) {
                "Unsupported V9 desktop platform"
            }
        }
    }
}
