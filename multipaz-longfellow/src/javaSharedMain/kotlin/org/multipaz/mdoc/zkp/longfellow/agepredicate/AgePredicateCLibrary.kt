package org.multipaz.mdoc.zkp.longfellow.agepredicate

import com.sun.jna.Library
import com.sun.jna.Native
import com.sun.jna.NativeLong
import com.sun.jna.Pointer
import com.sun.jna.ptr.NativeLongByReference
import com.sun.jna.ptr.PointerByReference

internal interface AgePredicateCLibrary : Library {

    fun run_mdoc_prover_age(
        mdoc: ByteArray,
        mdoc_len: NativeLong,
        pkx: String,
        pky: String,
        transcript: ByteArray,
        transcript_len: NativeLong,
        dob: ByteArray,
        dob_len: NativeLong,
        now: String,
        threshold: Int,
        reference_date: String,
        proof_out: PointerByReference,
        proof_len_out: NativeLongByReference
    ): Int

    fun run_mdoc_verifier_age(
        pkx: String,
        pky: String,
        transcript: ByteArray,
        transcript_len: NativeLong,
        now: String,
        threshold: Int,
        reference_date: String,
        proof: ByteArray,
        proof_len: NativeLong
    ): Int

    fun free_age_proof(proof: Pointer?)

    companion object {
        val instance: AgePredicateCLibrary by lazy {
            AgePredicateNativePlatform.requireSupported()

            val library =
                if (com.sun.jna.Platform.isAndroid()) {
                    "zkp_age"
                } else {
                    System.getenv("MULTIPAZ_AGE_NATIVE_LIBRARY")
                        ?: "zkp_age"
                }

            Native.load(
                library,
                AgePredicateCLibrary::class.java
            )
        }
    }
}
