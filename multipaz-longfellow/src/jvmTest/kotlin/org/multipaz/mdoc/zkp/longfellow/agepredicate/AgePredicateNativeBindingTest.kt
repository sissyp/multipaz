package org.multipaz.mdoc.zkp.longfellow.agepredicate

import com.sun.jna.NativeLong
import com.sun.jna.ptr.NativeLongByReference
import com.sun.jna.ptr.PointerByReference
import kotlin.test.Test
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertEquals

class AgePredicateNativeBindingTest {

    @Test
    fun loadLibrary() {
        val library = AgePredicateCLibrary.instance

        library.free_age_proof(null)

        println("V9 NATIVE LIBRARY LOADED")
    }

    @Test
    fun rejectInvalidVerifierInput() {
        val result =
            AgePredicateCLibrary.instance
                .run_mdoc_verifier_age(
                    "00",
                    "00",
                    byteArrayOf(1),
                    NativeLong(1),
                    "2026-12-09T12:00:00Z",
                    121,
                    "2026-12-09",
                    byteArrayOf(1),
                    NativeLong(1)
                )

        assertNotEquals(0, result)

        println("INVALID VERIFIER INPUT REJECTED")
    }

    @Test
    fun rejectInvalidProverInput() {

        val proof = PointerByReference()
        val length = NativeLongByReference()

        val dob = byteArrayOf(
            0xd9.toByte(),
            0x03,
            0xec.toByte(),
            0x6a
        ) + "1971-09-01".encodeToByteArray()

        val result =
            AgePredicateCLibrary.instance
                .run_mdoc_prover_age(
                    byteArrayOf(1),
                    NativeLong(1),
                    "00",
                    "00",
                    byteArrayOf(1),
                    NativeLong(1),
                    dob,
                    NativeLong(dob.size.toLong()),
                    "2026-12-09T12:00:00Z",
                    121,
                    "2026-12-09",
                    proof,
                    length
                )

        assertNotEquals(0, result)
        assertNull(proof.value)
        assertEquals(0L, length.value.toLong())

        println("INVALID PROVER INPUT REJECTED")
    }
}
