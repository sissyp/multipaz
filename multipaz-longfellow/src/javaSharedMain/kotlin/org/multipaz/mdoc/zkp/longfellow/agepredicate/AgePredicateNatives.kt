package org.multipaz.mdoc.zkp.longfellow.agepredicate

import com.sun.jna.NativeLong
import com.sun.jna.ptr.NativeLongByReference
import com.sun.jna.ptr.PointerByReference

internal object AgePredicateNatives {

    private const val SUCCESS = 0

    private const val MAX_PROOF_SIZE =
        16 * 1024 * 1024

    fun generateProof(
        mdoc: ByteArray,
        pkx: String,
        pky: String,
        transcript: ByteArray,
        encodedDob: ByteArray,
        now: String,
        request: AgePredicateRequest
    ): ByteArray {

        val proofRef = PointerByReference()
        val lengthRef = NativeLongByReference()

        val library = AgePredicateCLibrary.instance

        val result = library.run_mdoc_prover_age(
            mdoc,
            NativeLong(mdoc.size.toLong()),
            pkx,
            pky,
            transcript,
            NativeLong(transcript.size.toLong()),
            encodedDob,
            NativeLong(encodedDob.size.toLong()),
            now,
            request.threshold,
            request.referenceDate.toString(),
            proofRef,
            lengthRef
        )

        val pointer = proofRef.value

        try {
            check(result == SUCCESS) {
                "V9 proof generation failed: $result"
            }

            val length = lengthRef.value.toLong()

            check(length in 1L..MAX_PROOF_SIZE.toLong()) {
                "Invalid native proof length: $length"
            }

            checkNotNull(pointer) {
                "Native prover returned a null pointer"
            }

            return pointer.getByteArray(
                0,
                length.toInt()
            )

        } finally {
            if (pointer != null) {
                library.free_age_proof(pointer)
            }
        }
    }

    fun verifyProof(
        pkx: String,
        pky: String,
        transcript: ByteArray,
        now: String,
        request: AgePredicateRequest,
        proof: ByteArray
    ): Boolean {

        if (proof.isEmpty() ||
            proof.size > MAX_PROOF_SIZE
        ) {
            return false
        }

        val result =
            AgePredicateCLibrary.instance
                .run_mdoc_verifier_age(
                    pkx,
                    pky,
                    transcript,
                    NativeLong(transcript.size.toLong()),
                    now,
                    request.threshold,
                    request.referenceDate.toString(),
                    proof,
                    NativeLong(proof.size.toLong())
                )

        return result == SUCCESS
    }
}
