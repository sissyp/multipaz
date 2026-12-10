package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.datetime.LocalDate
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.test.assertFalse
import kotlin.test.assertFailsWith
import kotlin.time.TimeSource

class AgePredicateEndToEndTest {

    private fun resource(name: String): ByteArray =
        checkNotNull(
            javaClass.getResourceAsStream(
                "/agepredicate-v9/$name"
            )
        ) {
            "Missing test fixture: $name"
        }.use { it.readBytes() }

    private fun text(name: String): String =
        resource(name).decodeToString().trim()

    @Test
    fun nativeAgeProofEndToEnd() {

        val mdoc = resource("mdoc.bin")
        val transcript = resource("transcript.bin")
        val dob = resource("dob.bin")

        val pkx = text("pkx.txt")
        val pky = text("pky.txt")
        val now = text("now.txt")

        val referenceDate =
            LocalDate.parse(now.substring(0, 10))

        val request18 =
            AgePredicateRequest(18, referenceDate)

        val request22 =
            AgePredicateRequest(22, referenceDate)

        fun prove(
            request: AgePredicateRequest,
            encodedDob: ByteArray = dob
        ): ByteArray =
            AgePredicateNatives.generateProof(
                mdoc = mdoc,
                pkx = pkx,
                pky = pky,
                transcript = transcript,
                encodedDob = encodedDob,
                now = now,
                request = request
            )

        fun verify(
            proof: ByteArray,
            request: AgePredicateRequest = request18,
            sessionTranscript: ByteArray = transcript,
            timestamp: String = now,
            issuerX: String = pkx,
            issuerY: String = pky
        ): Boolean =
            AgePredicateNatives.verifyProof(
                pkx = issuerX,
                pky = issuerY,
                transcript = sessionTranscript,
                now = timestamp,
                request = request,
                proof = proof
            )

        // 1. Generate age_over_18.

        println("===== GENERATING AGE_OVER_18 =====")

        val provingStart = TimeSource.Monotonic.markNow()

        val proof18 = prove(request18)

        println("Proof size: ${proof18.size} bytes")
        println("Proving time: ${provingStart.elapsedNow()}")

        assertTrue(proof18.isNotEmpty())

        // 2. Verify without any DOB input.

        val verifyingStart = TimeSource.Monotonic.markNow()

        assertTrue(verify(proof18))

        println("Verification time: ${verifyingStart.elapsedNow()}")
        println("AGE_OVER_18 VERIFIED")
        println("VERIFIER DOB INPUT: NONE")

        // 3. Generate age_over_22 using the same circuit.

        val proof22 = prove(request22)

        assertTrue(verify(proof22, request22))

        println("AGE_OVER_22 VERIFIED")
        println("Proof size: ${proof22.size} bytes")

        // 4. Threshold substitution.

        assertFalse(
            verify(
                proof18,
                AgePredicateRequest(19, referenceDate)
            )
        )

        assertFalse(verify(proof18, request22))
        assertFalse(verify(proof22, request18))

        println("MODIFIED THRESHOLD REJECTED")

        // 5. Reference-date substitution.

        val tomorrow = java.time.LocalDate
            .parse(referenceDate.toString())
            .plusDays(1)
            .toString()

        val modifiedDate =
            AgePredicateRequest(
                18,
                LocalDate.parse(tomorrow)
            )

        assertFalse(
            verify(proof18, modifiedDate)
        )

        println("MODIFIED REFERENCE DATE REJECTED")

        // Change both date and timestamp so that
        // their host-level consistency check passes.

        val modifiedTimestamp =
            tomorrow + now.substring(10)

        assertFalse(
            verify(
                proof = proof18,
                request = modifiedDate,
                timestamp = modifiedTimestamp
            )
        )

        println("CONSISTENT DATE/TIMESTAMP SUBSTITUTION REJECTED")

        // 6. Session transcript substitution.

        val modifiedTranscript = transcript.copyOf()

        modifiedTranscript[modifiedTranscript.lastIndex] =
            (
                modifiedTranscript.last().toInt() xor 1
            ).toByte()

        assertFalse(
            verify(
                proof18,
                sessionTranscript = modifiedTranscript
            )
        )

        println("MODIFIED SESSION TRANSCRIPT REJECTED")

        // 7. Incorrect issuer key.

        val modifiedY =
            pky.dropLast(1) +
                if (pky.last() == '0') "1" else "0"

        assertFalse(
            verify(
                proof18,
                issuerY = modifiedY
            )
        )

        println("MODIFIED ISSUER KEY REJECTED")

        // 8. Ineligible holder.

        assertFailsWith<IllegalStateException> {
            prove(
                AgePredicateRequest(120, referenceDate)
            )
        }

        println("INELIGIBLE AGE PREDICATE REJECTED")

        // 9. Forged DOB.

        val forgedDob = byteArrayOf(
            0xd9.toByte(),
            0x03,
            0xec.toByte(),
            0x6a
        ) + "1900-01-01".encodeToByteArray()

        assertFailsWith<IllegalStateException> {
            prove(request18, forgedDob)
        }

        println("FORGED DOB REJECTED")

        // 10. Truncated proof.

        assertFalse(
            verify(
                proof18.copyOf(proof18.size / 2)
            )
        )

        println("TRUNCATED PROOF REJECTED")

        println("===== ALL V9 END-TO-END CHECKS PASSED =====")
    }
}
