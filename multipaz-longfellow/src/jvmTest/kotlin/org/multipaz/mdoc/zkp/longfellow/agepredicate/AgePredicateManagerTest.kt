package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlin.time.Instant
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Duration.Companion.days
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class AgePredicateManagerTest {

    private fun resource(name: String): ByteArray =
        checkNotNull(
            javaClass.getResourceAsStream(
                "/agepredicate-v9/$name"
            )
        ).use { it.readBytes() }

    private fun text(name: String): String =
        resource(name).decodeToString().trim()

    @Test
    fun completeManagerWorkflow() {

        val fixtureTime = Instant.parse(
            text("now.txt")
        )

        val verifier = AgePredicateManager {
            fixtureTime
        }

        val holder = AgePredicateManager {
            fixtureTime
        }

        val transcript = resource("transcript.bin")

        val verifierSession =
            verifier.startVerification(
                "age_over_18",
                transcript
            )

        val challenge = verifierSession.challenge

        assertEquals(
            18,
            challenge.request.threshold
        )

        val holderSession =
            holder.acceptChallenge(
                challenge,
                transcript
            )

        val proof = holder.generateProof(
            session = holderSession,
            mdoc = resource("mdoc.bin"),
            issuerX = text("pkx.txt"),
            issuerY = text("pky.txt"),
            encodedDob = resource("dob.bin")
        )

        assertTrue(
            verifier.verifyProof(
                session = verifierSession,
                trustedIssuerX = text("pkx.txt"),
                trustedIssuerY = text("pky.txt"),
                proof = proof
            )
        )

        println("MANAGER AGE PROOF VERIFIED")
        println("Proof size: ${proof.size} bytes")

        // Attempt to reuse the consumed verifier session.

        assertFailsWith<IllegalStateException> {
            verifier.verifyProof(
                session = verifierSession,
                trustedIssuerX = text("pkx.txt"),
                trustedIssuerY = text("pky.txt"),
                proof = proof
            )
        }

        println("REPEATED VERIFICATION REJECTED")
    }

    @Test
    fun rejectFutureChallenge() {

        val now =
            Instant.parse("2026-12-09T12:00:00Z")

        val verifier = AgePredicateManager {
            now + 1.days
        }

        val holder = AgePredicateManager {
            now
        }

        val transcript = byteArrayOf(1, 2, 3)

        val session = verifier.startVerification(
            "age_over_18",
            transcript
        )

        assertFailsWith<IllegalArgumentException> {
            holder.acceptChallenge(
                session.challenge,
                transcript
            )
        }

        println("FUTURE CHALLENGE REJECTED")
    }

    @Test
    fun rejectHistoricalChallenge() {

        val now =
            Instant.parse("2026-12-09T12:00:00Z")

        val verifier = AgePredicateManager {
            now - 1.days
        }

        val holder = AgePredicateManager {
            now
        }

        val transcript = byteArrayOf(1, 2, 3)

        val session = verifier.startVerification(
            "age_over_18",
            transcript
        )

        assertFailsWith<IllegalArgumentException> {
            holder.acceptChallenge(
                session.challenge,
                transcript
            )
        }

        println("HISTORICAL CHALLENGE REJECTED")
    }

    @Test
    fun rejectExpiredSession() {

        var now =
            Instant.parse("2026-12-09T12:00:00Z")

        val verifier = AgePredicateManager { now }

        val session = verifier.startVerification(
            "age_over_18",
            byteArrayOf(1, 2, 3)
        )

        now += 121.seconds

        assertFailsWith<IllegalArgumentException> {
            verifier.verifyProof(
                session = session,
                trustedIssuerX = "00",
                trustedIssuerY = "00",
                proof = byteArrayOf(1)
            )
        }

        println("EXPIRED SESSION REJECTED")
    }

    @Test
    fun rejectExcessiveClockSkew() {

        val now =
            Instant.parse("2026-12-09T12:00:00Z")

        val verifier = AgePredicateManager {
            now + 30.seconds
        }

        val holder = AgePredicateManager {
            now
        }

        val transcript = byteArrayOf(1, 2, 3)

        val session = verifier.startVerification(
            "age_over_18",
            transcript
        )

        assertFailsWith<IllegalArgumentException> {
            holder.acceptChallenge(
                session.challenge,
                transcript
            )
        }

        println("EXCESSIVE CLOCK SKEW REJECTED")
    }
}
