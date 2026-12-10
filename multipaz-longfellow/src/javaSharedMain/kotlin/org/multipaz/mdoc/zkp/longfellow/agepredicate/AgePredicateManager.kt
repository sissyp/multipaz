package org.multipaz.mdoc.zkp.longfellow.agepredicate

import java.util.concurrent.atomic.AtomicBoolean
import kotlin.time.Clock
import kotlin.time.Instant
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource

internal class AgePredicateManager(
    private val clock: () -> Instant = {
        Clock.System.now()
    }
) {

    private val sessionLifetime = 120.seconds
    private val allowedClockSkew = 5.seconds

    internal enum class Role {
        HOLDER,
        VERIFIER
    }

    internal class Session(
        internal val owner: AgePredicateManager,
        internal val role: Role,
        val challenge: AgePredicateChallenge,
        internal val localStart: Instant,
        transcript: ByteArray
    ) {
        private val transcriptBytes = transcript.copyOf()

        private val consumed = AtomicBoolean(false)

        private val monotonicStart =
            TimeSource.Monotonic.markNow()

        internal fun transcript(): ByteArray =
            transcriptBytes.copyOf()

        internal fun consume() {
            check(consumed.compareAndSet(false, true)) {
                "Age predicate session already consumed"
            }
        }

        internal fun elapsed(): Duration =
            monotonicStart.elapsedNow()
    }

    // VERIFIER: establishes the original request using
    // its own clock.

    fun startVerification(
        elementName: String,
        transcript: ByteArray
    ): Session {

        require(transcript.isNotEmpty())

        val now = clock()

        val timestamp =
            Instant.fromEpochSeconds(now.epochSeconds)

        val request =
            AgePredicatePolicy.createRequest(
                elementName,
                now
            )

        require(elementName == request.elementName) {
            "Noncanonical age predicate name"
        }

        val challenge = AgePredicateChallenge(
            request = request,
            timestamp = timestamp
        )

        return Session(
            owner = this,
            role = Role.VERIFIER,
            challenge = challenge,
            localStart = now,
            transcript = transcript
        )
    }

    // HOLDER: independently checks the verifier's
    // challenge using its own clock.

    fun acceptChallenge(
        challenge: AgePredicateChallenge,
        transcript: ByteArray
    ): Session {

        require(transcript.isNotEmpty())

        val now = clock()

        AgePredicatePolicy.requireAcceptableReferenceDate(
            challenge.request,
            now
        )

        requireChallengeTime(challenge, now)

        return Session(
            owner = this,
            role = Role.HOLDER,
            challenge = challenge,
            localStart = now,
            transcript = transcript
        )
    }

    private fun requireChallengeTime(
        challenge: AgePredicateChallenge,
        now: Instant
    ) {
        val age = now - challenge.timestamp

        require(age >= -allowedClockSkew) {
            "Challenge timestamp is in the future"
        }

        require(age <= sessionLifetime) {
            "Challenge timestamp has expired"
        }
    }

    private fun requireFreshSession(
        session: Session
    ) {
        val now = clock()

        AgePredicatePolicy.requireFreshSession(
            request = session.challenge.request,
            localSessionStart = session.localStart,
            localNow = now,
            maxLifetime = sessionLifetime
        )

        require(session.elapsed() <= sessionLifetime) {
            "Monotonic session lifetime exceeded"
        }

        requireChallengeTime(
            session.challenge,
            now
        )
    }

    private fun consumeSession(
        session: Session,
        expectedRole: Role
    ) {
        require(session.owner === this) {
            "Session belongs to another manager"
        }

        require(session.role == expectedRole) {
            "Incorrect session role"
        }

        session.consume()

        requireFreshSession(session)
    }

    // HOLDER: generates a proof using an authenticated
    // private DOB from the credential.

    fun generateProof(
        session: Session,
        mdoc: ByteArray,
        issuerX: String,
        issuerY: String,
        encodedDob: ByteArray
    ): ByteArray {

        consumeSession(session, Role.HOLDER)

        val proof = AgePredicateNatives.generateProof(
            mdoc = mdoc,
            pkx = issuerX,
            pky = issuerY,
            transcript = session.transcript(),
            encodedDob = encodedDob,
            now = session.challenge.timestamp.toString(),
            request = session.challenge.request
        )

        requireFreshSession(session)

        return proof
    }

    // VERIFIER: verifies using its original challenge.
    //
    // The issuer public key MUST originate from
    // independently trusted issuer information.

    fun verifyProof(
        session: Session,
        trustedIssuerX: String,
        trustedIssuerY: String,
        proof: ByteArray
    ): Boolean {

        consumeSession(session, Role.VERIFIER)

        val verified = AgePredicateNatives.verifyProof(
            pkx = trustedIssuerX,
            pky = trustedIssuerY,
            transcript = session.transcript(),
            now = session.challenge.timestamp.toString(),
            request = session.challenge.request,
            proof = proof
        )

        requireFreshSession(session)

        return verified
    }
}
