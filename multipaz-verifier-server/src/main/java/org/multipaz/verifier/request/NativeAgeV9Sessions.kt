package org.multipaz.verifier.request

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

import kotlin.time.TimeSource
import kotlin.time.Duration.Companion.seconds

import org.multipaz.cbor.DataItem
import org.multipaz.mdoc.zkp.longfellow.agepredicate.AgePredicateVerifierSession

internal object NativeAgeV9Sessions {

    private val requestPattern =
        Regex("native-age-v9-([1-9][0-9]{0,2})")

    private val lifetime = 120.seconds

    private const val MAX_PENDING_SESSIONS = 256

    private data class Entry(
        val verifier: AgePredicateVerifierSession,
        val createdAt: TimeSource.Monotonic.ValueTimeMark
    )

    private val pending = mutableMapOf<String, Entry>()

    // Serialize concurrent requests belonging to the
    // same Annex A session.
    private val locks = Array(64) { Mutex() }

    suspend fun <T> withSessionLock(
        sessionId: String,
        action: suspend () -> T
    ): T {
        val index =
            (sessionId.hashCode() and Int.MAX_VALUE) %
                locks.size

        return locks[index].withLock {
            action()
        }
    }

    fun thresholdFor(requestId: String): Int? {

        if (!requestId.startsWith("native-age-v9-")) {
            return null
        }

        require(
            System.getenv("MULTIPAZ_ENABLE_NATIVE_AGE_V9") == "1"
        ) {
            "Experimental native V9 requests are disabled"
        }

        val match = requireNotNull(
            requestPattern.matchEntire(requestId)
        ) {
            "Invalid V9 request identifier"
        }

        val threshold = match.groupValues[1].toInt()

        require(threshold in 1..120)

        return threshold
    }

    @Synchronized
    fun create(
        sessionId: String,
        threshold: Int,
        transcript: DataItem
    ): AgePredicateVerifierSession {

        pending.entries.removeAll {
            it.value.createdAt.elapsedNow() > lifetime
        }

        check(sessionId !in pending) {
            "V9 session already exists"
        }

        check(pending.size < MAX_PENDING_SESSIONS) {
            "Too many pending V9 sessions"
        }

        val verifier = AgePredicateVerifierSession.start(
            threshold = threshold,
            sessionTranscript = transcript
        )

        pending[sessionId] = Entry(
            verifier,
            TimeSource.Monotonic.markNow()
        )

        return verifier
    }

    @Synchronized
    fun consume(
        sessionId: String
    ): AgePredicateVerifierSession {

        val entry = checkNotNull(
            pending.remove(sessionId)
        ) {
            "V9 session unavailable or already consumed"
        }

        check(entry.createdAt.elapsedNow() <= lifetime) {
            "V9 session expired"
        }

        return entry.verifier
    }
}
