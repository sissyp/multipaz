package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlin.time.Instant

internal data class AgePredicateChallenge(
    val request: AgePredicateRequest,
    val timestamp: Instant
) {
    init {
        require(
            timestamp ==
                Instant.fromEpochSeconds(timestamp.epochSeconds)
        ) {
            "Timestamp must have whole-second precision"
        }

        require(
            request.referenceDate ==
                AgePredicatePolicy.utcDate(timestamp)
        ) {
            "Reference date and timestamp mismatch"
        }
    }
}
