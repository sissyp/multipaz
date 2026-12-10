package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import kotlin.time.Instant
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

internal object AgePredicatePolicy {

    const val MDL_DOC_TYPE = "org.iso.18013.5.1.mDL"
    const val MDL_NAMESPACE = "org.iso.18013.5.1"
    const val PRIVATE_ATTRIBUTE = "birth_date"

    val defaultSessionLifetime = 120.seconds

    private val agePattern =
        Regex("age_over_([0-9]{1,3})")

    fun parseThreshold(elementName: String): Int? {
        val match =
            agePattern.matchEntire(elementName)
                ?: return null

        val threshold = match.groupValues[1].toInt()

        require(threshold in 1..120) {
            "Unsupported age threshold: $threshold"
        }

        return threshold
    }

    fun utcDate(instant: Instant): LocalDate =
        instant.toLocalDateTime(TimeZone.UTC).date

    // Called by the verifier using its own clock.
    fun createRequest(
        elementName: String,
        localNow: Instant
    ): AgePredicateRequest {

        val threshold = requireNotNull(
            parseThreshold(elementName)
        ) {
            "Not a supported age predicate"
        }

        return AgePredicateRequest(
            threshold = threshold,
            referenceDate = utcDate(localNow)
        )
    }

    // Called independently by holder and verifier.
    fun requireAcceptableReferenceDate(
        request: AgePredicateRequest,
        localNow: Instant
    ) {
        require(
            request.referenceDate == utcDate(localNow)
        ) {
            "Reference date does not match today's UTC date"
        }
    }

    // Both timestamps must originate from the
    // application's own trusted clock.
    fun requireFreshSession(
        request: AgePredicateRequest,
        localSessionStart: Instant,
        localNow: Instant,
        maxLifetime: Duration = defaultSessionLifetime
    ) {
        require(maxLifetime.isFinite())
        require(maxLifetime > Duration.ZERO)

        requireAcceptableReferenceDate(
            request,
            localSessionStart
        )

        val elapsed = localNow - localSessionStart

        require(elapsed >= Duration.ZERO) {
            "Clock moved backwards"
        }

        require(elapsed <= maxLifetime) {
            "Age predicate session expired"
        }
    }
}
