package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.datetime.LocalDate
import kotlin.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertFailsWith

class AgePredicatePolicyV9Test {

    private val now =
        Instant.parse("2026-12-09T12:00:00Z")

    @Test
    fun validThresholds() {
        for (n in 1..120) {
            assertEquals(
                n,
                AgePredicatePolicy.parseThreshold(
                    "age_over_$n"
                )
            )
        }
    }

    @Test
    fun invalidThresholds() {
        for (n in listOf(0, 121, 255)) {
            assertFailsWith<IllegalArgumentException> {
                AgePredicatePolicy.parseThreshold(
                    "age_over_$n"
                )
            }
        }

        assertNull(
            AgePredicatePolicy.parseThreshold("birth_date")
        )
    }

    @Test
    fun correctReferenceDate() {
        val request =
            AgePredicatePolicy.createRequest(
                "age_over_18",
                now
            )

        assertEquals(18, request.threshold)

        assertEquals(
            LocalDate(2026, 12, 9),
            request.referenceDate
        )

        AgePredicatePolicy.requireAcceptableReferenceDate(
            request,
            now
        )
    }

    @Test
    fun rejectFutureReferenceDate() {
        val request = AgePredicateRequest(
            18,
            LocalDate(2026, 12, 10)
        )

        assertFailsWith<IllegalArgumentException> {
            AgePredicatePolicy.requireAcceptableReferenceDate(
                request,
                now
            )
        }
    }

    @Test
    fun rejectHistoricalReferenceDate() {
        val request = AgePredicateRequest(
            18,
            LocalDate(2026, 12, 8)
        )

        assertFailsWith<IllegalArgumentException> {
            AgePredicatePolicy.requireAcceptableReferenceDate(
                request,
                now
            )
        }
    }

    @Test
    fun rejectExpiredSession() {
        val request =
            AgePredicatePolicy.createRequest(
                "age_over_18",
                now
            )

        assertFailsWith<IllegalArgumentException> {
            AgePredicatePolicy.requireFreshSession(
                request,
                now,
                Instant.parse("2026-12-09T12:02:01Z")
            )
        }
    }

    @Test
    fun rejectBackwardsClock() {
        val request =
            AgePredicatePolicy.createRequest(
                "age_over_18",
                now
            )

        assertFailsWith<IllegalArgumentException> {
            AgePredicatePolicy.requireFreshSession(
                request,
                now,
                Instant.parse("2026-12-09T11:59:59Z")
            )
        }
    }

    @Test
    fun allowEstablishedSessionAcrossMidnight() {
        val start =
            Instant.parse("2026-12-09T23:59:50Z")

        val request =
            AgePredicatePolicy.createRequest(
                "age_over_18",
                start
            )

        val verificationTime =
            Instant.parse("2026-12-10T00:00:10Z")

        AgePredicatePolicy.requireFreshSession(
            request,
            start,
            verificationTime
        )

        // The reference date remains unchanged.
        assertEquals(
            LocalDate(2026, 12, 9),
            request.referenceDate
        )

        // But a NEW session cannot accept yesterday.
        assertFailsWith<IllegalArgumentException> {
            AgePredicatePolicy.requireAcceptableReferenceDate(
                request,
                verificationTime
            )
        }
    }
}
