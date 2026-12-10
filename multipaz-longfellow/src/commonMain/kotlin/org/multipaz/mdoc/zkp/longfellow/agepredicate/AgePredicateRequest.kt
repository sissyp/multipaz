package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.datetime.LocalDate

internal data class AgePredicateRequest(
    val threshold: Int,
    val referenceDate: LocalDate
) {
    init {
        require(threshold in 1..120) {
            "Unsupported age threshold"
        }

        require(referenceDate.year in 1..9999) {
            "Unsupported reference date"
        }
    }

    val elementName: String
        get() = "age_over_$threshold"
}
