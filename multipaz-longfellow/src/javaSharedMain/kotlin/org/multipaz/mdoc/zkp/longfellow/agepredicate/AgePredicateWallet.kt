package org.multipaz.mdoc.zkp.longfellow.agepredicate

import org.multipaz.mdoc.zkp.ZkSystem

actual object AgePredicateWallet {

    actual fun unavailableReason(): String? =
        try {
            AgePredicateCLibrary.instance
            null
        } catch (e: LinkageError) {
            e.message ?: "V9 native library unavailable"
        } catch (e: Exception) {
            e.message ?: "V9 platform unsupported"
        }

    actual fun createHolderSystemOrNull(): ZkSystem? {

        if (unavailableReason() != null) {
            return null
        }

        return AgePredicateZkSystem(
            manager = AgePredicateManager(),
            resolveIssuerKey = AgePredicateIssuerKeys::holderResolver
        )
    }
}
