package org.multipaz.mdoc.zkp.longfellow.agepredicate

import org.multipaz.mdoc.zkp.ZkSystem

actual object AgePredicateWallet {

    actual fun unavailableReason(): String? =
        "Native V9 is not implemented for this platform"

    actual fun createHolderSystemOrNull(): ZkSystem? =
        null
}
