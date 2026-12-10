package org.multipaz.mdoc.zkp.longfellow.agepredicate

import org.multipaz.mdoc.zkp.ZkSystem

/**
 * Public entry point for the native V9 holder system.
 *
 * Unsupported platforms retain their existing ZK systems.
 */
expect object AgePredicateWallet {

    fun unavailableReason(): String?

    fun createHolderSystemOrNull(): ZkSystem?
}
