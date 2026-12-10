package org.multipaz.mdoc.zkp

import org.multipaz.request.MdocRequestedClaim

/**
 * Optional interface for ZK systems that require private
 * credential attributes different from the requested claims.
 *
 * The returned attributes must only be used as proof inputs,
 * never as ordinary disclosed attributes.
 */
interface ZkProofInputProvider {

    fun getPrivateProofInputClaims(
        zkSystemSpec: ZkSystemSpec,
        requestedClaims: List<MdocRequestedClaim>
    ): List<MdocRequestedClaim>
}
