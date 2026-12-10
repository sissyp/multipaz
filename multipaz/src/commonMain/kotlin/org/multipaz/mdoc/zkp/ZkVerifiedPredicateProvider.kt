package org.multipaz.mdoc.zkp

import org.multipaz.cbor.DataItem
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.verification.VerifiedMdocPredicate
import kotlin.time.Instant
import kotlin.time.Duration

/**
 * A ZK system that verifies predicates rather than
 * disclosing the underlying issuer-signed attributes.
 */
interface ZkVerifiedPredicateProvider {

    /**
     * Verify the proof against the original request.
     *
     * Return predicates only after successful cryptographic
     * verification. Throw an exception on failure.
     */
    fun verifyProofAndGetPredicates(
        zkDocument: ZkDocument,
        zkSystemSpec: ZkSystemSpec,
        requestedClaims: List<MdocRequestedClaim>,
        sessionTranscript: DataItem,
        atTime: Instant,
        maxTimestampDrift: Duration
    ): List<VerifiedMdocPredicate>
}
