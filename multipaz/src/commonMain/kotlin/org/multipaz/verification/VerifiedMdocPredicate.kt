package org.multipaz.verification

/**
 * A predicate established as true through successful
 * zero-knowledge proof verification.
 *
 * Its public parameters are defined by the original
 * verifier-requested ZK system specification.
 *
 * This is not a disclosed issuer-signed data element.
 */
data class VerifiedMdocPredicate(
    val docType: String,
    val namespaceName: String,
    val dataElementName: String
)
