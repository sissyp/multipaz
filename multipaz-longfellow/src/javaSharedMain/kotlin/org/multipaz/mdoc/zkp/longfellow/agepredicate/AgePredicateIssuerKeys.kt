package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlin.time.Instant

import org.multipaz.cbor.Cbor
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.X509CertChain
import org.multipaz.trustmanagement.TrustManagerInterface

internal object AgePredicateIssuerKeys {

    private fun formatCoordinate(
        value: ByteArray
    ): String =
        "0x" + value.joinToString("") {
            (it.toInt() and 0xff)
                .toString(16)
                .padStart(2, '0')
        }

    fun coordinates(
        chain: X509CertChain
    ): Pair<String, String> {

        val certificate =
            chain.certificates.firstOrNull()
                ?: throw IllegalArgumentException(
                    "Missing issuer certificate"
                )

        val key =
            certificate.ecPublicKey
                as? EcPublicKeyDoubleCoordinate
                ?: throw IllegalArgumentException(
                    "Unsupported issuer public key"
                )

        require(key.curve == EcCurve.P256) {
            "V9 requires a P-256 issuer public key"
        }

        require(key.x.size == 32)
        require(key.y.size == 32)

        return formatCoordinate(key.x) to
            formatCoordinate(key.y)
    }

    // Holder-side key extraction.
    // This does not establish verifier-side issuer trust.

    fun holderResolver(
        chain: X509CertChain,
        timestamp: Instant
    ): Pair<String, String> =
        coordinates(chain)

    // Verifier-side trust validation.
    // The returned resolver is bound to the exact
    // certificate chain that passed validation.

    suspend fun prepareVerifierResolver(
        chain: X509CertChain,
        challengeTimestamp: Instant,
        verificationTime: Instant,
        trustManager: TrustManagerInterface
    ): (X509CertChain, Instant) -> Pair<String, String> {

        require(chain.certificates.isNotEmpty())

        val expectedChain =
            Cbor.encode(chain.toDataItem())

        val result = trustManager.verify(
            chain = chain.certificates,
            atTime = verificationTime,
            validateCaValidity = true,
            docType = AgePredicatePolicy.MDL_DOC_TYPE
        )

        require(result.isTrusted) {
            "Untrusted mDL issuer"
        }

        if (challengeTimestamp != verificationTime) {

            val challengeTimeResult =
                trustManager.verify(
                    chain = chain.certificates,
                    atTime = challengeTimestamp,
                    validateCaValidity = true,
                    docType = AgePredicatePolicy.MDL_DOC_TYPE
                )

            require(challengeTimeResult.isTrusted) {
                "Issuer untrusted at challenge timestamp"
            }
        }

        val trustedCoordinates =
            coordinates(chain)

        return { presentedChain, timestamp ->

            require(timestamp == challengeTimestamp) {
                "Unexpected challenge timestamp"
            }

            require(
                Cbor.encode(presentedChain.toDataItem())
                    .contentEquals(expectedChain)
            ) {
                "Issuer certificate chain substitution"
            }

            trustedCoordinates
        }
    }
}
