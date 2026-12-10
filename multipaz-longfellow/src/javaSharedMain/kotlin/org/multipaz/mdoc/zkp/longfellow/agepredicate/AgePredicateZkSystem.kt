package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.io.bytestring.ByteString

import kotlin.time.Instant
import kotlin.time.Duration

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.putCborArray

import org.multipaz.crypto.X509CertChain

import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.response.MdocDocument

import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkProofInputProvider
import org.multipaz.mdoc.zkp.ZkVerifiedPredicateProvider
import org.multipaz.verification.VerifiedMdocPredicate
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkDocumentData
import org.multipaz.mdoc.zkp.ProofVerificationFailureException

import org.multipaz.request.MdocRequestedClaim
import org.multipaz.request.RequestedClaim

internal class AgePredicateZkSystem(
    private val manager: AgePredicateManager,

    // The holder extracts the issuer coordinates.
    // The verifier must independently establish issuer trust
    // before returning the corresponding coordinates.
    private val resolveIssuerKey:
        (X509CertChain, Instant) -> Pair<String, String>,

    private val verificationSession:
        AgePredicateManager.Session? = null,

    private val verificationSpecId: String? = null

) : ZkSystem, ZkProofInputProvider, ZkVerifiedPredicateProvider {

    override val name: String
        get() = AgePredicateSpec.SYSTEM

    // V9 specifications are request-specific.
    // Do not advertise a static verification fallback.
    override val systemSpecs: List<ZkSystemSpec>
        get() = emptyList()

    init {
        require(
            (verificationSession == null) ==
                (verificationSpecId == null)
        )

        if (verificationSession != null) {
            require(verificationSession.owner === manager)

            require(
                verificationSession.role ==
                    AgePredicateManager.Role.VERIFIER
            )

            require(!verificationSpecId.isNullOrBlank())
        }
    }

    override fun getMatchingSystemSpec(
        zkSystemSpecs: List<ZkSystemSpec>,
        requestedClaims: List<RequestedClaim>
    ): ZkSystemSpec? {

        if (verificationSession != null) {
            return null
        }

        val claim =
            requestedClaims.singleOrNull()
                as? MdocRequestedClaim
                ?: return null

        if (
            claim.docType != AgePredicatePolicy.MDL_DOC_TYPE ||
            claim.namespaceName != AgePredicatePolicy.MDL_NAMESPACE ||
            claim.values != null
        ) {
            return null
        }

        val matches = zkSystemSpecs.mapNotNull { spec ->

            try {
                val challenge =
                    AgePredicateSpec.decode(spec)

                if (
                    claim.dataElementName ==
                        challenge.request.elementName
                ) {
                    AgePredicateSpec.encode(
                        spec.id,
                        challenge
                    )
                } else {
                    null
                }

            } catch (_: IllegalArgumentException) {
                null
            }
        }

        return matches.singleOrNull()
    }


    override fun getPrivateProofInputClaims(
        zkSystemSpec: ZkSystemSpec,
        requestedClaims: List<MdocRequestedClaim>
    ): List<MdocRequestedClaim> {

        require(
            getMatchingSystemSpec(
                listOf(zkSystemSpec),
                requestedClaims
            ) == zkSystemSpec
        ) {
            "Invalid V9 age predicate request"
        }

        return listOf(
            MdocRequestedClaim(
                docType = AgePredicatePolicy.MDL_DOC_TYPE,
                namespaceName = AgePredicatePolicy.MDL_NAMESPACE,
                dataElementName = AgePredicatePolicy.PRIVATE_ATTRIBUTE,
                intentToRetain = false
            )
        )
    }

    override fun generateProof(
        zkSystemSpec: ZkSystemSpec,
        document: MdocDocument,
        sessionTranscript: DataItem,
        timestamp: Instant
    ): ZkDocument {

        check(verificationSession == null) {
            "Verifier adapter cannot generate proofs"
        }

        val challenge =
            AgePredicateSpec.decode(zkSystemSpec)

        require(
            document.docType ==
                AgePredicatePolicy.MDL_DOC_TYPE
        )

        require(document.deviceAuth != null) {
            "Age proof requires a key-bound mdoc"
        }

        val transcript = Cbor.encode(sessionTranscript)

        val session = manager.acceptChallenge(
            challenge,
            transcript
        )

        val birthDateItem = document.issuerNamespaces.data[
            AgePredicatePolicy.MDL_NAMESPACE
        ]?.get(AgePredicatePolicy.PRIVATE_ATTRIBUTE)
            ?: throw IllegalArgumentException(
                "Issuer-signed birth_date missing"
            )

        val encodedDob =
            Cbor.encode(birthDateItem.dataElementValue)

        val mdocBytes = Cbor.encode(
            buildCborMap {
                put("version", "1.0")
                putCborArray("documents") {
                    add(document.toDataItem())
                }
                put("status", DeviceResponse.STATUS_OK)
            }
        )

        val certChain = document.issuerCertChain

        val (issuerX, issuerY) = resolveIssuerKey(
            certChain,
            challenge.timestamp
        )

        val proof = manager.generateProof(
            session = session,
            mdoc = mdocBytes,
            issuerX = issuerX,
            issuerY = issuerY,
            encodedDob = encodedDob
        )

        return ZkDocument(
            proof = ByteString(proof),
            documentData = ZkDocumentData(
                zkSystemSpecId = zkSystemSpec.id,
                docType = document.docType,

                // Use the agreed timestamp rather than
                // the default timestamp of generateProof.
                timestamp = challenge.timestamp,

                issuerSigned = emptyMap(),
                deviceSigned = emptyMap(),
                msoX5chain = certChain
            )
        )
    }

    override fun verifyProofAndGetPredicates(
        zkDocument: ZkDocument,
        zkSystemSpec: ZkSystemSpec,
        requestedClaims: List<MdocRequestedClaim>,
        sessionTranscript: DataItem,
        atTime: Instant,
        maxTimestampDrift: Duration
    ): List<VerifiedMdocPredicate> {

        val challenge = AgePredicateSpec.decode(zkSystemSpec)

        val claim = requestedClaims.single()

        require(
            claim.docType == AgePredicatePolicy.MDL_DOC_TYPE
        )

        require(
            claim.namespaceName ==
                AgePredicatePolicy.MDL_NAMESPACE
        )

        require(
            claim.dataElementName ==
                challenge.request.elementName
        )

        require(claim.values == null)

        // This verifies the original challenge, specification,
        // session transcript, issuer key and native proof.
        verifyProof(
            zkDocument = zkDocument,
            zkSystemSpec = zkSystemSpec,
            sessionTranscript = sessionTranscript,
            atTime = atTime,
            maxTimestampDrift = maxTimestampDrift
        )

        // Only reached after successful proof verification.
        return listOf(
            VerifiedMdocPredicate(
                docType = claim.docType,
                namespaceName = claim.namespaceName,
                dataElementName = claim.dataElementName
            )
        )
    }

    override fun verifyProof(
        zkDocument: ZkDocument,
        zkSystemSpec: ZkSystemSpec,
        sessionTranscript: DataItem,
        atTime: Instant,
        maxTimestampDrift: Duration
    ) {

        try {
            val session = requireNotNull(
                verificationSession
            ) {
                "No original verifier session"
            }

            val expectedId = requireNotNull(
                verificationSpecId
            )

            val expectedSpec =
                AgePredicateSpec.encode(
                    expectedId,
                    session.challenge
                )

            require(zkSystemSpec == expectedSpec) {
                "Specification differs from original request"
            }

            val data = zkDocument.documentData

            require(data.zkSystemSpecId == expectedId)

            require(
                data.docType ==
                    AgePredicatePolicy.MDL_DOC_TYPE
            )

            require(
                data.timestamp ==
                    session.challenge.timestamp
            )

            require(data.issuerSigned.isEmpty())
            require(data.deviceSigned.isEmpty())

            require(
                Cbor.encode(sessionTranscript)
                    .contentEquals(session.transcript())
            )

            require(maxTimestampDrift >= Duration.ZERO)

            require(
                (atTime - data.timestamp).absoluteValue
                    <= maxTimestampDrift
            )

            val certChain =
                requireNotNull(data.msoX5chain)

            require(certChain.certificates.isNotEmpty())

            val (trustedX, trustedY) =
                resolveIssuerKey(
                    certChain,
                    session.challenge.timestamp
                )

            check(
                manager.verifyProof(
                    session = session,
                    trustedIssuerX = trustedX,
                    trustedIssuerY = trustedY,
                    proof = zkDocument.proof.toByteArray()
                )
            ) {
                "Native V9 verification failed"
            }

        } catch (_: Exception) {
            throw ProofVerificationFailureException(
                "Native age predicate verification failed"
            )
        }
    }
}
