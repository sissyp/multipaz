package org.multipaz.mdoc.zkp.longfellow.agepredicate

import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

import kotlin.time.Clock
import kotlin.time.Instant

import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.request.DeviceRequest
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ZkSystemSpec
import org.multipaz.trustmanagement.TrustManagerInterface
import org.multipaz.verification.MdocVerifiedPresentation
import org.multipaz.verification.VerificationUtil

/**
 * One-time verifier session for the native V9 age predicate.
 *
 * The verifier must retain the original DeviceRequest and use
 * an independently established, unique session transcript.
 */
class AgePredicateVerifierSession private constructor(
    private val manager: AgePredicateManager,
    private val session: AgePredicateManager.Session,
    private val specId: String,
    private val clock: () -> Instant
) {

    private val verificationStarted = AtomicBoolean(false)

    val elementName: String
        get() = session.challenge.request.elementName

    val referenceDate: String
        get() = session.challenge.request.referenceDate.toString()

    val timestamp: Instant
        get() = session.challenge.timestamp

    // Return a newly encoded specification so callers cannot
    // mutate the session's original challenge.
    val specification: ZkSystemSpec
        get() = AgePredicateSpec.encode(
            specId,
            session.challenge
        )

    suspend fun verify(
        response: DataItem,
        originalRequest: DeviceRequest,
        documentTypeRepository: DocumentTypeRepository,
        trustManager: TrustManagerInterface
    ): MdocVerifiedPresentation {

        check(
            verificationStarted.compareAndSet(false, true)
        ) {
            "V9 verification session already used"
        }

        val docRequest =
            originalRequest.docRequests.single()

        require(
            docRequest.docType ==
                AgePredicatePolicy.MDL_DOC_TYPE
        )

        val zkRequest = requireNotNull(
            docRequest.docRequestInfo?.zkRequest
        )

        require(zkRequest.zkRequired)

        require(
            zkRequest.systemSpecs.single() ==
                specification
        ) {
            "Request differs from original V9 challenge"
        }

        val now = clock()

        val transcript = Cbor.decode(
            session.transcript()
        )

        val parsed =
            DeviceResponse.fromDataItem(response)

        // Structural validation and strict single-document
        // profile before performing native verification.
        parsed.verify(
            sessionTranscript = transcript,
            eReaderKey = null,
            deviceRequest = originalRequest,
            documentTypeRepository = documentTypeRepository,
            atTime = now
        )

        require(parsed.documents.isEmpty())
        require(parsed.otherDocuments.isEmpty())
        require(parsed.encryptedDocuments.isEmpty())

        val zkDocument = parsed.zkDocuments.single()

        require(
            zkDocument.docRequestIds == listOf(0)
        )

        require(
            zkDocument.documentData.zkSystemSpecId ==
                specId
        )

        val presentedChain = requireNotNull(
            zkDocument.documentData.msoX5chain
        )

        val trustedResolver =
            AgePredicateIssuerKeys.prepareVerifierResolver(
                chain = presentedChain,
                challengeTimestamp = timestamp,
                verificationTime = now,
                trustManager = trustManager
            )

        val verifierSystem = AgePredicateZkSystem(
            manager = manager,
            resolveIssuerKey = trustedResolver,
            verificationSession = session,
            verificationSpecId = specId
        )

        val presentations =
            VerificationUtil.verifyMdocDeviceResponse(
                now = now,
                deviceResponse = response,
                sessionTranscript = transcript,
                eReaderKey = null,
                documentTypeRepository =
                    documentTypeRepository,
                zkSystemRepository =
                    ZkSystemRepository().add(verifierSystem),
                request = originalRequest
            )

        val verified = presentations.single()
            as MdocVerifiedPresentation

        require(verified.zkpUsed)
        require(verified.keyBound)

        require(verified.issuerSignedClaims.isEmpty())
        require(verified.deviceSignedClaims.isEmpty())

        require(
            verified.verifiedPredicates
                .single().dataElementName == elementName
        )

        return verified
    }

    companion object {

        fun start(
            threshold: Int,
            sessionTranscript: DataItem
        ): AgePredicateVerifierSession =
            startInternal(
                threshold = threshold,
                sessionTranscript = sessionTranscript,
                clock = { Clock.System.now() }
            )

        internal fun startInternal(
            threshold: Int,
            sessionTranscript: DataItem,
            clock: () -> Instant
        ): AgePredicateVerifierSession {

            require(threshold in 1..120)

            // Fail immediately on unsupported platforms.
            AgePredicateCLibrary.instance

            val manager = AgePredicateManager(clock)

            val session = manager.startVerification(
                elementName = "age_over_$threshold",
                transcript = Cbor.encode(sessionTranscript)
            )

            return AgePredicateVerifierSession(
                manager = manager,
                session = session,
                specId = UUID.randomUUID().toString(),
                clock = clock
            )
        }
    }
}
