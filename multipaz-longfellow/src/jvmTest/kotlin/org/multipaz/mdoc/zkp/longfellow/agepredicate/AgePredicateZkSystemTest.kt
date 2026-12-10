package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.test.assertNull
import kotlin.test.assertFailsWith

import kotlin.time.Instant

import org.multipaz.cbor.Cbor
import org.multipaz.claim.Claim
import org.multipaz.claim.MdocClaim
import org.multipaz.claim.findMatchingClaim
import org.multipaz.crypto.X509CertChain
import org.multipaz.mdoc.response.DeviceResponse
import org.multipaz.mdoc.zkp.ZkDocument
import org.multipaz.mdoc.zkp.ZkSystem
import org.multipaz.mdoc.zkp.ZkProofInputProvider
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.mdoc.zkp.ProofVerificationFailureException
import org.multipaz.request.MdocRequestedClaim

class AgePredicateZkSystemTest {

    @Test
    fun pendingPredicateRepresentation() {

        val claim = MdocRequestedClaim(
            docType = "org.iso.18013.5.1.mDL",
            namespaceName = "org.iso.18013.5.1",
            dataElementName = "age_over_18",
            intentToRetain = false
        )

        val nullValue =
            Cbor.decode(byteArrayOf(0xf6.toByte()))

        val pending = MdocClaim(
            displayName = "Age over 18 (ZK proof requested)",
            attribute = null,
            docType = claim.docType,
            namespaceName = claim.namespaceName,
            dataElementName = claim.dataElementName,
            value = nullValue,
            pendingZkPredicate = true
        )

        assertEquals(
            nullValue,
            pending.value
        )

        assertTrue(pending.pendingZkPredicate)

        assertEquals(
            "ZK proof requested (not yet verified)",
            pending.render()
        )

        val serialized = Cbor.encode(
            pending.toDataItem()
        )

        val restored = Claim.fromDataItem(
            Cbor.decode(serialized)
        ) as MdocClaim

        assertEquals(pending, restored)

        // A pending predicate cannot satisfy an
        // ordinary claim lookup.

        assertNull(
            listOf<Claim>(pending)
                .findMatchingClaim(claim)
        )

        // Pending predicates must never contain a
        // disclosed DOB or a Boolean result.

        assertFailsWith<IllegalArgumentException> {
            pending.copy(
                value = Cbor.decode(
                    byteArrayOf(0xf5.toByte())
                )
            )
        }

        println("PENDING PREDICATE REPRESENTATION PASSED")
    }


    private fun resource(name: String): ByteArray =
        checkNotNull(
            javaClass.getResourceAsStream(
                "/agepredicate-v9/$name"
            )
        ).use { it.readBytes() }

    private fun text(name: String): String =
        resource(name).decodeToString().trim()

    @Test
    fun completeAdapterWorkflow() = runBlocking {

        val now = Instant.parse(text("now.txt"))

        val response = DeviceResponse.fromDataItem(
            Cbor.decode(resource("mdoc.bin"))
        )

        val transcriptBytes = resource("transcript.bin")

        val transcript = Cbor.decode(transcriptBytes)

        response.verify(
            sessionTranscript = transcript,
            eReaderKey = null,
            deviceRequest = null,
            documentTypeRepository = null,
            atTime = now
        )

        println("ORIGINAL DEVICE RESPONSE VERIFIED")

        val document = response.documents.single()

        assertTrue(
            Cbor.encode(transcript)
                .contentEquals(transcriptBytes)
        )

        val pinnedChain = Cbor.encode(
            document.issuerCertChain.toDataItem()
        )

        val (extractedX, extractedY) =
            AgePredicateIssuerKeys.coordinates(
                document.issuerCertChain
            )

        fun normalizeCoordinate(value: String): String =
            value.lowercase()
                .removePrefix("0x")
                .trimStart('0')

        assertEquals(
            normalizeCoordinate(text("pkx.txt")),
            normalizeCoordinate(extractedX)
        )

        assertEquals(
            normalizeCoordinate(text("pky.txt")),
            normalizeCoordinate(extractedY)
        )

        println("ISSUER PUBLIC KEY EXTRACTION PASSED")


        // TEST ONLY:
        // Trust the exact known fixture chain.
        // Production must use independent issuer trust validation.
        val resolveFixtureKey:
            (X509CertChain, Instant) -> Pair<String, String> =
            { chain, _ ->

                require(
                    Cbor.encode(chain.toDataItem())
                        .contentEquals(pinnedChain)
                )

                AgePredicateIssuerKeys.coordinates(chain)
            }

        val verifierManager =
            AgePredicateManager { now }

        val holderManager =
            AgePredicateManager { now }

        val verifierSession =
            verifierManager.startVerification(
                "age_over_18",
                transcriptBytes
            )

        val spec = AgePredicateSpec.encode(
            "test-age-request-001",
            verifierSession.challenge
        )

        assertEquals(
            verifierSession.challenge,
            AgePredicateSpec.decode(spec)
        )

        val holderSystem: ZkSystem =
            AgePredicateZkSystem(
                manager = holderManager,
                resolveIssuerKey = resolveFixtureKey
            )

        val verifierSystem: ZkSystem =
            AgePredicateZkSystem(
                manager = verifierManager,
                resolveIssuerKey = resolveFixtureKey,
                verificationSession = verifierSession,
                verificationSpecId = spec.id
            )

        val repository = ZkSystemRepository()
            .add(holderSystem)

        assertEquals(
            holderSystem,
            repository.lookup(AgePredicateSpec.SYSTEM)
        )

        val claim = MdocRequestedClaim(
            docType = "org.iso.18013.5.1.mDL",
            namespaceName = "org.iso.18013.5.1",
            dataElementName = "age_over_18",
            intentToRetain = false
        )

        val selected = checkNotNull(
            holderSystem.getMatchingSystemSpec(
                listOf(spec),
                listOf(claim)
            )
        )

        assertEquals(spec, selected)

        assertNull(
            holderSystem.getMatchingSystemSpec(
                listOf(spec),
                listOf(
                    claim.copy(
                        dataElementName = "age_over_22"
                    )
                )
            )
        )

        assertNull(
            holderSystem.getMatchingSystemSpec(
                listOf(spec),
                listOf(
                    claim.copy(
                        dataElementName = "birth_date"
                    )
                )
            )
        )

        assertNull(
            holderSystem.getMatchingSystemSpec(
                listOf(spec),
                listOf(claim, claim)
            )
        )

        println("V9 SPECIFICATION MATCHING PASSED")

        val provider = holderSystem as ZkProofInputProvider

        val privateClaims =
            provider.getPrivateProofInputClaims(
                selected,
                listOf(claim)
            )

        assertEquals(1, privateClaims.size)

        assertEquals(
            "birth_date",
            privateClaims.single().dataElementName
        )

        assertEquals(
            false,
            privateClaims.single().intentToRetain
        )

        assertEquals(
            "age_over_18",
            claim.dataElementName
        )

        assertFailsWith<IllegalArgumentException> {
            provider.getPrivateProofInputClaims(
                selected,
                listOf(
                    claim.copy(
                        dataElementName = "age_over_22"
                    )
                )
            )
        }

        println("PRIVATE DOB INPUT MAPPING PASSED")


        val zkDocument = holderSystem.generateProof(
            zkSystemSpec = selected,
            document = document,
            sessionTranscript = transcript,
            timestamp = now
        )

        assertTrue(
            zkDocument.documentData.issuerSigned.isEmpty()
        )

        assertTrue(
            zkDocument.documentData.deviceSigned.isEmpty()
        )

        assertEquals(
            spec.id,
            zkDocument.documentData.zkSystemSpecId
        )

        // Serialize and deserialize the actual Multipaz
        // ZK document, as in a presentation exchange.

        val received = ZkDocument.fromDataItem(
            Cbor.decode(
                Cbor.encode(zkDocument.toDataItem())
            )
        )

        println("ZK DOCUMENT SERIALIZATION PASSED")

        // Reject a substituted verifier specification.

        val wrongSpec = AgePredicateSpec.encode(
            spec.id,
            verifierSession.challenge
        ).apply {
            addParam("age_threshold", 22L)
        }

        assertFailsWith<ProofVerificationFailureException> {
            verifierSystem.verifyProof(
                zkDocument = received,
                zkSystemSpec = wrongSpec,
                sessionTranscript = transcript,
                atTime = now
            )
        }

        println("SUBSTITUTED SPECIFICATION REJECTED")

        verifierSystem.verifyProof(
            zkDocument = received,
            zkSystemSpec = spec,
            sessionTranscript = transcript,
            atTime = now
        )

        println("MULTIPAZ V9 ZK SYSTEM VERIFIED")
        println("Proof size: ${received.proof.size} bytes")
        println("Disclosed attributes: NONE")

        // A successful verifier session is single-use.

        assertFailsWith<ProofVerificationFailureException> {
            verifierSystem.verifyProof(
                zkDocument = received,
                zkSystemSpec = spec,
                sessionTranscript = transcript,
                atTime = now
            )
        }

        println("ADAPTER SESSION REUSE REJECTED")
    }
}
