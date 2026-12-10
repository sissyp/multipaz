package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Clock
import kotlin.time.Duration.Companion.days

import org.multipaz.asn1.ASN1Integer
import org.multipaz.cbor.*
import org.multipaz.claim.MdocClaim
import org.multipaz.cose.*
import org.multipaz.crypto.*
import org.multipaz.document.buildDocumentStore
import org.multipaz.documenttype.DocumentTypeRepository
import org.multipaz.mdoc.credential.KeyBoundMdocCredential
import org.multipaz.mdoc.credential.MdocCredential
import org.multipaz.mdoc.issuersigned.buildIssuerNamespaces
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.mdoc.util.MdocUtil
import org.multipaz.mdoc.request.*
import org.multipaz.mdoc.response.MdocDocument
import org.multipaz.mdoc.zkp.ZkSystemRepository
import org.multipaz.presentment.SimplePresentmentSource
import org.multipaz.presentment.mdocPresentment
import org.multipaz.prompt.promptModelSilentConsent
import org.multipaz.request.MdocRequestedClaim
import org.multipaz.securearea.SecureAreaRepository
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.securearea.software.SoftwareCreateKeySettings
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.trustmanagement.TrustManager
import org.multipaz.trustmanagement.TrustMetadata

import org.multipaz.util.toHex
import org.multipaz.util.truncateToWholeSeconds

class AgePredicateIssuedCredentialTest {

    @Test
    fun newlyIssuedCredential() = runBlocking {
        runIssuedCredential(includeX5t = true)
    }

    @Test
    fun newlyIssuedCredentialWithoutX5t() = runBlocking {
        runIssuedCredential(includeX5t = false)
    }

    @Test
    fun fullHolderPresentment() = runBlocking {
        runIssuedCredential(
            includeX5t = true,
            useFullPresentment = true
        )
    }

    @Test
    fun fullTrustedIssuerPresentment() = runBlocking {
        runIssuedCredential(
            includeX5t = true,
            useFullPresentment = true,
            useTrustManager = true
        )
    }

    private suspend fun runIssuedCredential(
        includeX5t: Boolean,
        useFullPresentment: Boolean = false,
        useTrustManager: Boolean = false
    ) {

        println("INCLUDE X5T: $includeX5t")

        val now = Clock.System.now()
            .truncateToWholeSeconds()

        val docType = AgePredicatePolicy.MDL_DOC_TYPE
        val namespace = AgePredicatePolicy.MDL_NAMESPACE

        val storage = EphemeralStorage()
        val secureArea = SoftwareSecureArea.create(storage)

        val documentStore = buildDocumentStore(
            storage = storage,
            secureAreaRepository =
                SecureAreaRepository.Builder()
                    .add(secureArea)
                    .build()
        ) {}

        // Generate a test issuer certificate chain.

        val rootPrivateKey =
            Crypto.createEcPrivateKey(EcCurve.P256)

        val rootCertificate =
            MdocUtil.generateIacaCertificate(
                iacaKey = AsymmetricKey.anonymous(rootPrivateKey),
                subject = X500Name.fromName("C=US,CN=Test IACA"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 365.days,
                issuerAltNameUrl = "https://example.com",
                crlUrl = "https://example.com/crl"
            )

        val rootKey =
            AsymmetricKey.X509CertifiedExplicit(
                X509CertChain(listOf(rootCertificate)),
                rootPrivateKey
            )

        val dsPrivateKey =
            Crypto.createEcPrivateKey(EcCurve.P256)

        val dsCertificate =
            MdocUtil.generateDsCertificate(
                iacaKey = rootKey,
                dsKey = dsPrivateKey.publicKey,
                subject = X500Name.fromName("C=US,CN=Test DS"),
                serial = ASN1Integer.fromRandom(128),
                validFrom = now - 1.days,
                validUntil = now + 365.days
            )

        val dsKey =
            AsymmetricKey.X509CertifiedExplicit(
                X509CertChain(listOf(dsCertificate)),
                dsPrivateKey
            )

        val document = documentStore.createDocument(
            displayName = "V9 test mDL"
        )

        val credential = KeyBoundMdocCredential.create(
            document = document,
            asReplacementForIdentifier = null,
            domain = "mdoc",
            secureArea = secureArea,
            docType = docType,
            createKeySettings =
                SoftwareCreateKeySettings.Builder().build()
        )

        // The credential contains a DOB and no age attestation.

        val issuerNamespaces = buildIssuerNamespaces {
            addNamespace(namespace) {
                addDataElement(
                    "birth_date",
                    Tagged(
                        Tagged.FULL_DATE_STRING,
                        Tstr("1971-09-01")
                    )
                )
            }
        }

        val mso = MobileSecurityObject(
            version = "1.0",
            docType = docType,
            signedAt = now - 1.days,
            validFrom = now - 1.days,
            validUntil = now + 365.days,
            expectedUpdate = null,
            digestAlgorithm = Algorithm.SHA256,
            valueDigests =
                issuerNamespaces.getValueDigests(Algorithm.SHA256),
            deviceKey = credential.getAttestation().publicKey,
            deviceKeyAuthorizedNamespaces = emptyList(),
            deviceKeyAuthorizedDataElements = emptyMap()
        )

        val encodedMso = Cbor.encode(mso.toDataItem())

        println("ISSUED MSO: ${encodedMso.toHex()}")

        val taggedMso = Cbor.encode(
            Tagged(Tagged.ENCODED_CBOR, Bstr(encodedMso))
        )

        val algorithm =
            dsKey.algorithm.curve?.defaultSigningAlgorithm
                ?: dsKey.algorithm

        // Preserve the usual Multipaz issuer header structure.

        val protectedHeaders = buildMap<CoseLabel, DataItem> {
            put(
                CoseNumberLabel(Cose.COSE_LABEL_ALG),
                algorithm.coseAlgorithmIdentifier!!.toDataItem()
            )

            if (includeX5t) {
                put(
                    CoseNumberLabel(Cose.COSE_LABEL_X5T),
                    dsKey.certChain.toCoseX5t()
                )
            }
        }

        val unprotectedHeaders = mapOf<CoseLabel, DataItem>(
            CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN) to
                dsKey.certChain.toDataItem()
        )

        val issuerAuth = Cose.coseSign1Sign(
            dsKey,
            taggedMso,
            true,
            protectedHeaders,
            unprotectedHeaders
        )

        credential.certify(
            ByteString(
                Cbor.encode(
                    buildCborMap {
                        put("nameSpaces", issuerNamespaces.toDataItem())
                        put("issuerAuth", issuerAuth.toDataItem())
                    }
                )
            )
        )

        println("FRESH MULTIPAZ CREDENTIAL ISSUED")

        // Reuse the known transcript format from our fixture.

        val transcriptBytes = checkNotNull(
            javaClass.getResourceAsStream(
                "/agepredicate-v9/transcript.bin"
            )
        ).use { it.readBytes() }

        val transcript = Cbor.decode(transcriptBytes)

        val verifierManager = AgePredicateManager { now }
        val holderManager = AgePredicateManager { now }

        val session = verifierManager.startVerification(
            "age_over_18",
            transcriptBytes
        )

        val publicVerifierSession =
            if (useTrustManager) {
                AgePredicateVerifierSession.startInternal(
                    threshold = 18,
                    sessionTranscript = transcript,
                    clock = { now }
                )
            } else {
                null
            }

        val spec = publicVerifierSession?.specification
            ?: AgePredicateSpec.encode(
                "new-credential-v9-test",
                session.challenge
            )

        val holderSystem = if (useTrustManager) {

            val system = checkNotNull(
                AgePredicateWallet.createHolderSystemOrNull()
            ) {
                AgePredicateWallet.unavailableReason()
                    ?: "V9 holder unavailable"
            }

            assertEquals(
                AgePredicateSpec.SYSTEM,
                system.name
            )

            println("PUBLIC V9 HOLDER FACTORY PASSED")

            system

        } else {

            AgePredicateZkSystem(
                manager = holderManager,
                resolveIssuerKey =
                    AgePredicateIssuerKeys::holderResolver
            )
        }

        val documentTypes = DocumentTypeRepository()

        val source = SimplePresentmentSource(
            documentStore = documentStore,
            documentTypeRepository = documentTypes,
            zkSystemRepository =
                ZkSystemRepository().add(holderSystem),
            showConsentPromptFn = ::promptModelSilentConsent,
            preferSignatureToKeyAgreement = true,
            domainsMdocSignature = listOf("mdoc")
        )

        val request = buildDeviceRequest(
            sessionTranscript = transcript,
            deviceRequestInfo = DeviceRequestInfo.fromValues(
                useCases = listOf(
                    UseCase(
                        mandatory = true,
                        documentSets =
                            listOf(DocumentSet(listOf(0))),
                        purposeHints = emptyMap()
                    )
                )
            )
        ) {
            addDocRequest(
                docType = docType,
                nameSpaces = mapOf(
                    namespace to mapOf("age_over_18" to false)
                ),
                docRequestInfo = DocRequestInfo(
                    zkRequest = ZkRequest(
                        listOf(spec),
                        zkRequired = true
                    )
                )
            )
        }

        val match = request.execute(
            presentmentSource = source
        ).useCases.single()
            .solutions.single()
            .matches.single()

        val pending = match.claims.values.single() as MdocClaim

        assertTrue(pending.pendingZkPredicate)

        assertEquals(
            "age_over_18",
            pending.dataElementName
        )

        println("REAL V9 CREDENTIAL MATCHING PASSED")

        val privateClaims =
            (holderSystem as
                org.multipaz.mdoc.zkp.ZkProofInputProvider)
                .getPrivateProofInputClaims(
                spec,
                match.claims.keys
                    .filterIsInstance<MdocRequestedClaim>()
            )

        val privateDocument = MdocDocument.fromPresentment(
            sessionTranscript = transcript,
            eReaderKey = null,
            credential = match.credential as MdocCredential,
            requestedClaims = privateClaims,
            iso18013AgeOverSubstitution = false
        )

        assertEquals(
            setOf("birth_date"),
            privateDocument.issuerNamespaces.data[
                namespace
            ]!!.keys
        )

        println("PRIVATE DOB DOCUMENT CONSTRUCTED")

        val encodedPrivateResponse = Cbor.encode(
            buildCborMap {
                put("version", "1.0")
                putCborArray("documents") {
                    add(privateDocument.toDataItem())
                }
                put("status", 0L)
            }
        )

        val coordinates =
            AgePredicateIssuerKeys.coordinates(dsKey.certChain)

        // Export synthetic test data for native debugging.

        val debugDir = java.io.File(
            if (includeX5t) "/tmp/multipaz-v9-issued-fixture" else "/tmp/multipaz-v9-issued-fixture-no-x5t"
        ).apply { mkdirs() }

        java.io.File(debugDir, "mdoc.bin")
            .writeBytes(encodedPrivateResponse)

        java.io.File(debugDir, "transcript.bin")
            .writeBytes(transcriptBytes)

        java.io.File(debugDir, "pkx.txt")
            .writeText(coordinates.first)

        java.io.File(debugDir, "pky.txt")
            .writeText(coordinates.second)

        java.io.File(debugDir, "now.txt")
            .writeText(now.toString())

        println("ISSUER SIGNING ALGORITHM: $algorithm")
        println("ISSUER PROTECTED HEADERS: $protectedHeaders")

        val conventionalResponse =
            org.multipaz.mdoc.response.DeviceResponse.fromDataItem(
                Cbor.decode(encodedPrivateResponse)
            )

        conventionalResponse.verify(
            sessionTranscript = transcript,
            eReaderKey = null,
            deviceRequest = null,
            documentTypeRepository = null,
            atTime = now
        )

        println("CONVENTIONAL DEVICE RESPONSE VERIFIED")


        var encodedHolderResponse: ByteArray? = null

        val zkDocument = if (useFullPresentment) {

            println("STARTING AUTOMATIC HOLDER PRESENTMENT")

            val (response, _) = mdocPresentment(
                deviceRequest = request,
                eReaderKey = null,
                sessionTranscript = transcript,
                source = source,
                keyAgreementPossible = emptyList(),
                requesterAppId = null,
                requesterOrigin = "https://verifier.example.com",
                creationTime = now,
                preselectedDocuments = emptyList(),
                onWaitingForUserInput = {},
                onDocumentsInFocus = {}
            )

            println("AUTOMATIC HOLDER PROOF GENERATED")
            assertTrue(response.encryptedDocuments.isEmpty())
            assertEquals(1, response.zkDocuments.size)

            val encodedResponse =
                Cbor.encode(response.toDataItem())

            encodedHolderResponse = encodedResponse

            val decodedResponse =
                org.multipaz.mdoc.response.DeviceResponse
                    .fromDataItem(Cbor.decode(encodedResponse))

            decodedResponse.verify(
                sessionTranscript = transcript,
                eReaderKey = null,
                deviceRequest = request,
                documentTypeRepository = documentTypes,
                atTime = now
            )

            assertTrue(decodedResponse.documents.isEmpty())
            assertTrue(decodedResponse.otherDocuments.isEmpty())
            assertTrue(decodedResponse.encryptedDocuments.isEmpty())
            assertEquals(1, decodedResponse.zkDocuments.size)

            println("DEVICE RESPONSE STRUCTURAL VERIFICATION PASSED")

            val receivedProof =
                decodedResponse.zkDocuments.single()

            assertEquals(
                listOf(0),
                receivedProof.docRequestIds
            )

            assertEquals(
                spec.id,
                receivedProof.documentData.zkSystemSpecId
            )

            assertTrue(
                receivedProof.documentData.issuerSigned.isEmpty()
            )

            assertTrue(
                receivedProof.documentData.deviceSigned.isEmpty()
            )

            println("AUTOMATIC HOLDER PRESENTMENT PASSED")
            println("DEVICE RESPONSE ROUNDTRIP PASSED")
            println("DOCREQUEST ID BINDING PASSED")
            println("NO PLAINTEXT ISSUER ATTRIBUTES TRANSMITTED")

            receivedProof

        } else {

            holderSystem.generateProof(
                spec,
                privateDocument,
                transcript,
                now
            )
        }

        assertTrue(zkDocument.documentData.issuerSigned.isEmpty())
        assertTrue(zkDocument.documentData.deviceSigned.isEmpty())

        println("NEWLY ISSUED CREDENTIAL PROOF GENERATED")

        // Test-only trust: pin the independently generated DS
        // certificate. Production will use the trust manager.

        val expectedChain =
            Cbor.encode(dsKey.certChain.toDataItem())

        val issuerResolver:
            (X509CertChain, kotlin.time.Instant) ->
                Pair<String, String> = if (useTrustManager) {

            val trustManager = TrustManager(
                EphemeralStorage()
            )

            // Trust anchor is obtained independently
            // from the credential presentation.
            trustManager.addX509Cert(
                rootCertificate,
                TrustMetadata()
            )

            val presentedChain = checkNotNull(
                zkDocument.documentData.msoX5chain
            )

            val trustedResolver =
                AgePredicateIssuerKeys.prepareVerifierResolver(
                    chain = presentedChain,
                    challengeTimestamp = session.challenge.timestamp,
                    verificationTime = now,
                    trustManager = trustManager
                )

            assertEquals(
                AgePredicateIssuerKeys.coordinates(
                    dsKey.certChain
                ),
                trustedResolver(
                    presentedChain,
                    session.challenge.timestamp
                )
            )

            println("IACA TRUST ANCHOR INSTALLED")
            println("DOCUMENT SIGNER CERTIFICATE TRUST VALIDATED")
            println("TRUSTED ISSUER PUBLIC KEY EXTRACTED")

            // 1. No independently trusted authority.
            val emptyTrustManager = TrustManager(
                EphemeralStorage()
            )

            kotlin.test.assertFailsWith<IllegalArgumentException> {
                AgePredicateIssuerKeys.prepareVerifierResolver(
                    chain = presentedChain,
                    challengeTimestamp = now,
                    verificationTime = now,
                    trustManager = emptyTrustManager
                )
            }

            println("REJECTED: Empty issuer trust store")

            // 2. A different issuing authority.
            val otherRootPrivateKey =
                Crypto.createEcPrivateKey(EcCurve.P256)

            val otherRootCertificate =
                MdocUtil.generateIacaCertificate(
                    iacaKey = AsymmetricKey.anonymous(
                        otherRootPrivateKey
                    ),
                    subject = X500Name.fromName(
                        "C=US,CN=Other Test IACA"
                    ),
                    serial = ASN1Integer.fromRandom(128),
                    validFrom = now - 1.days,
                    validUntil = now + 365.days,
                    issuerAltNameUrl = "https://example.com",
                    crlUrl = "https://example.com/crl"
                )

            val wrongTrustManager = TrustManager(
                EphemeralStorage()
            )

            wrongTrustManager.addX509Cert(
                otherRootCertificate,
                TrustMetadata()
            )

            kotlin.test.assertFailsWith<IllegalArgumentException> {
                AgePredicateIssuerKeys.prepareVerifierResolver(
                    chain = presentedChain,
                    challengeTimestamp = now,
                    verificationTime = now,
                    trustManager = wrongTrustManager
                )
            }

            println("REJECTED: Incorrect trusted issuing authority")

            // 3. Certificates outside their validity period.
            kotlin.test.assertFailsWith<IllegalArgumentException> {
                AgePredicateIssuerKeys.prepareVerifierResolver(
                    chain = presentedChain,
                    challengeTimestamp = now,
                    verificationTime = now + 366.days,
                    trustManager = trustManager
                )
            }

            println("REJECTED: Expired issuer certificates")

            // 4. Generate another DS certificate signed
            // by the same trusted IACA.
            val alternativeDsKey =
                Crypto.createEcPrivateKey(EcCurve.P256)

            val alternativeDsCertificate =
                MdocUtil.generateDsCertificate(
                    iacaKey = rootKey,
                    dsKey = alternativeDsKey.publicKey,
                    subject = X500Name.fromName(
                        "C=US,CN=Alternative Test DS"
                    ),
                    serial = ASN1Integer.fromRandom(128),
                    validFrom = now - 1.days,
                    validUntil = now + 365.days
                )

            val alternativeChain = X509CertChain(
                listOf(alternativeDsCertificate)
            )

            // Confirm the alternative DS is independently
            // trusted before testing chain substitution.
            val alternativeTrust = trustManager.verify(
                chain = alternativeChain.certificates,
                atTime = now,
                validateCaValidity = true,
                docType = docType
            )

            assertTrue(alternativeTrust.isTrusted)

            kotlin.test.assertFailsWith<IllegalArgumentException> {
                trustedResolver(
                    alternativeChain,
                    session.challenge.timestamp
                )
            }

            println("REJECTED: Trusted certificate chain substitution")

            // Independently validate the alternative issuer.
            val alternativeResolver =
                AgePredicateIssuerKeys.prepareVerifierResolver(
                    chain = alternativeChain,
                    challengeTimestamp = now,
                    verificationTime = now,
                    trustManager = trustManager
                )

            val alternativeCoordinates =
                alternativeResolver(alternativeChain, now)

            assertTrue(
                alternativeCoordinates !=
                    AgePredicateIssuerKeys.coordinates(
                        presentedChain
                    )
            )

            // Verify the original proof against a different
            // independently trusted issuer public key.

            val wrongIssuerManager = AgePredicateManager { now }

            val wrongIssuerSession =
                wrongIssuerManager.startVerification(
                    "age_over_18",
                    transcriptBytes
                )

            assertEquals(
                false,
                wrongIssuerManager.verifyProof(
                    session = wrongIssuerSession,
                    trustedIssuerX = alternativeCoordinates.first,
                    trustedIssuerY = alternativeCoordinates.second,
                    proof = zkDocument.proof.toByteArray()
                )
            )

            println(
                "REJECTED: Cryptographic trusted issuer key substitution"
            )


            // 5. Incorrect challenge timestamp.
            kotlin.test.assertFailsWith<IllegalArgumentException> {
                trustedResolver(
                    presentedChain,
                    session.challenge.timestamp - 1.days
                )
            }

            println("REJECTED: Issuer resolver timestamp substitution")

            println("ALL FIVE ISSUER TRUST REJECTION TESTS PASSED")

            val publicVerifier = checkNotNull(
                publicVerifierSession
            )

            val publicResult = publicVerifier.verify(
                response = Cbor.decode(
                    checkNotNull(encodedHolderResponse)
                ),
                originalRequest = request,
                documentTypeRepository = documentTypes,
                trustManager = trustManager
            )

            assertTrue(publicResult.zkpUsed)
            assertTrue(publicResult.keyBound)

            assertEquals(
                "age_over_18",
                publicResult.verifiedPredicates
                    .single().dataElementName
            )

            assertTrue(
                publicResult.issuerSignedClaims.isEmpty()
            )

            assertTrue(
                publicResult.deviceSignedClaims.isEmpty()
            )

            println("PUBLIC V9 VERIFIER API PASSED")

            kotlin.test.assertFailsWith<IllegalStateException> {
                publicVerifier.verify(
                    response = Cbor.decode(
                        checkNotNull(encodedHolderResponse)
                    ),
                    originalRequest = request,
                    documentTypeRepository = documentTypes,
                    trustManager = trustManager
                )
            }

            println("PUBLIC V9 VERIFIER REPLAY REJECTED")


            trustedResolver

        } else {

            // Existing test-only certificate pinning.
            { chain, timestamp ->
                require(timestamp == now)

                require(
                    Cbor.encode(chain.toDataItem())
                        .contentEquals(expectedChain)
                )

                AgePredicateIssuerKeys.coordinates(chain)
            }
        }

        val verifierSystem = AgePredicateZkSystem(
            manager = verifierManager,
            resolveIssuerKey = issuerResolver,
            verificationSession = session,
            verificationSpecId = spec.id
        )

        if (useFullPresentment) {

            val presentations =
                org.multipaz.verification.VerificationUtil
                    .verifyMdocDeviceResponse(
                        now = now,
                        deviceResponse = Cbor.decode(
                            checkNotNull(encodedHolderResponse)
                        ),
                        sessionTranscript = transcript,
                        eReaderKey = null,
                        documentTypeRepository = documentTypes,
                        zkSystemRepository =
                            ZkSystemRepository().add(verifierSystem),
                        request = request
                    )

            val verified = presentations.single()
                as org.multipaz.verification.MdocVerifiedPresentation

            assertTrue(verified.zkpUsed)
            assertTrue(verified.keyBound)

            assertTrue(verified.issuerSignedClaims.isEmpty())
            assertTrue(verified.deviceSignedClaims.isEmpty())

            assertEquals(
                listOf(
                    org.multipaz.verification.VerifiedMdocPredicate(
                        docType = docType,
                        namespaceName = namespace,
                        dataElementName = "age_over_18"
                    )
                ),
                verified.verifiedPredicates
            )

            assertEquals(listOf(0), verified.docRequestIds)
            assertEquals(spec.id, verified.zkSystemSpecId)

            println("INTEGRATED MULTIPAZ VERIFIER PASSED")
            println("ORIGINAL DEVICE REQUEST SATISFIED")
            println("VERIFIED PREDICATE: age_over_18 = true")
            println("NO DISCLOSED ISSUER OR DEVICE ATTRIBUTES")

            // =============================================
            // Integrated adversarial verification tests.
            // =============================================

            val validResponse = Cbor.decode(
                checkNotNull(encodedHolderResponse)
            )

            val responseVersion =
                org.multipaz.mdoc.response.DeviceResponse
                    .fromDataItem(validResponse).version

            fun responseWithProof(
                proofDocument: org.multipaz.mdoc.zkp.ZkDocument
            ): org.multipaz.cbor.DataItem =
                buildCborMap {
                    put("version", responseVersion)
                    put("status", 0L)
                    putCborArray("zkDocuments") {
                        add(proofDocument.toDataItem())
                    }
                }

            fun requestFor(
                elementName: String,
                requestedSpec: org.multipaz.mdoc.zkp.ZkSystemSpec
            ) = buildDeviceRequest(
                sessionTranscript = transcript,
                deviceRequestInfo = DeviceRequestInfo.fromValues(
                    useCases = listOf(
                        UseCase(
                            mandatory = true,
                            documentSets =
                                listOf(DocumentSet(listOf(0))),
                            purposeHints = emptyMap()
                        )
                    )
                )
            ) {
                addDocRequest(
                    docType = docType,
                    nameSpaces = mapOf(
                        namespace to mapOf(elementName to false)
                    ),
                    docRequestInfo = DocRequestInfo(
                        zkRequest = ZkRequest(
                            listOf(requestedSpec),
                            zkRequired = true
                        )
                    )
                )
            }

            suspend fun verifyFresh(
                responseData: org.multipaz.cbor.DataItem = validResponse,
                originalRequest: org.multipaz.mdoc.request.DeviceRequest? =
                    request,
                verificationTranscript: org.multipaz.cbor.DataItem =
                    transcript,
                expectedElement: String = "age_over_18"
            ): List<org.multipaz.verification.VerifiedPresentation> {

                // Fresh session for each independent test.
                val freshManager = AgePredicateManager { now }

                val freshSession = freshManager.startVerification(
                    expectedElement,
                    transcriptBytes
                )

                val freshVerifier = AgePredicateZkSystem(
                    manager = freshManager,
                    resolveIssuerKey = { chain, timestamp ->
                        require(timestamp == now)
                        require(
                            Cbor.encode(chain.toDataItem())
                                .contentEquals(expectedChain)
                        )
                        AgePredicateIssuerKeys.coordinates(chain)
                    },
                    verificationSession = freshSession,
                    verificationSpecId = spec.id
                )

                return org.multipaz.verification.VerificationUtil
                    .verifyMdocDeviceResponse(
                        now = now,
                        deviceResponse = responseData,
                        sessionTranscript = verificationTranscript,
                        eReaderKey = null,
                        documentTypeRepository = documentTypes,
                        zkSystemRepository =
                            ZkSystemRepository().add(freshVerifier),
                        request = originalRequest
                    )
            }

            suspend fun expectRejected(
                label: String,
                action: suspend () -> Unit
            ) {
                val failure = kotlin.test.assertFailsWith<Exception> {
                    action()
                }

                println(
                    "REJECTED: $label -> " +
                        failure::class.simpleName + ": " +
                        failure.message
                )
            }

            // Positive control: the reconstructed response must
            // itself be valid before we test mutated versions.
            assertEquals(
                1,
                verifyFresh(responseWithProof(zkDocument)).size
            )

            println("ADVERSARIAL TEST POSITIVE CONTROL PASSED")

            // 1. Missing original request.
            expectRejected("Missing original DeviceRequest") {
                verifyFresh(originalRequest = null)
            }

            // 2. Invalid DocRequest identifier.
            expectRejected("Incorrect DocRequest ID") {
                verifyFresh(
                    responseData = responseWithProof(
                        zkDocument.copy(
                            docRequestIds = listOf(1)
                        )
                    )
                )
            }

            // 3. Missing DocRequest identifier.
            expectRejected("Missing DocRequest ID") {
                verifyFresh(
                    responseData = responseWithProof(
                        zkDocument.copy(docRequestIds = null)
                    )
                )
            }

            // 4. Request asks for a different predicate,
            // but still contains the original age-18 spec.
            expectRejected("Requested predicate substitution") {
                verifyFresh(
                    originalRequest = requestFor(
                        "age_over_21",
                        spec
                    )
                )
            }

            // 5. Consistent age-21 request and specification.
            // The original age-18 proof must still fail.
            val age21Manager = AgePredicateManager { now }

            val age21Session = age21Manager.startVerification(
                "age_over_21",
                transcriptBytes
            )

            val age21Spec = AgePredicateSpec.encode(
                spec.id,
                age21Session.challenge
            )

            expectRejected("Cryptographic threshold substitution") {
                verifyFresh(
                    originalRequest = requestFor(
                        "age_over_21",
                        age21Spec
                    ),
                    expectedElement = "age_over_21"
                )
            }

            // 6. Different specification ID in the response.
            expectRejected("Specification ID substitution") {
                verifyFresh(
                    responseData = responseWithProof(
                        zkDocument.copy(
                            documentData = zkDocument.documentData.copy(
                                zkSystemSpecId = "substituted-spec-id"
                            )
                        )
                    )
                )
            }

            // 7. Different session transcript.
            val differentTranscript =
                org.multipaz.cbor.buildCborArray {
                    add(org.multipaz.cbor.Simple.NULL)
                    add(org.multipaz.cbor.Simple.NULL)
                    add(byteArrayOf(9, 8, 7, 6))
                }

            expectRejected("Session transcript substitution") {
                verifyFresh(
                    verificationTranscript = differentTranscript
                )
            }

            // 8. Truncated proof.
            expectRejected("Truncated native proof") {
                verifyFresh(
                    responseData = responseWithProof(
                        zkDocument.copy(
                            proof = kotlinx.io.bytestring.ByteString(
                                zkDocument.proof.toByteArray().copyOf(32)
                            )
                        )
                    )
                )
            }

            // 9. Conventional response instead of mandatory ZK.
            expectRejected("Conventional disclosure downgrade") {
                verifyFresh(
                    responseData = Cbor.decode(encodedPrivateResponse)
                )
            }

            // 10. Replay with the actual previously consumed session.
            expectRejected("Replay in consumed verification session") {

                org.multipaz.verification.VerificationUtil
                    .verifyMdocDeviceResponse(
                        now = now,
                        deviceResponse = validResponse,
                        sessionTranscript = transcript,
                        eReaderKey = null,
                        documentTypeRepository = documentTypes,
                        zkSystemRepository =
                            ZkSystemRepository().add(verifierSystem),
                        request = request
                    )
            }

            // Final positive control using another fresh session.
            assertEquals(1, verifyFresh().size)

            println("FINAL POSITIVE CONTROL PASSED")
            println("ALL 10 INTEGRATED REJECTION TESTS PASSED")


        } else {

            verifierSystem.verifyProof(
                zkDocument,
                spec,
                transcript,
                now
            )
        }

        println("NEWLY ISSUED CREDENTIAL PROOF VERIFIED")
        println("Proof size: ${zkDocument.proof.size} bytes")
    }
}
