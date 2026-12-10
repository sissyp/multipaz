package org.multipaz.mdoc.zkp.longfellow.agepredicate

import kotlinx.datetime.LocalDate
import kotlin.time.Instant
import org.multipaz.mdoc.zkp.ZkSystemSpec

internal object AgePredicateSpec {

    const val SYSTEM = "longfellow-native-age-v9"

    const val CIRCUIT_HASH =
        "d88858b7538f8426f03f32ba5ad3eebb0e2dee8ab8aceefa78befdf4ac6ca078"

    private val expectedParameters = setOf(
        "version",
        "num_attributes",
        "circuit_hash",
        "block_enc_hash",
        "block_enc_sig",
        "age_threshold",
        "reference_date",
        "timestamp"
    )

    fun encode(
        id: String,
        challenge: AgePredicateChallenge
    ): ZkSystemSpec {

        require(id.isNotBlank())

        return ZkSystemSpec(
            id = id,
            system = SYSTEM
        ).apply {
            addParam("version", 9L)
            addParam("num_attributes", 1L)
            addParam("circuit_hash", CIRCUIT_HASH)
            addParam("block_enc_hash", 7478L)
            addParam("block_enc_sig", 4445L)

            addParam(
                "age_threshold",
                challenge.request.threshold.toLong()
            )

            addParam(
                "reference_date",
                challenge.request.referenceDate.toString()
            )

            addParam(
                "timestamp",
                challenge.timestamp.toString()
            )
        }
    }

    fun decode(
        spec: ZkSystemSpec
    ): AgePredicateChallenge {

        require(spec.id.isNotBlank())
        require(spec.system == SYSTEM)
        require(spec.params.keys == expectedParameters)

        require(spec.getParam<Long>("version") == 9L)
        require(spec.getParam<Long>("num_attributes") == 1L)

        require(
            spec.getParam<String>("circuit_hash") ==
                CIRCUIT_HASH
        )

        require(
            spec.getParam<Long>("block_enc_hash") == 7478L
        )

        require(
            spec.getParam<Long>("block_enc_sig") == 4445L
        )

        val threshold = requireNotNull(
            spec.getParam<Long>("age_threshold")
        )

        require(threshold in 1L..120L)

        val dateString = requireNotNull(
            spec.getParam<String>("reference_date")
        )

        val date = LocalDate.parse(dateString)

        require(date.toString() == dateString)

        val timestampString = requireNotNull(
            spec.getParam<String>("timestamp")
        )

        val timestamp = Instant.parse(timestampString)

        require(timestamp.toString() == timestampString)

        return AgePredicateChallenge(
            request = AgePredicateRequest(
                threshold = threshold.toInt(),
                referenceDate = date
            ),
            timestamp = timestamp
        )
    }
}
