use std::ffi::{c_char, CStr};
use std::slice;
use std::ptr;
use std::panic::{catch_unwind, AssertUnwindSafe};

use mdoc_zk_runtime::{
    AGE_ZK_SPEC,
    RequestedAttribute,
    MdocProverErrorCode,
    MdocVerifierErrorCode,
    run_mdoc_prover_inner_with_age,
    run_mdoc_verifier_inner_with_age,
};

const CIRCUIT: &[u8] =
    include_bytes!("../circuits/circuits.zst");

const DOC_TYPE: &str = "org.iso.18013.5.1.mDL";
const NAMESPACE: &[u8] = b"org.iso.18013.5.1";
const ATTRIBUTE: &[u8] = b"birth_date";

const MAX_BUFFER_SIZE: usize = 16 * 1024 * 1024;

fn birth_attribute(value: &[u8]) -> RequestedAttribute {
    RequestedAttribute {
        namespace_id: NAMESPACE.to_vec(),
        id: ATTRIBUTE.to_vec(),
        cbor_value: value.to_vec(),
    }
}

unsafe fn read_bytes<'a>(
    p: *const u8,
    len: usize,
) -> Option<&'a [u8]> {
    if p.is_null()
        || len == 0
        || len > MAX_BUFFER_SIZE
    {
        return None;
    }

    Some(slice::from_raw_parts(p, len))
}

unsafe fn read_string<'a>(
    p: *const c_char,
) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }

    CStr::from_ptr(p).to_str().ok()
}

// Validate the public parameter encoding.
// Actual calendar validity is checked by the circuit.
fn parse_predicate(
    threshold: u32,
    reference_date: &str,
    now: &str,
) -> Option<(u8, [u8; 10])> {
    if !(1..=120).contains(&threshold) {
        return None;
    }

    let date: [u8; 10] =
        reference_date.as_bytes().try_into().ok()?;

    if date[4] != b'-'
        || date[7] != b'-'
        || &date[..4] == b"0000"
        || ![0, 1, 2, 3, 5, 6, 8, 9]
            .iter()
            .all(|&i| date[i].is_ascii_digit())
    {
        return None;
    }

    // Require a canonical UTC timestamp whose date
    // agrees with the established reference date.

    let timestamp = now.as_bytes();

    if timestamp.len() != 20
        || timestamp[..10] != date
        || timestamp[10] != b'T'
        || timestamp[13] != b':'
        || timestamp[16] != b':'
        || timestamp[19] != b'Z'
    {
        return None;
    }

    let time_part = |start: usize| -> Option<u8> {
        let a = timestamp[start];
        let b = timestamp[start + 1];

        if !a.is_ascii_digit() || !b.is_ascii_digit() {
            return None;
        }

        Some((a - b'0') * 10 + (b - b'0'))
    };

    if time_part(11)? > 23
        || time_part(14)? > 59
        || time_part(17)? > 59
    {
        return None;
    }

    Some((threshold as u8, date))
}

// The caller must provide valid readable buffers
// and valid writable output pointers.

#[no_mangle]
pub unsafe extern "C" fn run_mdoc_prover_age(
    mdoc: *const u8,
    mdoc_len: usize,
    pkx: *const c_char,
    pky: *const c_char,
    transcript: *const u8,
    transcript_len: usize,
    dob: *const u8,
    dob_len: usize,
    now: *const c_char,
    threshold: u32,
    reference_date: *const c_char,
    proof_out: *mut *mut u8,
    proof_len_out: *mut usize,
) -> i32 {
    let invalid = MdocProverErrorCode::InvalidInput as i32;

    if proof_out.is_null() || proof_len_out.is_null() {
        return MdocProverErrorCode::NullInput as i32;
    }

    *proof_out = ptr::null_mut();
    *proof_len_out = 0;

    catch_unwind(AssertUnwindSafe(|| {
        let Some(mdoc) = read_bytes(mdoc, mdoc_len)
            else { return invalid };

        let Some(transcript) =
            read_bytes(transcript, transcript_len)
            else { return invalid };

        let Some(dob) = read_bytes(dob, dob_len)
            else { return invalid };

        // IssuerSignedItem full-date:
        // CBOR tag 1004 + 10-byte text.
        if dob.len() != 14
            || dob[..4] != [0xd9, 0x03, 0xec, 0x6a]
        {
            return invalid;
        }

        let Some(pkx) = read_string(pkx)
            else { return invalid };

        let Some(pky) = read_string(pky)
            else { return invalid };

        let Some(now) = read_string(now)
            else { return invalid };

        let Some(reference_date) =
            read_string(reference_date)
            else { return invalid };

        let Some((threshold, date)) =
            parse_predicate(threshold, reference_date, now)
            else { return invalid };

        let attrs = [birth_attribute(dob)];

        let mut rng =
            runtime_random::SecureRandomEngine::new();

        match run_mdoc_prover_inner_with_age(
            &AGE_ZK_SPEC,
            CIRCUIT,
            mdoc,
            pkx,
            pky,
            transcript,
            &attrs,
            now,
            DOC_TYPE,
            threshold,
            &date,
            &mut rng,
        ) {
            Ok(proof) => {
                let len = proof.len();
                let dest = libc::malloc(len) as *mut u8;

                if dest.is_null() {
                    return MdocProverErrorCode::
                        MemoryAllocationFailure as i32;
                }

                ptr::copy_nonoverlapping(
                    proof.as_ptr(),
                    dest,
                    len,
                );

                *proof_out = dest;
                *proof_len_out = len;

                MdocProverErrorCode::Success as i32
            }
            Err(e) => e as i32,
        }
    })).unwrap_or(invalid)
}

#[no_mangle]
pub unsafe extern "C" fn run_mdoc_verifier_age(
    pkx: *const c_char,
    pky: *const c_char,
    transcript: *const u8,
    transcript_len: usize,
    now: *const c_char,
    threshold: u32,
    reference_date: *const c_char,
    proof: *const u8,
    proof_len: usize,
) -> i32 {
    let invalid = MdocVerifierErrorCode::InvalidInput as i32;

    catch_unwind(AssertUnwindSafe(|| {
        let Some(transcript) =
            read_bytes(transcript, transcript_len)
            else { return invalid };

        let Some(proof) = read_bytes(proof, proof_len)
            else { return invalid };

        let Some(pkx) = read_string(pkx)
            else { return invalid };

        let Some(pky) = read_string(pky)
            else { return invalid };

        let Some(now) = read_string(now)
            else { return invalid };

        let Some(reference_date) =
            read_string(reference_date)
            else { return invalid };

        let Some((threshold, date)) =
            parse_predicate(threshold, reference_date, now)
            else { return invalid };

        // The verifier receives no actual or dummy DOB.
        let attrs = [birth_attribute(&[])];

        match run_mdoc_verifier_inner_with_age(
            &AGE_ZK_SPEC,
            CIRCUIT,
            pkx,
            pky,
            transcript,
            &attrs,
            now,
            DOC_TYPE,
            proof,
            threshold,
            &date,
        ) {
            Ok(()) => MdocVerifierErrorCode::Success as i32,
            Err(e) => e as i32,
        }
    })).unwrap_or(invalid)
}

#[no_mangle]
pub unsafe extern "C" fn free_age_proof(
    proof: *mut u8,
) {
    if !proof.is_null() {
        libc::free(proof as *mut libc::c_void);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_circuit_identity() {
        assert_eq!(
            AGE_ZK_SPEC.combined_hash_hex(),
            "d88858b7538f8426f03f32ba5ad3eebb0e2dee8ab8aceefa78befdf4ac6ca078"
        );

        assert_eq!(AGE_ZK_SPEC.version, 9);
        assert_eq!(AGE_ZK_SPEC.num_attributes, 1);
        assert_eq!(AGE_ZK_SPEC.ligero_hash.block_enc, 7478);
        assert_eq!(AGE_ZK_SPEC.ligero_sig.block_enc, 4445);
        assert_eq!(CIRCUIT.len(), 507179);
    }

    #[test]
    fn verifier_has_no_dob() {
        let attr = birth_attribute(&[]);

        assert!(attr.cbor_value.is_empty());
        assert_eq!(attr.id, ATTRIBUTE);
        assert_eq!(attr.namespace_id, NAMESPACE);
    }

    #[test]
    fn predicate_parameters() {
        let now = "2026-12-09T12:00:00Z";

        for threshold in 1..=120 {
            assert!(
                parse_predicate(
                    threshold,
                    "2026-12-09",
                    now,
                ).is_some()
            );
        }

        for threshold in [0, 121, 255, 256, u32::MAX] {
            assert!(
                parse_predicate(
                    threshold,
                    "2026-12-09",
                    now,
                ).is_none()
            );
        }

        assert!(
            parse_predicate(18, "2026-12-10", now)
                .is_none()
        );

        assert!(
            parse_predicate(18, "2026-12-08", now)
                .is_none()
        );

        assert!(
            parse_predicate(
                18,
                "2026-12-09",
                "2026-12-09T25:00:00Z"
            ).is_none()
        );
    }
}
