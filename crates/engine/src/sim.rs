//! **SIMULATION.** A simulated measurement allow-list for the root signers.
//! Not hardware attestation; it gives no TEE guarantee.

use std::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;
#[cfg(any(test, feature = "test-keys"))]
use ed25519_dalek::{Signer as _, SigningKey};

use crate::auth::{self, ROOT_SIGNERS};
use crate::codec::parse_hex32;
use crate::event::Sig;
use crate::merkle::{self, Hash};

/// Domain tag of a simulated measurement.
pub const MEASURE_TAG: &[u8] = b"VME/v1/sim-measure\0";
/// Domain tag of a simulated quote's signed message.
pub const QUOTE_TAG: &[u8] = b"VME/v1/sim-quote\0";
/// Length of a simulated quote's signed message: tag, deployment id,
/// signer key, measurement.
pub const QUOTE_MESSAGE_LEN: usize = 89;
const _: () = assert!(QUOTE_MESSAGE_LEN == QUOTE_TAG.len() + 8 + 32 + 32);

/// **SIMULATION.** The measurement of some bytes, such as a signer's
/// binary: H(`VME/v1/sim-measure` ‖ bytes).
#[must_use]
pub fn measure(bytes: &[u8]) -> Hash {
    merkle::hash(&[MEASURE_TAG, bytes])
}

/// **SIMULATION.** A simulated vendor's statement that `signer` runs code
/// with `measurement`, for one deployment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quote {
    /// The root signer's public key.
    pub signer: [u8; 32],
    /// The measurement of the code the signer is said to run.
    pub measurement: Hash,
    /// The simulated vendor's signature over [`quote_message`].
    pub sig: Sig,
}

/// The bytes the simulated vendor signs: tag, deployment id (u64
/// little-endian), signer key, measurement.
#[must_use]
pub fn quote_message(
    deployment_id: u64,
    signer: &[u8; 32],
    measurement: &Hash,
) -> [u8; QUOTE_MESSAGE_LEN] {
    auth::message(&[QUOTE_TAG, &deployment_id.to_le_bytes(), signer, measurement])
}

/// **SIMULATION, TEST ONLY.** Makes a quote with a simulated vendor's key.
#[cfg(any(test, feature = "test-keys"))]
#[must_use]
pub fn sign_quote(
    vendor: &SigningKey,
    deployment_id: u64,
    signer: [u8; 32],
    measurement: Hash,
) -> Quote {
    let sig = Sig(vendor
        .sign(&quote_message(deployment_id, &signer, &measurement))
        .to_bytes());
    Quote {
        signer,
        measurement,
        sig,
    }
}

/// **SIMULATION.** Is `q` signed by `vendor` for `deployment_id`?
#[must_use]
pub fn check_quote(vendor: &VerifyingKey, deployment_id: u64, q: &Quote) -> bool {
    auth::verify(
        vendor,
        &quote_message(deployment_id, &q.signer, &q.measurement),
        &q.sig,
    )
}

/// **SIMULATION.** For each root signer: does a quote validly signed by
/// `vendor` name an allowed measurement? The vendor's own key never counts.
#[must_use]
pub fn admitted(
    signers: &[[u8; 32]; ROOT_SIGNERS],
    deployment_id: u64,
    vendor: &VerifyingKey,
    allow: &BTreeSet<Hash>,
    quotes: &[Quote],
) -> [bool; ROOT_SIGNERS] {
    signers.map(|key| {
        key != vendor.to_bytes()
            && quotes.iter().any(|q| {
                q.signer == key
                    && allow.contains(&q.measurement)
                    && check_quote(vendor, deployment_id, q)
            })
    })
}

/// Parses an allow-list of 64-hex-digit measurements, one per line, skipping
/// blank and `#` lines. The error is the first bad line's number.
pub fn parse_allow_list(text: &str) -> Result<BTreeSet<Hash>, u64> {
    let mut set = BTreeSet::new();
    for (n, line) in (1u64..).zip(text.lines()) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        set.insert(parse_hex32(line).ok_or(n)?);
    }
    Ok(set)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::test_keys;

    #[test]
    fn a_quote_binds_deployment_signer_and_measurement_to_the_vendor() {
        let vendor = test_keys::sim_vendor();
        let v = vendor.verifying_key();
        let signer = test_keys::signer(0).verifying_key().to_bytes();
        let m = measure(b"build 1");
        let q = sign_quote(&vendor, 7, signer, m);
        assert!(check_quote(&v, 7, &q));
        // Another vendor, deployment, signer, measurement or signature
        // fails.
        assert!(!check_quote(&test_keys::signer(1).verifying_key(), 7, &q));
        assert!(!check_quote(&v, 8, &q));
        let other = test_keys::signer(1).verifying_key().to_bytes();
        assert!(!check_quote(&v, 7, &Quote { signer: other, ..q }));
        let measurement = measure(b"build 2");
        assert!(!check_quote(&v, 7, &Quote { measurement, ..q }));
        let mut sig = q.sig;
        sig.0[0] ^= 1;
        assert!(!check_quote(&v, 7, &Quote { sig, ..q }));
    }

    #[test]
    fn only_listed_validly_quoted_signers_other_than_the_vendor_are_admitted() {
        let vendor = test_keys::sim_vendor();
        let v = vendor.verifying_key();
        let keys = [0, 1, 2].map(|i| test_keys::signer(i).verifying_key().to_bytes());
        let (good, bad) = (measure(b"good"), measure(b"bad"));
        let allow = BTreeSet::from([good]);
        let quotes = [
            sign_quote(&vendor, 7, keys[0], good),
            sign_quote(&vendor, 7, keys[1], bad),
            sign_quote(&test_keys::signer(3), 7, keys[2], good),
        ];
        assert_eq!(
            admitted(&keys, 7, &v, &allow, &quotes),
            [true, false, false]
        );
        // Another deployment admits nobody; no quotes admit nobody.
        assert_eq!(admitted(&keys, 8, &v, &allow, &quotes), [false; 3]);
        assert_eq!(admitted(&keys, 7, &v, &allow, &[]), [false; 3]);
        // A signer holding the vendor key cannot admit itself.
        let own = [v.to_bytes(), keys[1], keys[2]];
        let selfq = [sign_quote(&vendor, 7, own[0], good)];
        assert_eq!(admitted(&own, 7, &v, &allow, &selfq), [false; 3]);
    }

    #[test]
    fn measurements_are_tagged_hashes() {
        assert_eq!(measure(b"x"), merkle::hash(&[MEASURE_TAG, b"x"]));
        assert_ne!(measure(b"x"), measure(b"y"));
        assert_ne!(measure(b"x"), merkle::hash(&[b"x"]));
    }

    #[test]
    fn allow_lists_take_one_measurement_per_line() {
        let m = measure(b"m");
        let h: String = m.iter().map(|b| format!("{b:02x}")).collect();
        let text = format!("# comment\n\n  {h}  \r\n{}\n", h.to_uppercase());
        assert_eq!(parse_allow_list(&text), Ok(BTreeSet::from([m])));
        assert_eq!(parse_allow_list(&format!("{h}\nnope\n")), Err(2));
        assert_eq!(parse_allow_list(""), Ok(BTreeSet::new()));
    }
}
