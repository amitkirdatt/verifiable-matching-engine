//! **SIMULATION.** Which root signers count toward the 2-of-3 threshold under
//! the simulated allow-list. Not attestation; no TEE or hardware guarantee.

use std::collections::BTreeSet;

use ed25519_dalek::{Signature, VerifyingKey};
use vme_engine::codec::decode_quotes;
use vme_engine::merkle::Hash;
use vme_engine::sim::Quote;
use vme_engine::{DecodeError, ROOT_SIGNERS};

use crate::verify::hex;

/// The quote message's tag.
const QUOTE_TAG: &[u8; 17] = b"VME/v1/sim-quote\0";
/// Length of the quote message: tag, deployment id, signer key,
/// measurement.
pub const QUOTE_MESSAGE_LEN: usize = 89;
const _: () = assert!(QUOTE_MESSAGE_LEN == QUOTE_TAG.len() + 8 + 32 + 32);

/// The bytes the simulated vendor signs, encoded here independently of the
/// engine.
#[must_use]
pub fn quote_message(
    deployment_id: u64,
    signer: &[u8; 32],
    measurement: &Hash,
) -> [u8; QUOTE_MESSAGE_LEN] {
    let mut m = [0u8; QUOTE_MESSAGE_LEN];
    let (tag, rest) = m.split_at_mut(QUOTE_TAG.len());
    tag.copy_from_slice(QUOTE_TAG);
    let (dep, rest) = rest.split_at_mut(8);
    dep.copy_from_slice(&deployment_id.to_le_bytes());
    let (key, meas) = rest.split_at_mut(32);
    key.copy_from_slice(signer);
    meas.copy_from_slice(measurement);
    m
}

/// What to check about the signers' simulated measurements.
#[derive(Clone, Copy, Debug)]
pub struct SimCheck<'a> {
    /// The simulated vendor's public key, obtained out of band. The
    /// command line checks it is a valid strict key.
    pub vendor: VerifyingKey,
    /// The measurements allowed to sign roots.
    pub allow: &'a BTreeSet<Hash>,
    /// The quote file's bytes (`VMEQ`).
    pub quotes: &'a [u8],
}

/// Whether one root signer counts toward the threshold, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// A quote by the vendor names an allowed measurement.
    Admitted(Hash),
    /// No quote names this signer.
    NoQuote,
    /// Its quote is not validly signed by the vendor key for this
    /// deployment.
    BadQuote,
    /// Its quote is valid, but the measurement is not on the allow-list.
    NotListed(Hash),
    /// Its key is the vendor key.
    IsVendor,
}

impl Admission {
    /// Does this signer count toward the threshold?
    #[must_use]
    pub fn admitted(&self) -> bool {
        matches!(self, Admission::Admitted(_))
    }

    /// One line, for people.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Admission::Admitted(m) => format!("admitted (measurement {})", hex(m)),
            Admission::NoQuote => "not admitted: no quote".into(),
            Admission::BadQuote => {
                "not admitted: quote not signed by the vendor key for this deployment".into()
            }
            Admission::NotListed(m) => {
                format!("not admitted: measurement {} not on the allow-list", hex(m))
            }
            Admission::IsVendor => "not admitted: its key is the vendor key".into(),
        }
    }
}

/// Is `q` validly signed by `vendor` for `deployment_id`?
fn quote_ok(vendor: &VerifyingKey, deployment_id: u64, q: &Quote) -> bool {
    vendor
        .verify_strict(
            &quote_message(deployment_id, &q.signer, &q.measurement),
            &Signature::from_bytes(&q.sig.0),
        )
        .is_ok()
}

/// Decides, for each of the header's root signers, whether it counts,
/// ignoring quotes for other keys. Fails if the quote file does not decode.
pub fn admit(
    signers: &[[u8; 32]; ROOT_SIGNERS],
    deployment_id: u64,
    check: &SimCheck<'_>,
) -> Result<[Admission; ROOT_SIGNERS], DecodeError> {
    let quotes = decode_quotes(check.quotes)?;
    let vendor = check.vendor;
    Ok(signers.map(|key| {
        if key == vendor.to_bytes() {
            return Admission::IsVendor;
        }
        let Some(q) = quotes.iter().find(|q| q.signer == key) else {
            return Admission::NoQuote;
        };
        if !quote_ok(&vendor, deployment_id, q) {
            Admission::BadQuote
        } else if check.allow.contains(&q.measurement) {
            Admission::Admitted(q.measurement)
        } else {
            Admission::NotListed(q.measurement)
        }
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use vme_engine::codec::encode_quotes;
    use vme_engine::sim::{measure, sign_quote};
    use vme_engine::test_keys;

    const DEP: u64 = 7;

    fn signers() -> [[u8; 32]; 3] {
        [0, 1, 2].map(|i| test_keys::signer(i).verifying_key().to_bytes())
    }

    /// The quote message, byte for byte as specified, matches what the
    /// engine's simulated vendor signs.
    #[test]
    fn the_quote_message_is_the_spec_bytes() {
        let m = quote_message(0x0102_0304_0506_0708, &[0xaa; 32], &[0xbb; 32]);
        let mut want = b"VME/v1/sim-quote\0".to_vec();
        want.extend([8, 7, 6, 5, 4, 3, 2, 1]);
        want.extend([0xaa; 32]);
        want.extend([0xbb; 32]);
        assert_eq!(m.as_slice(), want.as_slice());
        let vendor = test_keys::sim_vendor();
        let q = sign_quote(&vendor, DEP, [0xaa; 32], [0xbb; 32]);
        assert!(quote_ok(&vendor.verifying_key(), DEP, &q));
        assert!(!quote_ok(&vendor.verifying_key(), DEP + 1, &q));
    }

    #[test]
    fn only_a_vendor_quote_with_a_listed_measurement_admits() {
        let [s0, s1, s2] = signers();
        let vendor = test_keys::sim_vendor();
        let good = measure(b"good build");
        let bad = measure(b"other build");
        // Signer 1's quote is signed by a key that is not the vendor's.
        let quotes = [
            sign_quote(&vendor, DEP, s0, good),
            sign_quote(&test_keys::signer(3), DEP, s1, good),
            sign_quote(&vendor, DEP, s2, bad),
        ];
        let bytes = encode_quotes(&quotes).unwrap();
        let allow = BTreeSet::from([good]);
        let check = SimCheck {
            vendor: vendor.verifying_key(),
            allow: &allow,
            quotes: &bytes,
        };
        assert_eq!(
            admit(&signers(), DEP, &check).unwrap(),
            [
                Admission::Admitted(good),
                Admission::BadQuote,
                Admission::NotListed(bad)
            ]
        );
        // The same quotes for another deployment, or under another vendor
        // key, admit nobody.
        assert!(admit(&signers(), DEP + 1, &check)
            .unwrap()
            .iter()
            .all(|x| *x == Admission::BadQuote));
        let other = SimCheck {
            vendor: test_keys::liquidator().verifying_key(),
            ..check
        };
        assert!(admit(&signers(), DEP, &other)
            .unwrap()
            .iter()
            .all(|x| *x == Admission::BadQuote));
        // A signer holding the vendor key is never admitted.
        let as_vendor = SimCheck {
            vendor: test_keys::signer(0).verifying_key(),
            ..check
        };
        assert_eq!(
            admit(&signers(), DEP, &as_vendor).unwrap()[0],
            Admission::IsVendor
        );
        // A quote for a key that is not a root signer is ignored; a signer
        // without a quote is not admitted.
        let outsider = test_keys::signer(3).verifying_key().to_bytes();
        let two = [
            sign_quote(&vendor, DEP, s0, good),
            sign_quote(&vendor, DEP, outsider, good),
        ];
        let bytes = encode_quotes(&two).unwrap();
        let a = admit(
            &signers(),
            DEP,
            &SimCheck {
                quotes: &bytes,
                ..check
            },
        )
        .unwrap();
        assert_eq!(
            a,
            [
                Admission::Admitted(good),
                Admission::NoQuote,
                Admission::NoQuote
            ]
        );
        // A file that does not decode is an error.
        assert!(admit(
            &signers(),
            DEP,
            &SimCheck {
                quotes: b"VMEQ",
                ..check
            }
        )
        .is_err());
    }
}
