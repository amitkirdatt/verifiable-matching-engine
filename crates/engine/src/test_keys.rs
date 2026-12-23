//! **TEST ONLY.** Signing keys from fixed, public seeds: anyone can
//! recompute them, so never use them for anything real.

use std::collections::BTreeMap;

use ed25519_dalek::SigningKey;

use crate::auth::{Domain, Header};
use crate::types::{AccountId, Config};

/// Seed: a 24-byte label, then the account id (little-endian).
fn seed(label: &[u8; 24], n: u64) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (dst, src) in s.iter_mut().zip(label.iter().chain(n.to_le_bytes().iter())) {
        *dst = *src;
    }
    s
}

/// TEST ONLY: the signing key of `account`.
#[must_use]
pub fn account(account: u64) -> SigningKey {
    SigningKey::from_bytes(&seed(b"VME-TEST-ONLY-ACCOUNT-KY", account))
}

/// TEST ONLY: the liquidator's signing key.
#[must_use]
pub fn liquidator() -> SigningKey {
    SigningKey::from_bytes(&seed(b"VME-TEST-ONLY-LIQUIDATOR", 0))
}

/// TEST ONLY: root signer `i`'s signing key (signers 0, 1 and 2).
#[must_use]
pub fn signer(i: u64) -> SigningKey {
    SigningKey::from_bytes(&seed(b"VME-TEST-ONLY-ROOTSIGNER", i))
}

/// TEST ONLY, SIMULATION: the simulated attestation vendor's key.
#[must_use]
pub fn sim_vendor() -> SigningKey {
    SigningKey::from_bytes(&seed(b"VME-TEST-ONLY-SIM-VENDOR", 0))
}

/// TEST ONLY: a header that registers `accounts` with their test keys and
/// names the test liquidator and root signer keys.
#[must_use]
pub fn header(config: Config, domain: Domain, accounts: &[u64]) -> Header {
    let accounts: BTreeMap<AccountId, [u8; 32]> = accounts
        .iter()
        .map(|a| (AccountId(*a), account(*a).verifying_key().to_bytes()))
        .collect();
    Header {
        config,
        domain,
        liquidator: liquidator().verifying_key().to_bytes(),
        signers: [0, 1, 2].map(|i| signer(i).verifying_key().to_bytes()),
        accounts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_fixed_and_distinct() {
        assert_eq!(account(1).to_bytes(), account(1).to_bytes());
        assert_ne!(account(1).to_bytes(), account(2).to_bytes());
        assert_ne!(account(0).to_bytes(), liquidator().to_bytes());
        let mut all = vec![
            account(0).to_bytes(),
            account(1).to_bytes(),
            liquidator().to_bytes(),
            sim_vendor().to_bytes(),
        ];
        all.extend((0..4).map(|i| signer(i).to_bytes()));
        let n = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), n);
    }
}
