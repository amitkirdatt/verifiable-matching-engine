//! The hash chain over both logs, signed commits after each checkpoint,
//! inclusion proofs, and what has become of each fill.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signer as _, SigningKey};

use crate::auth::{self, Domain, ValidHeader};
use crate::engine::Engine;
use crate::event::{OutputEvent, OutputRecord, RevertReason, Sig};
use crate::leaf::{self, Answer, LeafKey, Proof};
use crate::merkle::{self, Hash};
use crate::types::FillId;

/// Domain tag for the chain's first link, over the input log's header.
pub(crate) const HEADER_TAG: &[u8] = b"VME/v1/header\0";
/// Domain tag for a chain link.
pub(crate) const CHAIN_TAG: &[u8] = b"VME/v1/chain\0";
/// Domain tag for the hash of one input record's bytes.
pub(crate) const IN_TAG: &[u8] = b"VME/v1/in\0";
/// Domain tag for the hash of the output records one input caused.
pub(crate) const OUT_TAG: &[u8] = b"VME/v1/out\0";
/// Domain tag for the commit each root signer signs.
pub(crate) const ROOT_TAG: &[u8] = b"VME/v3/root\0";

/// Length of a signed root message: tag, domain, input seq, checkpoint,
/// leaf count, root and chain head.
pub(crate) const ROOT_MESSAGE_LEN: usize = 116;
const _: () = assert!(ROOT_TAG.len() + 2 * 8 + 3 * 8 + 2 * 32 == ROOT_MESSAGE_LEN);

// ------------------------------------------------------------- the chain

/// The chain's first link: commits to the input log's exact header bytes
/// (config, domain, every key), from the magic to the last registry entry.
#[must_use]
pub fn genesis(header_bytes: &[u8]) -> Hash {
    merkle::hash(&[HEADER_TAG, header_bytes])
}

/// The next link: covers the previous link, one input record's exact bytes
/// and the encoded output records it caused.
#[must_use]
pub fn link(prev: &Hash, input: &[u8], output: &[u8]) -> Hash {
    let i = merkle::hash(&[IN_TAG, input]);
    let o = merkle::hash(&[OUT_TAG, output]);
    merkle::hash(&[CHAIN_TAG, prev, &i, &o])
}

// ------------------------------------------------------------ the commit

/// What each root signer signs after each checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commit {
    /// Sequence number of the `Checkpoint` input the commit follows.
    /// Commits are in strictly increasing input order.
    pub input_seq: u64,
    /// That checkpoint's number.
    pub checkpoint: u64,
    /// Number of leaves in the tree.
    pub leaf_count: u64,
    /// Merkle root over the engine's leaves after that input.
    pub root: Hash,
    /// Chain head after that input and its outputs.
    pub chain_head: Hash,
}

/// A commit with one root signer's signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignedCommit {
    /// What was signed.
    pub commit: Commit,
    /// Ed25519 signature over the root message.
    pub sig: Sig,
}

/// The checkpoint an input's outputs number, if any: replay commits after it.
#[must_use]
pub(crate) fn checkpoint_of(outputs: &[OutputRecord]) -> Option<u64> {
    outputs.iter().find_map(|r| match r.event {
        OutputEvent::Checkpointed { checkpoint } => Some(checkpoint),
        _ => None,
    })
}

/// The root over every leaf of `engine`, and the number of leaves, from
/// its kept tree.
pub fn engine_root(engine: &mut Engine) -> (Hash, u64) {
    engine.root()
}

/// The same root, rebuilt from every leaf without the kept tree.
#[must_use]
pub fn full_root(engine: &Engine) -> (Hash, u64) {
    leaf::root_of_leaves(|f| engine.for_each_leaf(f))
}

/// The exact bytes every root signer signs: tag, domain, then every field of
/// the commit, fixed width.
#[must_use]
pub(crate) fn root_message(domain: Domain, c: &Commit) -> [u8; ROOT_MESSAGE_LEN] {
    let Commit {
        input_seq,
        checkpoint,
        leaf_count,
        root,
        chain_head,
    } = c;
    auth::message(&[
        ROOT_TAG,
        &domain.deployment_id.to_le_bytes(),
        &domain.market_id.to_le_bytes(),
        &input_seq.to_le_bytes(),
        &checkpoint.to_le_bytes(),
        &leaf_count.to_le_bytes(),
        root,
        chain_head,
    ])
}

/// Signs a commit. Ed25519 signing is deterministic.
#[must_use]
pub fn sign_commit(key: &SigningKey, domain: Domain, commit: Commit) -> SignedCommit {
    let sig = Sig(key.sign(&root_message(domain, &commit)).to_bytes());
    SignedCommit { commit, sig }
}

/// Which of the header's root signers signed `s`, by index, with strict
/// verification; `None` if none did.
#[must_use]
pub fn commit_signer(header: &ValidHeader, s: &SignedCommit) -> Option<usize> {
    let keys = header.keys();
    let msg = root_message(keys.domain(), &s.commit);
    keys.signers()
        .iter()
        .position(|k| auth::verify(k, &msg, &s.sig))
}

/// The distinct root signers, by index, that signed exactly `commit`
/// somewhere in `logs`.
#[must_use]
pub fn signers_of(
    header: &ValidHeader,
    logs: &[Vec<SignedCommit>],
    commit: &Commit,
) -> BTreeSet<usize> {
    logs.iter()
        .flatten()
        .filter(|s| s.commit == *commit)
        .filter_map(|s| commit_signer(header, s))
        .collect()
}

// ------------------------------------------------------------ the proofs

/// A proof that a key's leaf is, or is not, in the tree of the commit made
/// after input `input_seq`. An account leaf carries both its live and
/// settled balances.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    /// The commit's input sequence number.
    pub input_seq: u64,
    /// The key and its walk to the root.
    pub proof: Proof,
}

impl InclusionProof {
    /// Checks the proof against a commit and says what it shows.
    #[must_use]
    pub fn check(&self, c: &Commit) -> Option<Answer<'_>> {
        if self.input_seq != c.input_seq {
            return None;
        }
        self.proof.check(&c.root)
    }
}

/// The proof for `key`, for the commit after input `input_seq`, from the
/// engine's tree as that commit left it. `None` if the state changed since.
#[must_use]
pub fn prove(engine: &Engine, input_seq: u64, key: LeafKey) -> Option<InclusionProof> {
    let proof = engine.prove(key)?;
    Some(InclusionProof { input_seq, proof })
}

// ---------------------------------------------------------- the standing

/// What became of one fill, judged from the whole output log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// Finalized at this input.
    Final {
        /// The `Finalize` input's sequence number.
        at_seq: u64,
    },
    /// Neither finalized nor rolled back yet.
    Pending,
    /// Rolled back at this input.
    RolledBack {
        /// The input's sequence number.
        at_seq: u64,
        /// Why.
        reason: RevertReason,
    },
}

/// What became of each fill made in the output log.
#[must_use]
pub fn standings(output: &[OutputRecord]) -> BTreeMap<FillId, Standing> {
    let mut all = BTreeMap::new();
    for r in output {
        let (fill, s) = match r.event {
            OutputEvent::Trade(t) => (t.fill, Standing::Pending),
            OutputEvent::FillFinalized { fill } => (
                fill,
                Standing::Final {
                    at_seq: r.input_seq,
                },
            ),
            OutputEvent::FillRolledBack { fill, reason } => {
                let at_seq = r.input_seq;
                (fill, Standing::RolledBack { at_seq, reason })
            }
            _ => continue,
        };
        all.insert(fill, s);
    }
    all
}

/// What became of `fill`; `None` if the output log never made it.
#[must_use]
pub fn standing(output: &[OutputRecord], fill: FillId) -> Option<Standing> {
    standings(output).get(&fill).copied()
}

/// Why a commit is not certified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotCertified {
    /// Replay gives no commit after this input.
    NoCommit,
    /// Root signer `signer` signed another commit for the same input, in
    /// log `log`.
    Different {
        /// Index of the log in the list given.
        log: usize,
        /// The signer's index in the header.
        signer: usize,
    },
    /// Fewer than [`auth::ROOT_THRESHOLD`] distinct signers that count
    /// signed it.
    TooFew {
        /// Every signer that signed it.
        signed: BTreeSet<usize>,
        /// Those of them that count.
        counted: BTreeSet<usize>,
    },
}

/// Is `commit` signed by at least [`auth::ROOT_THRESHOLD`] distinct counting
/// signers, none of which signed another commit for the same input?
pub fn certification(
    header: &ValidHeader,
    logs: &[Vec<SignedCommit>],
    counts: &[bool; auth::ROOT_SIGNERS],
    commit: &Commit,
) -> Result<BTreeSet<usize>, NotCertified> {
    for (log, l) in logs.iter().enumerate() {
        let other = l
            .iter()
            .filter(|s| s.commit.input_seq == commit.input_seq && s.commit != *commit);
        if let Some(signer) = other.filter_map(|s| commit_signer(header, s)).next() {
            return Err(NotCertified::Different { log, signer });
        }
    }
    let signed = signers_of(header, logs, commit);
    let counted: BTreeSet<usize> = signed
        .iter()
        .copied()
        .filter(|i| counts.get(*i).copied().unwrap_or(false))
        .collect();
    if counted.len() < auth::ROOT_THRESHOLD {
        return Err(NotCertified::TooFew { signed, counted });
    }
    Ok(counted)
}

/// What became of a fill, counting only decisions a certified commit
/// covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertifiedStanding {
    /// Nothing decided it yet.
    Pending,
    /// Decided, and the commit after input `commit_seq`, the first certified
    /// one at or after the deciding input, covers it.
    Decided {
        /// What was decided.
        standing: Standing,
        /// The covering commit's input sequence number.
        commit_seq: u64,
    },
    /// Decided, and no commit comes at or after the deciding input yet.
    NotCommitted(Standing),
    /// Decided, and commits come after, but none of them is certified.
    Uncertified(Standing),
}

/// The standing of each of `fills` (`None` for one never made), from
/// replay's `output` and `commits`, checked against the signed `logs`.
#[must_use]
pub fn certified_standings(
    header: &ValidHeader,
    output: &[OutputRecord],
    commits: &[Commit],
    logs: &[Vec<SignedCommit>],
    counts: &[bool; auth::ROOT_SIGNERS],
    fills: &[FillId],
) -> Vec<Option<CertifiedStanding>> {
    let all = standings(output);
    // For each commit, the first certified one at or after it.
    let mut next_certified: Vec<Option<u64>> = vec![None; commits.len()];
    let mut next = None;
    for (c, slot) in commits.iter().zip(next_certified.iter_mut()).rev() {
        if certification(header, logs, counts, c).is_ok() {
            next = Some(c.input_seq);
        }
        *slot = next;
    }
    let resolve = |s: Standing| {
        let deciding = match s {
            Standing::Pending => return CertifiedStanding::Pending,
            Standing::Final { at_seq } | Standing::RolledBack { at_seq, .. } => at_seq,
        };
        let first = commits.partition_point(|c| c.input_seq < deciding);
        match next_certified.get(first) {
            None => CertifiedStanding::NotCommitted(s),
            Some(None) => CertifiedStanding::Uncertified(s),
            Some(Some(commit_seq)) => CertifiedStanding::Decided {
                standing: s,
                commit_seq: *commit_seq,
            },
        }
    };
    fills
        .iter()
        .map(|f| all.get(f).copied().map(resolve))
        .collect()
}

/// Commit unit tests.
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::test_keys;
    use crate::test_util::{config, DOMAIN};

    #[test]
    fn every_tag_is_distinct_and_no_tag_prefixes_another() {
        let tags = [
            auth::ORDER_TAG,
            auth::CANCEL_TAG,
            merkle::LEAF_TAG,
            merkle::NODE_TAG,
            merkle::EMPTY_TAG,
            merkle::KEY_TAG,
            HEADER_TAG,
            CHAIN_TAG,
            IN_TAG,
            OUT_TAG,
            ROOT_TAG,
            crate::sim::MEASURE_TAG,
            crate::sim::QUOTE_TAG,
        ];
        for (i, a) in tags.iter().enumerate() {
            assert_eq!(a.last(), Some(&0));
            // Every tag is v1 except the node and empty tags (v2) and the
            // leaf and root tags (v3).
            let want: &[u8] = if std::ptr::eq(*a, merkle::LEAF_TAG) || std::ptr::eq(*a, ROOT_TAG) {
                b"VME/v3/"
            } else if std::ptr::eq(*a, merkle::NODE_TAG) || std::ptr::eq(*a, merkle::EMPTY_TAG) {
                b"VME/v2/"
            } else {
                b"VME/v1/"
            };
            assert!(a.starts_with(want));
            for (j, b) in tags.iter().enumerate() {
                if i != j {
                    assert!(!b.starts_with(a), "{a:?} prefixes {b:?}");
                }
            }
        }
    }

    #[test]
    fn chain_links_cover_each_part_separately() {
        let p = genesis(b"header");
        let base = link(&p, b"in", b"out");
        assert_ne!(genesis(b"header2"), p);
        assert_ne!(link(&genesis(b"x"), b"in", b"out"), base);
        assert_ne!(link(&p, b"in2", b"out"), base);
        assert_ne!(link(&p, b"in", b"out2"), base);
        // Bytes moved between the input and the output change the link.
        assert_ne!(link(&p, b"ino", b"ut"), base);
        assert_ne!(link(&p, b"", b"inout"), link(&p, b"inout", b""));
        // Order matters.
        assert_ne!(
            link(&link(&p, b"a", b""), b"b", b""),
            link(&link(&p, b"b", b""), b"a", b"")
        );
    }

    fn commit() -> Commit {
        Commit {
            input_seq: 40,
            checkpoint: 3,
            leaf_count: 9,
            root: [5; 32],
            chain_head: [6; 32],
        }
    }

    #[test]
    fn the_root_message_covers_every_field() {
        let c = commit();
        let m = root_message(DOMAIN, &c);
        assert!(m.starts_with(ROOT_TAG));
        let changed = [
            Commit { input_seq: 41, ..c },
            Commit { checkpoint: 4, ..c },
            Commit {
                leaf_count: 10,
                ..c
            },
            Commit { root: [7; 32], ..c },
            Commit {
                chain_head: [7; 32],
                ..c
            },
        ];
        for other in changed {
            assert_ne!(root_message(DOMAIN, &other), m, "{other:?}");
        }
        let d1 = Domain {
            deployment_id: DOMAIN.deployment_id + 1,
            ..DOMAIN
        };
        let d2 = Domain {
            market_id: DOMAIN.market_id + 1,
            ..DOMAIN
        };
        assert_ne!(root_message(d1, &c), m);
        assert_ne!(root_message(d2, &c), m);
    }

    #[test]
    fn commits_verify_only_with_a_signer_key() {
        let header = test_keys::header(config(0, Default::default()), DOMAIN, &[1, 2])
            .validate()
            .unwrap();
        for i in 0..3 {
            let s = sign_commit(&test_keys::signer(i), DOMAIN, commit());
            assert_eq!(commit_signer(&header, &s), usize::try_from(i).ok());
        }
        let s = sign_commit(&test_keys::signer(0), DOMAIN, commit());
        let check_commit = |h: &ValidHeader, s: &SignedCommit| commit_signer(h, s).is_some();
        // Deterministic: the same commit and key give the same signature.
        assert_eq!(sign_commit(&test_keys::signer(0), DOMAIN, commit()), s);
        // Another commit, a bit flipped in the signature, another key, or
        // another domain.
        let other = SignedCommit {
            commit: Commit {
                input_seq: 1,
                ..commit()
            },
            ..s
        };
        assert!(!check_commit(&header, &other));
        for i in 0..64 {
            let mut bad = s;
            bad.sig.0[i] ^= 1;
            assert!(!check_commit(&header, &bad));
        }
        for key in [
            test_keys::liquidator(),
            test_keys::account(1),
            test_keys::signer(3),
            test_keys::sim_vendor(),
        ] {
            assert!(!check_commit(&header, &sign_commit(&key, DOMAIN, commit())));
        }
        let elsewhere = Domain {
            market_id: 99,
            ..DOMAIN
        };
        let s2 = sign_commit(&test_keys::signer(0), elsewhere, commit());
        assert!(!check_commit(&header, &s2));
    }

    /// Distinct signers of exactly this commit count, in any log; a key
    /// never counts twice, and other commits or keys do not count.
    #[test]
    fn signers_are_counted_once_each_and_only_for_the_same_commit() {
        let header = test_keys::header(config(0, Default::default()), DOMAIN, &[1, 2])
            .validate()
            .unwrap();
        let c = commit();
        let other = Commit {
            root: [0xee; 32],
            ..c
        };
        let by = |i: u64, c: Commit| sign_commit(&test_keys::signer(i), DOMAIN, c);
        let set = |logs: &[Vec<SignedCommit>]| signers_of(&header, logs, &c);
        assert!(set(&[]).is_empty());
        assert_eq!(set(&[vec![by(0, c)]]), BTreeSet::from([0]));
        // The same signer twice, in one log or two, counts once.
        assert_eq!(set(&[vec![by(0, c), by(0, c)], vec![by(0, c)]]).len(), 1);
        assert_eq!(
            set(&[vec![by(0, c)], vec![by(2, c)]]),
            BTreeSet::from([0, 2])
        );
        // A different commit, or an outside key, does not count.
        assert_eq!(
            set(&[vec![by(0, c)], vec![by(1, other), by(3, c)]]).len(),
            1
        );
        assert_eq!(set(&[vec![by(0, c), by(1, c), by(2, c)]]).len(), 3);
    }
}
