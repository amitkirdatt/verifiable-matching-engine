//! SHA-256 sparse Merkle tree over 256-bit paths. A subtree with one leaf
//! is that leaf's hash and an empty subtree is one constant.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::sync::LazyLock;

use sha2::{Digest, Sha256};

use crate::par;

/// A SHA-256 output.
pub type Hash = [u8; 32];

/// Where a leaf sits: the hash of its key, read from the top bit down.
pub type Path = [u8; 32];

/// Domain tag for a leaf hash.
pub(crate) const LEAF_TAG: &[u8] = b"VME/v3/leaf\0";
/// Domain tag for an internal node hash.
pub(crate) const NODE_TAG: &[u8] = b"VME/v2/node\0";
/// Domain tag for an empty subtree.
pub(crate) const EMPTY_TAG: &[u8] = b"VME/v2/empty\0";
/// Domain tag for a leaf key's path.
pub(crate) const KEY_TAG: &[u8] = b"VME/v1/key\0";

/// Bits in a path, and the most siblings a proof can have.
pub(crate) const DEPTH: usize = 256;

/// SHA-256 of the concatenation of `parts`.
#[must_use]
pub(crate) fn hash(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Hash of a leaf's encoded bytes.
#[must_use]
pub(crate) fn leaf_hash(leaf: &[u8]) -> Hash {
    hash(&[LEAF_TAG, leaf])
}

/// Hash of an internal node.
#[must_use]
pub(crate) fn node_hash(left: &Hash, right: &Hash) -> Hash {
    hash(&[NODE_TAG, left, right])
}

static EMPTY: LazyLock<Hash> = LazyLock::new(|| hash(&[EMPTY_TAG]));

/// Hash of an empty subtree, and the root of an empty tree.
#[must_use]
pub(crate) fn empty_root() -> Hash {
    *EMPTY
}

/// Path of a leaf key's encoded bytes.
#[must_use]
pub(crate) fn key_path(key: &[u8]) -> Path {
    hash(&[KEY_TAG, key])
}

/// Bit `d` of `p`, counting from the top bit of the first byte.
fn bit(p: &Path, d: usize) -> bool {
    p.get(d >> 3).is_some_and(|b| (b >> (7 ^ (d & 7))) & 1 == 1)
}

/// `p` with bits `d` and below set to 1 if `ones`, else to 0.
fn masked(p: &Path, d: usize, ones: bool) -> Path {
    let mut out = *p;
    for (i, byte) in out.iter_mut().enumerate() {
        let kept = d.saturating_sub(i << 3);
        if kept < 8 {
            let keep = !(0xff_u8 >> kept);
            *byte = if ones { *byte | !keep } else { *byte & keep };
        }
    }
    out
}

/// The prefix of the child at depth `d + 1` on side `one`, below `p`'s
/// node at depth `d`.
fn child(p: &Path, d: usize, one: bool) -> Path {
    let mut out = masked(p, d, false);
    if one {
        if let Some(b) = out.get_mut(d >> 3) {
            *b |= 0x80 >> (d & 7);
        }
    }
    out
}

/// How many leading bits `a` and `b` share.
fn common_bits(a: &Path, b: &Path) -> usize {
    for (i, (x, y)) in a.iter().zip(b).enumerate() {
        let diff = x ^ y;
        if diff != 0 {
            return (i << 3) | usize::try_from(diff.leading_zeros()).unwrap_or(0);
        }
    }
    DEPTH
}

/// The tree, kept up to date one leaf at a time. Each leaf carries a key
/// `K` so a proof can name the leaf it ends at.
#[derive(Clone, Debug)]
pub(crate) struct Tree<K> {
    leaves: BTreeMap<Path, (K, Hash)>,
    /// Every subtree with leaves on both sides, by (depth, prefix).
    nodes: BTreeMap<(u8, Path), Hash>,
}

impl<K> Default for Tree<K> {
    fn default() -> Self {
        Tree {
            leaves: BTreeMap::new(),
            nodes: BTreeMap::new(),
        }
    }
}

impl<K: Copy> Tree<K> {
    /// Number of leaves.
    #[must_use]
    pub fn len(&self) -> u64 {
        u64::try_from(self.leaves.len()).unwrap_or(u64::MAX)
    }

    /// The root.
    #[must_use]
    pub fn root(&self) -> Hash {
        self.subtree(0, &[0; 32])
    }

    /// Up to two leaves of the subtree at depth `d` that holds `p`.
    fn first_two(&self, d: usize, p: &Path) -> (Option<&(K, Hash)>, bool) {
        let mut it = self
            .leaves
            .range(masked(p, d, false)..=masked(p, d, true))
            .map(|(_, v)| v);
        let first = it.next();
        (first, it.next().is_some())
    }

    /// Hash of the subtree at depth `d` that holds `p`, and its leaf
    /// count up to 2.
    fn subtree_count(&self, d: usize, p: &Path) -> (Hash, u8) {
        let prefix = masked(p, d, false);
        let node = u8::try_from(d)
            .ok()
            .and_then(|d8| self.nodes.get(&(d8, prefix)));
        if let Some(h) = node {
            return (*h, 2);
        }
        let mut it = self.leaves.range(prefix..=masked(p, d, true));
        let (Some((lo, (_, lh))), last) = (it.next(), it.next_back()) else {
            return (empty_root(), 0);
        };
        let Some((hi, _)) = last else {
            return (*lh, 1);
        };
        // The two-child node lies where the lowest and highest leaves part.
        let b = common_bits(lo, hi);
        let node = u8::try_from(b)
            .ok()
            .and_then(|b8| self.nodes.get(&(b8, masked(lo, b, false))));
        let Some(mut h) = node.copied() else {
            debug_assert!(false, "a subtree of two leaves has no node");
            let range = self.leaves.range(prefix..=masked(p, d, true));
            let v: Vec<(Path, Hash)> = range.map(|(q, (_, x))| (*q, *x)).collect();
            return (build(&v, d), 2);
        };
        let empty = empty_root();
        for i in (d..b).rev() {
            h = if bit(lo, i) {
                node_hash(&empty, &h)
            } else {
                node_hash(&h, &empty)
            };
        }
        (h, 2)
    }

    /// Hash of the subtree at depth `d` that holds `p`.
    fn subtree(&self, d: usize, p: &Path) -> Hash {
        self.subtree_count(d, p).0
    }

    /// Depth at which a leaf at `p` sits among the other leaves.
    fn depth_among_others(&self, p: &Path) -> usize {
        let before = self.leaves.range(..*p).next_back();
        let after = self
            .leaves
            .range((Bound::Excluded(*p), Bound::Unbounded))
            .next();
        before
            .into_iter()
            .chain(after)
            .map(|(q, _)| common_bits(p, q).saturating_add(1))
            .max()
            .unwrap_or(0)
            .min(DEPTH)
    }

    /// Sets the leaf at `p`, or removes it if `leaf` is `None`, and
    /// rehashes the nodes above it.
    pub fn set(&mut self, p: Path, leaf: Option<(K, Hash)>) {
        if self.leaves.get(&p).map(|(_, h)| h) == leaf.as_ref().map(|(_, h)| h) {
            return;
        }
        let depth = self.depth_among_others(&p);
        // At `depth` the subtree holding `p` holds no other leaf.
        let (mut h, mut count) = match &leaf {
            Some((_, lh)) => (*lh, 1u8),
            None => (empty_root(), 0),
        };
        match leaf {
            Some(v) => self.leaves.insert(p, v),
            None => self.leaves.remove(&p),
        };
        for d in (0..depth).rev() {
            let Ok(d8) = u8::try_from(d) else {
                debug_assert!(false, "node depth {d} past 255");
                continue;
            };
            let one = bit(&p, d);
            let (sib, n) = self.subtree_count(d.saturating_add(1), &child(&p, d, !one));
            let id = (d8, masked(&p, d, false));
            let total = count.saturating_add(n).min(2);
            if total == 2 {
                h = if one {
                    node_hash(&sib, &h)
                } else {
                    node_hash(&h, &sib)
                };
            } else if count == 0 {
                h = sib;
            }
            if count > 0 && n > 0 {
                self.nodes.insert(id, h);
            } else {
                self.nodes.remove(&id);
            }
            count = total;
        }
    }

    /// The siblings from the bottom of `p`'s walk up to the root, and the
    /// key of the leaf the walk ends at (`None` for an empty subtree).
    #[must_use]
    pub fn prove(&self, p: &Path) -> (Option<K>, Vec<Hash>) {
        let mut siblings = Vec::new();
        let mut bottom = None;
        for d in 0..=DEPTH {
            match self.first_two(d, p) {
                (None, _) => break,
                (Some((k, _)), false) => {
                    bottom = Some(*k);
                    break;
                }
                (Some(_), true) => {
                    let other = child(p, d, !bit(p, d));
                    siblings.push(self.subtree(d.saturating_add(1), &other));
                }
            }
        }
        siblings.reverse();
        (bottom, siblings)
    }

    /// Is the leaf at `p` there, with hash `h`?
    #[must_use]
    pub fn holds(&self, p: &Path, h: &Hash) -> bool {
        self.leaves.get(p).is_some_and(|(_, x)| x == h)
    }

    /// Number of stored internal nodes. For tests.
    #[cfg(test)]
    fn node_count(&self) -> usize {
        self.nodes.len()
    }
}

/// Root of a tree with these leaves, given in any order, built from
/// scratch. Paths must be distinct: a repeated path is not a tree.
#[must_use]
pub fn root_of(leaves: impl IntoIterator<Item = (Path, Hash)>) -> Hash {
    let mut v: Vec<(Path, Hash)> = leaves.into_iter().collect();
    v.sort_unstable_by_key(|(p, _)| *p);
    if v.len() < SPLIT_MIN_LEAVES {
        build(&v, 0)
    } else {
        build_split(&v)
    }
}

/// Top bits whose subtrees `root_of` builds as separate parts.
const SPLIT_BITS: usize = 6;
const _: () = assert!(SPLIT_BITS >= 1 && SPLIT_BITS < 8);

/// Fewest leaves for which `root_of` splits the build.
const SPLIT_MIN_LEAVES: usize = 4096;

/// `build(leaves, 0)` for sorted `leaves`, with the `2^SPLIT_BITS` subtrees
/// at depth `SPLIT_BITS` built in parallel.
fn build_split(leaves: &[(Path, Hash)]) -> Hash {
    let mut parts = Vec::with_capacity(1 << SPLIT_BITS);
    let mut rest = leaves;
    for prefix in 0..1u8 << SPLIT_BITS {
        let k = rest.partition_point(|(p, _)| p[0] >> (8 - SPLIT_BITS) <= prefix);
        let (part, tail) = rest.split_at_checked(k).unwrap_or_default();
        parts.push(part);
        rest = tail;
    }
    let mut level = par::map_min(&parts, 1, |part| (build(part, SPLIT_BITS), part.len()));
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => join(*l, *r),
                _ => {
                    debug_assert!(false, "an odd number of parts");
                    (empty_root(), 0)
                }
            })
            .collect();
    }
    level.first().map_or_else(empty_root, |(h, _)| *h)
}

/// The parent of two subtrees given as (hash, leaf count): a node only
/// above two or more leaves, else the one non-empty side.
fn join((lh, ln): (Hash, usize), (rh, rn): (Hash, usize)) -> (Hash, usize) {
    let h = match (ln, rn) {
        (0, 0) => empty_root(),
        (1, 0) => lh,
        (0, 1) => rh,
        _ => node_hash(&lh, &rh),
    };
    (h, ln.saturating_add(rn))
}

/// The root of sorted `leaves`, all sharing their top `d` bits.
fn build(leaves: &[(Path, Hash)], d: usize) -> Hash {
    match leaves {
        [] => empty_root(),
        [(_, h)] => *h,
        _ if d >= DEPTH => {
            debug_assert!(false, "two leaves with one path");
            empty_root()
        }
        _ => {
            let k = leaves.partition_point(|(p, _)| !bit(p, d));
            let (l, r) = leaves.split_at_checked(k).unwrap_or_default();
            let below = d.saturating_add(1);
            node_hash(&build(l, below), &build(r, below))
        }
    }
}

/// Checks a walk from `p` down to depth `siblings.len()`: that it ends at
/// `bottom`, a leaf (its path and hash) or an empty subtree if `None`, in
/// the tree with root `root`. A leaf there must share that many bits of `p`.
#[must_use]
pub(crate) fn verify(
    root: &Hash,
    p: &Path,
    bottom: Option<(&Path, Hash)>,
    siblings: &[Hash],
) -> bool {
    let n = siblings.len();
    if n > DEPTH || siblings.first() == Some(&empty_root()) {
        return false;
    }
    let mut h = match bottom {
        None => empty_root(),
        Some((q, _)) if common_bits(q, p) < n => return false,
        Some((_, lh)) => lh,
    };
    for (i, s) in siblings.iter().enumerate() {
        let d = n.saturating_sub(i).saturating_sub(1);
        h = if bit(p, d) {
            node_hash(s, &h)
        } else {
            node_hash(&h, s)
        };
    }
    h == *root
}

/// Tree tests: the kept tree against a direct recursive definition, and
/// every proof of present and absent paths, right and wrong.
#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;

    /// The definition, written directly: split the set on bit `d`.
    fn reference(leaves: &[(Path, Hash)], d: usize) -> Hash {
        match leaves {
            [] => empty_root(),
            [(_, h)] => *h,
            _ => {
                let (l, r): (Vec<_>, Vec<_>) = leaves.iter().partition(|(p, _)| !bit(p, d));
                node_hash(&reference(&l, d + 1), &reference(&r, d + 1))
            }
        }
    }

    /// Subtrees with leaves on both sides: the nodes a tree keeps.
    fn reference_nodes(leaves: &[(Path, Hash)], d: usize) -> usize {
        if leaves.len() < 2 {
            return 0;
        }
        let (l, r): (Vec<_>, Vec<_>) = leaves.iter().partition(|(p, _)| !bit(p, d));
        let two = usize::from(!l.is_empty() && !r.is_empty());
        two + reference_nodes(&l, d + 1) + reference_nodes(&r, d + 1)
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    /// A pool of paths: hashes, plus near copies that share long prefixes,
    /// down to differing only in the last bit.
    fn paths(n: u64) -> Vec<Path> {
        let mut v: Vec<Path> = (0..n).map(|i| key_path(&i.to_le_bytes())).collect();
        let base = v[0];
        for d in [0, 1, 7, 8, 9, 100, 200, 254, 255] {
            let mut p = base;
            p[d >> 3] ^= 0x80 >> (d & 7);
            v.push(p);
        }
        v
    }

    fn value(seed: u64) -> Hash {
        leaf_hash(&seed.to_le_bytes())
    }

    /// The split build gives the definition's root: any size, few parts
    /// filled, one leaf alone in its part, through `root_of` as well.
    #[test]
    fn the_split_build_equals_the_definition() {
        let check = |leaves: BTreeMap<Path, Hash>| {
            let v: Vec<(Path, Hash)> = leaves.into_iter().collect();
            let want = reference(&v, 0);
            assert_eq!(build_split(&v), want, "{} leaves", v.len());
            assert_eq!(root_of(v.iter().rev().copied()), want, "{} leaves", v.len());
        };
        let numbered = |ps: Vec<Path>| -> BTreeMap<Path, Hash> {
            ps.into_iter()
                .enumerate()
                .map(|(i, p)| (p, value(i as u64)))
                .collect()
        };
        check(BTreeMap::new());
        for n in [1, 2, 3, 40, 4_095, 4_096, 20_000] {
            check(numbered(paths(n)));
        }
        let low = |mut p: Path| {
            p[0] &= 0x0f;
            p
        };
        let one_part = numbered(paths(5_000).into_iter().map(low).collect());
        check(one_part.clone());
        for alone in [0x10, 0xf0, 0x80] {
            let mut lone = one_part.clone();
            lone.insert([alone; 32], value(u64::MAX));
            check(lone);
            check(BTreeMap::from([([alone; 32], value(1))]));
            check(BTreeMap::from([
                ([alone; 32], value(1)),
                ([0; 32], value(2)),
            ]));
        }
    }

    fn sorted<K>(t: &Tree<K>) -> Vec<(Path, Hash)> {
        t.leaves.iter().map(|(p, (_, h))| (*p, *h)).collect()
    }

    #[test]
    fn sha256_is_the_standard_function() {
        // FIPS 180-2 example: SHA-256("abc").
        let want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let got: String = hash(&[b"a", b"bc"])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn domain_separation() {
        let (a, b) = (leaf_hash(b"a"), leaf_hash(b"b"));
        let mut concat = a.to_vec();
        concat.extend_from_slice(&b);
        // A node's bytes, read as a leaf, hash differently.
        assert_ne!(node_hash(&a, &b), leaf_hash(&concat));
        assert_eq!(empty_root(), hash(&[EMPTY_TAG]));
        assert_ne!(empty_root(), leaf_hash(b""));
        assert_ne!(empty_root(), hash(&[]));
        assert_ne!(leaf_hash(b"x"), hash(&[b"x"]));
        assert_ne!(key_path(b"x"), leaf_hash(b"x"));
        assert_ne!(key_path(b"x"), hash(&[b"x"]));
    }

    #[test]
    fn bits_and_masks() {
        let p: Path = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
        for d in 0..=DEPTH {
            let (lo, hi) = (masked(&p, d, false), masked(&p, d, true));
            assert!(lo <= p && p <= hi);
            assert_eq!(common_bits(&lo, &p).min(d), d);
            for e in 0..DEPTH {
                assert_eq!(bit(&lo, e), e < d && bit(&p, e), "d {d} e {e}");
                assert_eq!(bit(&hi, e), e >= d || bit(&p, e), "d {d} e {e}");
            }
            if d < DEPTH {
                assert!(!bit(&child(&p, d, false), d));
                assert!(bit(&child(&p, d, true), d));
            }
        }
        assert_eq!(common_bits(&p, &p), DEPTH);
    }

    #[test]
    fn kept_tree_matches_the_definition_through_every_change() {
        let pool = paths(40);
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let mut t: Tree<u64> = Tree::default();
        assert_eq!(t.root(), empty_root());
        for step in 0..3000u64 {
            let p = pool[(rng.next() % pool.len() as u64) as usize];
            let leaf = (!rng.next().is_multiple_of(3)).then(|| (step, value(rng.next() % 4)));
            t.set(p, leaf);
            let s = sorted(&t);
            assert_eq!(t.root(), reference(&s, 0), "step {step}");
            assert_eq!(t.root(), root_of(s.iter().rev().copied()));
            assert_eq!(t.node_count(), reference_nodes(&s, 0), "step {step}");
            assert_eq!(t.node_count(), s.len().saturating_sub(1), "step {step}");
            assert_eq!(t.len(), s.len() as u64);
        }
        // Paths parting only near the bottom: chains of up to 255 levels.
        let deep: Vec<Path> = std::iter::once(pool[0])
            .chain(pool[pool.len() - 9..].iter().copied())
            .collect();
        let mut t2: Tree<u64> = Tree::default();
        for round in 0..3u64 {
            for (i, p) in deep.iter().enumerate() {
                let keep = !(i as u64 + round).is_multiple_of(3);
                t2.set(*p, keep.then(|| (round, value(i as u64 + round))));
                let s = sorted(&t2);
                assert_eq!(t2.root(), reference(&s, 0), "round {round} path {i}");
                assert_eq!(t2.node_count(), s.len().saturating_sub(1));
            }
        }
        // Emptied again, the tree has no nodes left.
        for p in &pool {
            t.set(*p, None);
        }
        assert_eq!((t.root(), t.node_count()), (empty_root(), 0));
    }

    #[test]
    fn root_depends_on_the_set_only() {
        let pool = paths(30);
        let mut a: Tree<u64> = Tree::default();
        let mut b: Tree<u64> = Tree::default();
        for (i, p) in pool.iter().enumerate() {
            a.set(*p, Some((0, value(i as u64))));
        }
        for (i, p) in pool.iter().enumerate().rev() {
            b.set(*p, Some((0, value(i as u64))));
            b.set(pool[0], Some((0, value(99))));
        }
        b.set(pool[0], Some((0, value(0))));
        assert_eq!(a.root(), b.root());
        // A different value or a missing leaf changes it.
        b.set(pool[3], Some((0, value(77))));
        assert_ne!(a.root(), b.root());
        b.set(pool[3], None);
        assert_ne!(a.root(), b.root());
    }

    #[test]
    fn every_proof_verifies_and_every_wrong_one_fails() {
        let pool = paths(24);
        let mut t: Tree<usize> = Tree::default();
        // Every other path is present; the rest are absent.
        for (i, p) in pool.iter().enumerate().filter(|(i, _)| i % 2 == 0) {
            t.set(*p, Some((i, value(i as u64))));
        }
        let root = t.root();
        let hash_of = |i: usize| value(i as u64);
        let mut absent_kinds = (0, 0);
        for (i, p) in pool.iter().enumerate() {
            let (bottom, sibs) = t.prove(p);
            let end = bottom.map(|j| (pool[j], hash_of(j)));
            let end_ref = end.as_ref().map(|(q, h)| (q, *h));
            assert!(verify(&root, p, end_ref, &sibs), "path {i}");
            if i % 2 == 0 {
                assert_eq!(bottom, Some(i));
            } else {
                assert_ne!(bottom, Some(i));
                match bottom {
                    None => absent_kinds.0 += 1,
                    Some(_) => absent_kinds.1 += 1,
                }
                // A present path's own proof cannot vouch for an absent one.
                assert!(!verify(&root, p, Some((p, hash_of(i))), &sibs));
            }
            // Wrong root, wrong bottom, a changed, extra or missing sibling.
            assert!(!verify(&value(1000), p, end_ref, &sibs));
            assert!(!verify(&root, p, Some((p, value(1000))), &sibs));
            if bottom.is_some() {
                assert!(!verify(&root, p, None, &sibs));
            }
            for k in 0..sibs.len() {
                let mut bad = sibs.clone();
                bad[k][0] ^= 1;
                assert!(!verify(&root, p, end_ref, &bad));
            }
            let mut longer = sibs.clone();
            longer.insert(0, value(5));
            assert!(!verify(&root, p, end_ref, &longer));
            if !sibs.is_empty() {
                assert!(!verify(&root, p, end_ref, &sibs[1..]));
                assert!(!verify(&root, p, end_ref, &sibs[..sibs.len() - 1]));
            }
        }
        // Both kinds of absence came up.
        assert!(absent_kinds.0 > 0 && absent_kinds.1 > 0, "{absent_kinds:?}");
    }

    #[test]
    fn deepest_paths_prove() {
        let a = key_path(b"a");
        let mut b = a;
        b[31] ^= 1;
        let mut t: Tree<u8> = Tree::default();
        t.set(a, Some((0, value(0))));
        t.set(b, Some((1, value(1))));
        let (bottom, sibs) = t.prove(&b);
        assert_eq!((bottom, sibs.len()), (Some(1), DEPTH));
        assert!(verify(&t.root(), &b, Some((&b, value(1))), &sibs));
        assert_eq!(t.root(), reference(&sorted(&t), 0));
        t.set(a, None);
        assert_eq!((t.root(), t.node_count()), (value(1), 0));
    }

    #[test]
    fn verify_refuses_degenerate_input() {
        let p = key_path(b"p");
        // Empty tree: only an empty walk of no siblings.
        assert!(verify(&empty_root(), &p, None, &[]));
        // One leaf: the root is the leaf; its prefix is never checked.
        let q = key_path(b"q");
        assert!(verify(&value(1), &p, Some((&q, value(1))), &[]));
        // The lowest sibling is never empty, and the walk at most DEPTH.
        let e = empty_root();
        let r = node_hash(&value(1), &e);
        assert!(!verify(&r, &p, Some((&p, value(1))), &[e]));
        let r2 = node_hash(&e, &value(1));
        assert!(!verify(&r2, &p, Some((&p, value(1))), &[e]));
        let long = vec![value(2); DEPTH + 1];
        assert!(!verify(&value(2), &p, None, &long));
        // A leaf that does not share the walked prefix.
        let mut far = p;
        far[0] ^= 0x80;
        let root = if bit(&p, 0) {
            node_hash(&value(3), &value(4))
        } else {
            node_hash(&value(4), &value(3))
        };
        assert!(verify(&root, &p, Some((&p, value(4))), &[value(3)]));
        assert!(!verify(&root, &p, Some((&far, value(4))), &[value(3)]));
    }
}
