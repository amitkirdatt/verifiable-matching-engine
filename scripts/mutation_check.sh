#!/usr/bin/env bash
# Plants one known bug at a time and expects the named tests (default: the
# randomized tests) to catch it. Full output: out/mutation-*.log.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2
mkdir -p out
command -v cargo >/dev/null 2>&1 || { echo "FAIL: cargo not found"; exit 2; }

E=crates/engine/src/engine.rs
B=crates/engine/src/book.rs
A=crates/engine/src/auth.rs
C=crates/engine/src/commit.rs
M=crates/engine/src/merkle.rs
R=crates/engine/src/replay.rs
L=crates/engine/src/leaf.rs
V=crates/verifier/src/verify.rs
S=crates/engine/src/sim.rs
K=crates/engine/src/codec.rs
W=crates/verifier/src/sim.rs
X=crates/verifier/src/audit.rs
N=crates/engine/src/seen.rs
T=crates/engine/src/state.rs
P=crates/engine/src/par.rs
Y=crates/engine/src/bin/vme.rs
FILES=("$E" "$N" "$T" "$P" "$B" "$A" "$C" "$M" "$R" "$L" "$V" "$S" "$K" "$W" "$X" "$Y")
if [ -d .git ] && git ls-files --error-unmatch "$E" >/dev/null 2>&1 && ! git diff --quiet -- "${FILES[@]}" 2>/dev/null; then
  echo "FAIL: a mutated source file has uncommitted changes; commit or stash first"; exit 2
fi
backup=$(mktemp -d)
for f in "${FILES[@]}"; do cp "$f" "$backup/${f//\//_}" || exit 2; done
# Say where the originals are, for undoing a killed run by hand.
mkdir -p out && echo "$backup" > out/mutation-backup-dir.txt
echo "originals backed up in $backup (also in out/mutation-backup-dir.txt)"
# Restores every source and checks the copy; stops the script if it fails.
restore() {
  for f in "${FILES[@]}"; do
    if ! cp "$backup/${f//\//_}" "$f" || ! cmp -s "$backup/${f//\//_}" "$f"; then
      echo "FAIL: could not restore $f; the original is in $backup"; trap - EXIT; exit 2
    fi
  done
}
trap restore EXIT INT TERM

missed=0
limit=${MUTATION_TIMEOUT:-300}
# Runs a command with a time limit, killing its whole process group.
# Exit 124 means it timed out.
with_limit() {
  perl -e '$t = shift; $pid = fork; if (!$pid) { setpgrp(0, 0); exec @ARGV; exit 127 }
           $SIG{ALRM} = sub { kill -9, $pid; exit 124 }; alarm $t;
           waitpid($pid, 0); exit($? >> 8)' "$limit" "$@"
}
mutate() {
  local name="$1" file="$2" expr="$3"
  shift 3
  local tests=("$@")
  [ ${#tests[@]} -eq 0 ] && tests=(-p vme-verifier --test randomized)
  sed -i.orig "$expr" "$file" && rm -f "$file.orig"
  if cmp -s "$file" "$backup/${file//\//_}"; then
    echo "SKIP    $name (pattern not found; update this script)"; missed=1; return
  fi
  local log="out/mutation-${name// /-}.log"
  with_limit env PROPTEST_RNG_SEED=7 PROPTEST_CASES=256 cargo test -q "${tests[@]}" >"$log" 2>&1
  local rc=$?
  if grep -q "could not compile" "$log"; then
    echo "BROKEN  $name (mutant does not compile; update this script)"; missed=1
  elif [ "$rc" -eq 0 ]; then
    echo "MISSED  $name"; missed=1
  elif [ "$rc" -eq 124 ]; then
    echo "caught  $name (timeout after ${limit}s)"
  elif grep -qE "test result: FAILED|error: test failed" "$log"; then
    echo "caught  $name"
  else
    # A non-zero exit with no failed test is an error, not a catch.
    echo "ERROR   $name (exit $rc but no failed test; see $log)"; missed=1
  fi
  restore
}

mutate "no speed bump"       "$E" 's/let release = if bump > 0 \&\& !post_only {/let release = if false {/'
mutate "bump only crossing"  "$E" 's/let release = if bump > 0 \&\& !post_only {/let release = if bump > 0 \&\& !post_only \&\& self.state.book.best_price(o.side.opposite()).is_some_and(|b| crosses(o.side, o.price, b)) {/'
mutate "post-only waits"     "$E" 's/let release = if bump > 0 \&\& !post_only {/let release = if bump > 0 {/'
mutate "post-only crosses"   "$E" 's/if crosses_book {/if false {/'
mutate "taker price fills"   "$E" 's/^                    price: maker.price,$/                    price: t.order.price,/'
mutate "release time"        "$E" 's/let at = d.release_ts;/let at = now;/'
mutate "LIFO in level"       "$B" 's/Side::Sell => (price.0, priority),/Side::Sell => (price.0, !priority),/'
mutate "anyone can cancel"   "$B" 's/self.by_client.get(\&(account, client_order_id)).copied()/self.by_client.iter().find(|((_, c), _)| *c == client_order_id).map(|(_, id)| *id)/'
mutate "no self-trade"       "$E" 's/if maker.account == t.order.account {/if maker.account == t.order.account \&\& false {/'
mutate "CancelBoth keeps maker" "$E" 's/^                    SelfTradePolicy::CancelMaker | SelfTradePolicy::CancelBoth$/                    SelfTradePolicy::CancelMaker/'
mutate "IOC rests"           "$E" 's/if !matches!(t.order.kind, OrderKind::Limit | OrderKind::PostOnly) {/if t.order.kind == OrderKind::ReduceOnlyIoc {/'
mutate "no pending-fill cap" "$E" 's/if len_u64(self.state.pending.len()) >= self.config.max_pending_fills {/if false {/'
mutate "RO uses own policy"  "$E" 's/let policy = if reduce_only || t.order.kind == OrderKind::PostOnly {/let policy = if t.order.kind == OrderKind::PostOnly {/'
# Post-only crossing only its own orders, and IOC outside the account cap.
mutate "post-only blocked by own"  "$E" 's/.any(|(_, m)| m.expiry_ts > ts \&\& m.account != o.account);/.any(|(_, m)| m.expiry_ts > ts);/'
mutate "post-only uses own policy" "$E" 's/let policy = if reduce_only || t.order.kind == OrderKind::PostOnly {/let policy = if reduce_only {/'
mutate "IOC under account cap"     "$E" 's/Slot::Ioc => self.account_iocs_full(o.account),/Slot::Ioc => self.account_orders_full(o.account),/'
mutate "waiting IOC uses a slot"   "$T" 's/Slot::Ioc => add_one(&mut self.waiting_ioc, account),/Slot::Ioc => { add_one(\&mut self.waiting_ioc, account); add_one(\&mut self.waiting_capped, account) }/'
mutate "auditor: post-only blocked by own" "$X" 's/^                \&\& r.account != o.account$/                \&\& true/'
mutate "auditor: IOC under account cap"    "$X" 's/            let held = if o.kind == OrderKind::Ioc {/            let held = if false {/'
# Waiting IOCs have their own per-account cap.
mutate "IOC cap off by one"         "$E" 's/        n >= self.config.max_open_orders_per_account/        n > self.config.max_open_orders_per_account/'
mutate "IOC count never released"   "$T" 's/Slot::Ioc => sub_one(\&mut self.waiting_ioc, \&account),/Slot::Ioc => {}/'
mutate "auditor: no IOC cap"        "$X" 's/^                s.account_iocs(o.account)$/                0/'
mutate "no account cap"      "$E" 's/self.state.capped_for(account) >= self.config.max_open_orders_per_account/false/'
mutate "RO uses a slot"      "$T" 's/let waiting = self.delayed.len().saturating_sub(self.ro_waiting.len());/let waiting = self.delayed.len();/'
mutate "many waiting RO"     "$E" 's/return pending.then_some(RejectReason::ReduceOnlyPending);/return None;/'
mutate "RO slot never freed" "$T" 's/self.ro_waiting.remove(\&(account, d.order.signer));/let _ = \&account;/'
mutate "RO after STP gone"   "$E" 's/^                if allowed == 0 {$/                if allowed == 0 \&\& false {/'
# Signed orders, replay protection, expiry.
mutate "signature unchecked" "$A" 's/if !verify(key, \&order_message(self.domain, o), sig) {/if false {/'
mutate "cancel sig unchecked" "$A" 's/if !verify(key, \&cancel_message(self.domain, c), sig) {/if false {/'
mutate "price not signed"    "$A" 's/^        \&o.price.0.to_le_bytes(),$/        \&0u64.to_le_bytes(),/'
mutate "liquidator any kind" "$A" 's/Signer::Liquidator if o.kind == OrderKind::ReduceOnlyIoc => \&self.liquidator,/Signer::Liquidator => \&self.liquidator,/'
mutate "expiry unchecked"    "$A" 's/if o.expiry_ts <= now {/if false {/'
mutate "window off by one"   "$A" 's/creation.0 >= now.0.saturating_sub(WINDOW_PAST_NS)/creation.0 > now.0.saturating_sub(WINDOW_PAST_NS)/'
mutate "future edge open"    "$A" 's/creation.0 <= now.0.saturating_add(WINDOW_FUTURE_NS)/creation.0 < now.0.saturating_add(WINDOW_FUTURE_NS)/'
mutate "replays allowed"     "$N" 's/return Err(RejectReason::Replayed);/return Ok(());/'
mutate "no seen quota"       "$N" 's/if n >= quota || held >= quota.saturating_mul(2) {/if held >= quota.saturating_mul(2) {/'

mutate "expired maker fills" "$E" 's/if maker.expiry_ts <= ts {/if false {/'
mutate "expired release fills" "$E" 's/if d.order.expiry_ts <= at {/if false {/'
mutate "shared RO slot"      "$T" 's/self.ro_waiting.contains(\&(account, signer))/self.ro_waiting.iter().any(|(a, _)| *a == account)/'
mutate "account cancels liq" "$E" 's/let found = self.state.live_order(c.account, c.target_client_order_id);/let found = self.state.live_order(c.account, c.target_client_order_id).or_else(|| self.state.delayed.iter().find(|(_, d)| d.order.account == c.account \&\& d.order.client_order_id == c.target_client_order_id).map(|(id, _)| *id));/'
# More signature, window and expiry checks.
mutate "cancels share quota" "$E" 's/Some((c.account, Stream::Cancels, c.client_order_id, c.creation_ts))/Some((c.account, Stream::AccountOrders, c.client_order_id, c.creation_ts))/'
mutate "quota refusal not final" "$N" 's/if mark.is_some_and(|w| created <= w) {/if false {/'
mutate "kept from creation only" "$N" 's/created.max(now)/created/'
mutate "expired maker blocks post-only" "$E" 's/\.any(|(_, m)| m.expiry_ts > ts \&\& m.account != o.account);/.any(|(_, m)| m.account != o.account);/'
mutate "duplicate coid allowed" "$E" 's/if duplicate {/if false {/'
mutate "non-canonical key"   "$A" 's/(canonical \&\& !key.is_weak()).then_some(key)/(!key.is_weak()).then_some(key)/' --lib
mutate "duplicate key allowed" "$A" 's/if !used.insert(\*bytes) {/if false \&\& !used.insert(*bytes) {/' --lib
# Hash chain, Merkle roots, signed commits, proofs.
mutate "seen-set not committed" "$E" 's/f(Leaf::Seen(key, times));/let _ = (key, times);/'
mutate "watermarks not committed" "$E" 's/f(Leaf::Watermark(account, stream, ts));/let _ = (account, stream, ts);/'

mutate "outputs not chained" "$R" 's/chain_head = link(\&chain_head, bytes, \&out_bytes);/chain_head = link(\&chain_head, bytes, \&[]);/'
mutate "header not chained"  "$R" 's/let mut chain_head = genesis(records.header_bytes());/let mut chain_head = genesis(\&[]);/' --lib
mutate "leaf drops priority" "$L" 's/^                put_u64(buf, \*priority);$//' --lib
mutate "leaf count not signed" "$C" 's/\&leaf_count.to_le_bytes(),/\&0u64.to_le_bytes(),/' --lib
mutate "standing ignores rollbacks" "$C" 's/            OutputEvent::FillRolledBack { fill, reason } => {/            OutputEvent::FillRolledBack { fill, reason } if false => {/'
mutate "node hash untagged"  "$M" 's/hash(\&\[NODE_TAG, left, right\])/hash(\&[LEAF_TAG, left, right])/' --lib
mutate "stale tree node kept" "$M" 's/^                self.nodes.remove(&id);$/                let _ = \&id;/' -p vme-engine --lib
mutate "root node never rehashed" "$M" 's/for d in (0..depth).rev() {/for d in (1..depth).rev() {/' -p vme-engine --lib
mutate "depth from one neighbour" "$M" 's/^            .chain(after)$/            .chain(after.filter(|_| false))/' -p vme-engine --lib
mutate "changed value skipped" "$M" 's/if self.leaves.get(&p).map(|(_, h)| h) == leaf.as_ref().map(|(_, h)| h) {/if self.leaves.contains_key(\&p) == leaf.is_some() {/' -p vme-engine --lib
mutate "proof stops a level short" "$M" '/pub fn prove(&self, p: &Path)/,/siblings.reverse/s/for d in 0..=DEPTH {/for d in 0..DEPTH {/' -p vme-engine --lib
mutate "far leaf proves absence" "$M" 's/        Some((q, _)) if common_bits(q, p) < n => return false,/        Some((q, _)) if false \&\& common_bits(q, p) < n => return false,/' -p vme-engine --lib
mutate "empty lowest sibling allowed" "$M" 's/if n > DEPTH || siblings.first() == Some(&empty_root()) {/if n > DEPTH {/' -p vme-engine --lib
mutate "key path untagged" "$M" 's/    hash(&\[KEY_TAG, key\])/    hash(\&[key])/' -p vme-engine --lib
mutate "map insert untracked" "$T" '/fn insert(&mut self, k: K, v: V) -> Option<V>/,/}/s/self.changed.record(k, self.map.len());/let _ = k;/'
mutate "map remove untracked" "$T" '/fn remove(&mut self, k: &K) -> Option<V>/,/}/s/self.changed.record(\*k, self.map.len());/let _ = k;/'
mutate "map write in place untracked" "$T" '/fn get_mut(&mut self, k: &K) -> Option<&mut V>/,/}/s/self.changed.record(\*k, self.map.len());/let _ = k;/'
mutate "new account untracked" "$T" '/fn get_or_default(&mut self, k: K)/,/}/s/self.changed.record(k, self.map.len());/let _ = k;/'
mutate "set insert untracked" "$T" '/fn insert(&mut self, k: K) -> bool/,/}/s/self.changed.record(k, self.set.len());/let _ = k;/'
mutate "set remove untracked" "$T" '/fn remove(&mut self, k: &K) -> bool/,/}/s/self.changed.record(\*k, self.set.len());/let _ = k;/'
mutate "change record never gives up" "$T" 's/        if self.keys.len() > live.saturating_add(CHANGED_SLACK) {/        if false {/' -p vme-engine --lib
mutate "unrecorded changes not rebuilt" "$E" 's/        if state_kept \&\& seen_kept {/        if true {/' -p vme-engine --lib
mutate "watermarks untracked" "$N" 's/            |(a, s)| LeafKey::Watermark(a, s),/            |(a, s): (AccountId, Stream)| { let _ = (a, s); LeafKey::Engine },/'
mutate "engine leaf not refreshed" "$E" 's/let mut changed = vec!\[LeafKey::Engine\];/let mut changed = Vec::new();/'
mutate "stale tree proves" "$E" 's/^        if !self$/        if false \&\& !self/' -p vme-engine --lib
mutate "proof sibling count uncapped" "$K" 's/    if usize::from(n) > DEPTH {/    if false {/' -p vme-engine --lib
mutate "absent key proved present" "$L" 's/Some(l) if l.key() == self.key => Answer::Present(l),/Some(l) => Answer::Present(l),/' -p vme-engine --lib
# The auditor demands stale reverts after the input's own effect.
mutate "auditor: stale check after the effect" "$X" 's/^        if body_outcomes == 0 {$/        if true {/'
mutate "auditor: no stale check before the effect" "$X" 's/^        if \*count == 0 {$/        if false {/'
# Rules the auditor checks.
mutate "BookFull before matching" "$E" 's/while t.remaining.0 > 0 {/if t.order.kind == OrderKind::Limit \&\& self.open_orders_full() { return cancel_rest(out, seq, ts, \&t, CancelReason::BookFull); } while t.remaining.0 > 0 {/'
mutate "CancelBoth trades on" "$E" 's/^                    SelfTradePolicy::CancelTaker | SelfTradePolicy::CancelBoth => {$/                    SelfTradePolicy::CancelBoth => continue, SelfTradePolicy::CancelTaker => {/'
mutate "self-trade on expired maker" "$E" 's/if maker.expiry_ts <= ts {/if maker.expiry_ts <= ts \&\& maker.account != t.order.account {/'
mutate "fills split" "$E" 's/let mut qty = t.remaining.min(maker.remaining);/let mut qty = t.remaining.min(maker.remaining); if qty.0 > 1 { qty = Qty(qty.0.saturating_sub(1)); }/'
# The verifier's checks.
mutate "verifier: no completeness" "$V" 's/for (input_seq, signed) in \&agreeing {/for (input_seq, signed) in agreeing.iter().filter(|_| false) {/' -p vme-verifier --lib
mutate "verifier: equivocation ignored" "$V" 's/Some(first) if first.1.commit != s.commit =>/Some(first) if false \&\& first.1.commit != s.commit =>/' -p vme-verifier --lib
mutate "verifier: false commit ignored" "$V" 's/Some(c) if \*c != s.commit =>/Some(c) if false \&\& *c != s.commit =>/' -p vme-verifier --lib
mutate "verifier: chain head unsigned" "$V" 's/^        &c.chain_head,$/        \&[0; 32],/' -p vme-verifier --lib
mutate "verifier: output unchecked" "$V" 's/if given != ours.as_slice() {/if false {/' -p vme-verifier --lib
mutate "verifier: pin ignored" "$V" 's/if opts.signers.is_some_and(|k| k != header.signers) {/if false {/' -p vme-verifier --lib
mutate "verifier: malformed tail accepted" "$V" 's/failures.push(Failure::Malformed(error));/let _ = error;/' -p vme-verifier --lib
# More verifier checks.
mutate "verifier: unexpected ignored" "$V" 's/None => failures.push(Failure::Unexpected {/None => drop(Failure::Unexpected {/' -p vme-verifier --lib
mutate "verifier: short log ignored" "$V" 's/failures.push(Failure::AfterEnd {/drop(Failure::AfterEnd {/' -p vme-verifier --lib
mutate "verifier: unsigned accepted" "$V" 's/if r.commits.is_empty() {/if false {/' -p vme-verifier --lib
mutate "verifier: signatures unchecked" "$V" 's/.is_some_and(|k| signed_by(k, header.domain, \&s))/.is_some()/' -p vme-verifier --lib
mutate "verifier: bad commit log ignored" "$V" 's/notes.push(Failure::CommitLog { log, error });/let _ = error;/' -p vme-verifier --lib
mutate "verifier: junk is a failure" "$V" 's/notes.push(Failure::BadSignature { log, input_seq });/failures.push(Failure::BadSignature { log, input_seq });/' -p vme-verifier --lib
mutate "verifier: reads uncapped" "$V" 's/if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {/if false {/' -p vme-verifier --lib
mutate "verifier: rollbacks not counted" "$V" 's/^                \*n = n.saturating_add(1);$/                let _ = n;/' -p vme-verifier --lib
# A wrong engine: an engine leaf naming the wrong checkpoint, signed honestly.
mutate "engine: leaf checkpoint wrong" "$E" 's/            next_checkpoint: \*next_checkpoint,/            next_checkpoint: 0,/' -p vme-verifier --lib
# 2-of-3 signed roots and the SIMULATED measurement allow-list.
mutate "replayed refusal not kept"  "$N" 's/            if created > old {/            if false \&\& created > old {/' -p vme-engine --lib
mutate "no kept-ids cap"             "$N" 's/if n >= quota || held >= quota.saturating_mul(2) {/if n >= quota {/' -p vme-engine --lib
mutate "auditor: no kept-ids cap"    "$X" 's/if used >= quota || held >= quota.saturating_mul(2) {/if used >= quota {/' -p vme-verifier --lib
mutate "refused duplicate holds quota" "$N" 's/            self.counted.pop_first();/            if self.ids.contains_key(\&key) { break; } self.counted.pop_first();/' -p vme-engine --lib
mutate "signer key twice"            "$A" 's/return Err(HeaderError::BadSignerKey(i));/return Ok(key);/' -p vme-engine --lib
mutate "any signature is a signer"   "$C" 's/.position(|k| auth::verify(k, \&msg, \&s.sig))/.position(|_| true)/' -p vme-engine --lib
mutate "signer of another commit"    "$C" 's/.filter(|s| s.commit == \*commit)/.filter(|_| true)/' -p vme-engine --lib
mutate "quote unsigned (engine)"     "$S" 's/                    \&\& check_quote(vendor, deployment_id, q)/                    \&\& true/' -p vme-engine --lib
mutate "vendor admits itself (engine)" "$S" 's/        key != vendor.to_bytes()/        true/' -p vme-engine --lib
mutate "quote not bound to deployment (engine)" "$S" 's/\&deployment_id.to_le_bytes(),/\&0u64.to_le_bytes(),/' -p vme-engine --lib
mutate "deciding commit not certified" "$C" 's/        if certification(header, logs, counts, c).is_ok() {/        if true {/' -p vme-engine --lib
mutate "lying signer ignored"        "$C" 's/if let Some(signer) = other.filter_map(|s| commit_signer(header, s)).next() {/if let Some(signer) = other.filter_map(|s| commit_signer(header, s)).find(|_| false) {/' -p vme-engine --lib
mutate "engine: 1 of 3 enough"       "$C" 's/    if counted.len() < auth::ROOT_THRESHOLD {/    if counted.is_empty() {/' -p vme-engine --lib
mutate "quotes out of order"         "$K" 's/if quotes.last().is_some_and(|p| q.signer <= p.signer) {/if false {/' -p vme-engine --lib
mutate "verifier: 1 of 3 enough"     "$V" 's/if counted.len() < THRESHOLD {/if counted.is_empty() {/' -p vme-verifier --lib
mutate "verifier: logs not signers"  "$V" 's/who.insert(signer);/who.insert(log);/' -p vme-verifier --lib
mutate "verifier: admission ignored" "$V" 's/.is_none_or(|a| a.get(\*i).is_some_and(Admission::admitted))/.is_none_or(|_| true)/' -p vme-verifier --lib
mutate "verifier: quote unsigned"    "$W" 's/if !quote_ok(\&vendor, deployment_id, q) {/if false {/' -p vme-verifier --lib
mutate "verifier: vendor admits itself" "$W" 's/if key == vendor.to_bytes() {/if false {/' -p vme-verifier --lib
mutate "verifier: quote not bound to deployment" "$W" 's/dep.copy_from_slice(\&deployment_id.to_le_bytes());/dep.copy_from_slice(\&0u64.to_le_bytes());/' -p vme-verifier --lib
mutate "verifier: allow-list ignored" "$W" 's/} else if check.allow.contains(\&q.measurement) {/} else if true {/' -p vme-verifier --lib
# The check step split from apply.
mutate "checked trusted across headers" "$E" 's/        let verdict = if checked.header_id == self.header_id {/        let verdict = if true {/' -p vme-engine --lib
# Parallel signature checks in replay and the auditor.
mutate "parallel map out of order"   "$P" 's/                    Ok(v) => out.extend(v),/                    Ok(v) => out.extend(v.into_iter().rev()),/' -p vme-engine --lib
mutate "replay stops after one block" "$R" 's/        if inputs.len() < block {/        if inputs.len() <= block {/' -p vme-engine --lib
mutate "auditor: precheck of another event" "$X" 's/            .filter(|(e, _)| e == ev)/            .filter(|_| true)/' -p vme-verifier --lib
mutate "verifier: prechecks misaligned" "$V" 's/                auditor.precheck(step.input_seq, \&next);/                auditor.precheck(step.input_seq.saturating_add(1), \&next);/' -p vme-verifier --lib
# Rollback per fill.
mutate "no stale reverts"        "$E" 's/.is_some_and(|due| due < now.0);/.is_some_and(|_| false);/'
mutate "stale off by one"        "$E" 's/.is_some_and(|due| due < now.0);/.is_some_and(|due| due <= now.0);/'

mutate "no stale sweep before releases" "$E" 's/^            self.revert_stale(seq, at, out);$//'
mutate "maker fault keeps the maker" "$E" 's/if let Some(m) = self.state.book.remove(p.maker_order) {/if let Some(m) = self.state.book.remove(OrderId(u64::MAX)) {/'
mutate "taker fault reverts one fill" "$E" 's/Fault::Taker => self.same_match(\&p),/Fault::Taker => vec![(fill, p)],/'
mutate "no revert cap"           "$E" 's/if reverts >= self.config.max_reverts {/if false {/'
mutate "revert count never reset" "$E" 's/self.state.reverts.remove(\&p.taker_order);/let _ = \&p.taker_order;/'
mutate "IOC lots matched again"  "$E" 's/^        if p.taker.kind != OrderKind::Limit {$/        if p.taker.kind == OrderKind::ReduceOnlyIoc {/'
mutate "taken id not checked"    "$E" 's/^        if id_taken {$/        if false \&\& id_taken {/'
mutate "finalize settles no lots" "$T" 's/settled_position: b.settled_position.checked_add(lots)?,/settled_position: b.settled_position,/'
mutate "finalize keeps the fill" "$E" 's/^                    self.state.remove_pending(fill);$/                    let _ = fill;/'
mutate "match keyed by taker"    "$E" 's/.take_while(|(_, q)| q.first_fill == p.first_fill)/.take_while(|(_, q)| q.taker_order == p.taker_order)/' -p vme-engine --lib
mutate "ended taker comes back"  "$E" 's/let ended = self.state.ended.contains(\&p.taker_order);/let ended = false;/'
mutate "cancel ends no taker"    "$E" 's/self.state.ended.insert(order);/let _ = order;/'
mutate "ended mark never pruned" "$T" 's/^            self.ended.remove(\&taker);$//'
mutate "revert count never pruned" "$T" 's/^            self.reverts.remove(\&taker);$//'
mutate "rematch drops the rest"  "$E" 's/let rest = self.state.book.remove(id).map_or(0, |o| o.remaining.0);/let rest = self.state.book.remove(id).map_or(0, |_| 0);/'
mutate "too many reverts keeps the rest" "$E" 's/if let Some(rest) = self.state.book.remove(id) {/if let Some(rest) = self.state.book.remove(OrderId(u64::MAX)) {/'
mutate "overflowing rollback not redone" "$E" 's/let _ = self.state.transfer(done, Ledger::Live, false);/let _ = done;/' -p vme-engine --lib
# Parallel root rebuild.
mutate "lone leaf in a part hashed as a node" "$M" 's/^        (1, 0) => lh,$/        (1, 0) => node_hash(\&lh, \&empty_root()),/' -p vme-engine --lib
mutate "split parts off by one"      "$M" 's/p\[0\] >> (8 - SPLIT_BITS) <= prefix);/p[0] >> (8 - SPLIT_BITS) < prefix);/' -p vme-engine --lib
mutate "parts built from the top"    "$M" 's/(build(part, SPLIT_BITS), part.len())/(build(part, 0), part.len())/' -p vme-engine --lib
mutate "parts joined in reverse"     "$M" 's/\[l, r\] => join(\*l, \*r),/[l, r] => join(*r, *l),/' -p vme-engine --lib
mutate "lone right part hashed as a node" "$M" 's/^        (0, 1) => rh,$/        (0, 1) => node_hash(\&empty_root(), \&rh),/' -p vme-engine --lib
mutate "hash block never cleared"    "$L" 's/^            block.clear();$/            let _ = \&block;/' -p vme-engine --lib
# CLI proofs of seen-set entries and the engine leaf.
mutate "cli: liquidator stream read as orders" "$Y" 's/"liquidator" => Stream::LiquidatorOrders,/"liquidator" => Stream::AccountOrders,/' -p vme-engine --bin vme
mutate "cli: any stream's watermark named" "$Y" 's/find(|(s, _)| \*s == (k.account, k.stream))/find(|_| true)/' -p vme-engine --bin vme
mutate "cli: kept deadline without the window" "$Y" 's/t.kept_from.0.saturating_add(WINDOW_PAST_NS),/t.kept_from.0,/' -p vme-engine --bin vme
mutate "cli: quota deadline from kept_from" "$Y" 's/t.quota_from.0.saturating_add(WINDOW_PAST_NS)/t.kept_from.0.saturating_add(WINDOW_PAST_NS)/' -p vme-engine --bin vme
mutate "cli: live-order note for every stream" "$Y" 's/if k.stream == Stream::AccountOrders {/if true {/' -p vme-engine --bin vme
# The tree stores only two-child nodes.
mutate "one-child nodes stored"      "$M" 's/if count > 0 \&\& n > 0 {/if total == 2 {/' -p vme-engine --lib
mutate "chain wrapped on the wrong side" "$M" 's/h = if bit(lo, i) {/h = if !bit(lo, i) {/' -p vme-engine --lib
mutate "chain not wrapped"           "$M" 's/for i in (d..b).rev() {/for i in (b..b).rev() {/' -p vme-engine --lib
mutate "chain's lowest level not wrapped" "$M" 's/for i in (d..b).rev() {/for i in (d.saturating_add(1)..b).rev() {/' -p vme-engine --lib
mutate "two-child node looked up at the subtree's depth" "$M" 's/self.nodes.get(\&(b8, masked(lo, b, false)))/self.nodes.get(\&(b8, masked(lo, d, false)))/' -p vme-engine --lib
exit $missed
