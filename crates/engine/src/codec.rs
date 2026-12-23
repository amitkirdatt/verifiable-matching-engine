//! Canonical binary encoding of every file: input, output and commit logs,
//! proofs and simulated quotes.
//!
//! Every field has a fixed width: little-endian `u64` (`i128` in leaves),
//! one byte for an enum code, 32 bytes for a key or hash, 64 for a
//! signature. There is no padding, no optional field and only one count
//! per file (registry entries, proof siblings or quotes), checked against
//! its limit before anything is read, so every value has exactly one
//! encoding. Enum codes are given with each enum (`code_enum!` in
//! `types.rs` and `event.rs`) and are never reused across versions.
//! A bad magic, an unknown version, tag or code, an invalid config,
//! truncation and trailing bytes are decode errors. A bad record cannot
//! be skipped, so replay keeps what came before it and ends with an
//! `InputMalformed` record. Every file carries the one format version;
//! only the input log's copy is covered by signatures (through the chain).
//!
//! ```text
//! input log  = "VMEI" version:u8=8 max_price:u64 max_qty:u64
//!              speed_bump_ns:u64 self_trade:u8 max_open_orders:u64
//!              max_pending_fills:u64 max_reverts:u64
//!              max_open_orders_per_account:u64
//!              max_recent_orders_per_key:u64 deployment_id:u64
//!              market_id:u64 liquidator_key:[32] signer_key:[32]{3}
//!              n_accounts:u32 (account:u64 key:[32]){n_accounts} record*
//!   accounts strictly increasing; keys canonical, not weak, not repeated
//! input rec  = tag:u8 ts:u64 fields
//!   1 NewOrder  account:u64 signer:u8 side:u8 kind:u8 price:u64 qty:u64
//!               creation_ts:u64 client_order_id:u64 expiry_ts:u64 sig:[64]
//!   2 Cancel    account:u64 target_client_order_id:u64 creation_ts:u64
//!               client_order_id:u64 sig:[64]
//!   3 Tick
//!   7 Checkpoint
//!   8 Finalize  fill:u64
//!   9 Rollback  fill:u64 at_fault:u8      (0 maker, 1 taker)
//!   (tags 4 to 6 retired)
//!
//! output log = "VMEO" version:u8=8 record*
//! output rec = input_seq:u64 ts:u64 tag:u8 fields
//!   1 Accepted       order:u64
//!   2 Rejected       reason:u8
//!   3 Delayed        order:u64 release_ts:u64
//!   4 Released       order:u64
//!   5 Trade          fill:u64 taker_order:u64 maker_order:u64
//!                    taker_account:u64 maker_account:u64 taker_side:u8
//!                    price:u64 qty:u64
//!   6 Rested         order:u64 side:u8 price:u64 remaining:u64 priority:u64
//!   7 Cancelled      order:u64 remaining:u64 reason:u8
//!  11 InputMalformed offset:u64 kind:u8
//!  12 Rematched      order:u64 qty:u64
//!  13 Checkpointed   checkpoint:u64
//!  14 FillFinalized  fill:u64
//!  15 FillRolledBack fill:u64 reason:u8   (1 maker at fault, 2 taker at
//!                                          fault, 3 stale)
//!   (tags 8 to 10 retired)
//!
//! commit log = "VMEC" version:u8=8 commit*
//! commit     = input_seq:u64 checkpoint:u64 leaf_count:u64 root:[32]
//!              chain_head:[32] sig:[64]                    (152 bytes)
//!   input_seq strictly increasing
//!
//! proof      = "VMEP" version:u8=8 input_seq:u64 key bottom
//!              count:u16 sibling:[32]{count}
//! key        = a leaf key, as in `leaf.rs`
//! bottom     = 0 (empty subtree) | 1 leaf (as in `leaf.rs`)
//!   count at most 256, siblings bottom first. A proof holds no tree
//!   size or position.
//!
//! quotes     = "VMEQ" version:u8=8 n:u8 quote{n}           (SIMULATION)
//! quote      = signer_key:[32] measurement:[32] vendor_sig:[64]
//!   n at most 3; signer keys strictly increasing
//! ```

use std::collections::BTreeMap;

use crate::auth::{Domain, Header, HeaderError, ValidHeader, ROOT_SIGNERS};
use crate::commit::{Commit, InclusionProof, SignedCommit};
use crate::event::{
    CancelOrder, CancelReason, DecodeError, DecodeErrorKind, InputBody, InputEvent, NewOrder,
    OutputEvent, OutputRecord, RejectReason, RevertReason, Sig, Trade,
};
use crate::leaf::{Leaf, LeafKey, Proof};
use crate::merkle::DEPTH;
use crate::sim::Quote;
use crate::types::{
    AccountId, Config, ConfigError, Fault, FillId, OrderId, OrderKind, Price, Qty, SelfTradePolicy,
    Side, Signer, Ts, MAX_ACCOUNTS_LIMIT,
};

/// Magic bytes at the start of an input log.
pub const INPUT_MAGIC: [u8; 4] = *b"VMEI";
/// Magic bytes at the start of an output log.
pub const OUTPUT_MAGIC: [u8; 4] = *b"VMEO";
/// Magic bytes at the start of a commit log.
pub const COMMIT_MAGIC: [u8; 4] = *b"VMEC";
/// Magic bytes at the start of an inclusion proof.
pub const PROOF_MAGIC: [u8; 4] = *b"VMEP";
/// Magic bytes at the start of a simulated quote file.
pub const QUOTES_MAGIC: [u8; 4] = *b"VMEQ";
/// The only format version this code reads or writes, for every file.
pub const FORMAT_VERSION: u8 = 8;

// Byte offsets of the input header's fields, for error reports.
const MAX_PRICE_AT: u64 = 5;
const MAX_QTY_AT: u64 = 13;
const SPEED_BUMP_AT: u64 = 21;
const MAX_OPEN_ORDERS_AT: u64 = 30;
const MAX_PENDING_FILLS_AT: u64 = 38;
const MAX_REVERTS_AT: u64 = 46;
const PER_ACCOUNT_AT: u64 = 54;
const RECENT_AT: u64 = 62;
const LIQUIDATOR_AT: u64 = 86;
const SIGNERS_AT: u64 = 118;
const COUNT_AT: u64 = 214;
/// Offset of the first registry entry; each entry is 40 bytes.
pub const REGISTRY_AT: u64 = 218;
const ENTRY_LEN: u64 = 40;

// ---------------------------------------------------------------- writing

pub(crate) fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Encodes an input log: header plus every event.
#[must_use]
pub fn encode_input_log(header: &ValidHeader, events: &[InputEvent]) -> Vec<u8> {
    let header = header.header();
    let config = &header.config;
    let mut buf = Vec::new();
    buf.extend_from_slice(&INPUT_MAGIC);
    buf.push(FORMAT_VERSION);
    put_u64(&mut buf, config.max_price.0);
    put_u64(&mut buf, config.max_qty.0);
    put_u64(&mut buf, config.speed_bump_ns);
    buf.push(config.self_trade.code());
    put_u64(&mut buf, config.max_open_orders);
    put_u64(&mut buf, config.max_pending_fills);
    put_u64(&mut buf, config.max_reverts);
    put_u64(&mut buf, config.max_open_orders_per_account);
    put_u64(&mut buf, config.max_recent_orders_per_key);
    put_u64(&mut buf, header.domain.deployment_id);
    put_u64(&mut buf, header.domain.market_id);
    buf.extend_from_slice(&header.liquidator);
    for key in &header.signers {
        buf.extend_from_slice(key);
    }
    let n = u32::try_from(header.accounts.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&n.to_le_bytes());
    for (account, key) in &header.accounts {
        put_u64(&mut buf, account.0);
        buf.extend_from_slice(key);
    }
    for ev in events {
        encode_input_event(&mut buf, ev);
    }
    buf
}

/// Appends one input record.
pub(crate) fn encode_input_event(buf: &mut Vec<u8>, ev: &InputEvent) {
    let tag = match ev.body {
        InputBody::NewOrder(..) => 1,
        InputBody::Cancel(..) => 2,
        InputBody::Tick => 3,
        InputBody::Checkpoint => 7,
        InputBody::Finalize { .. } => 8,
        InputBody::Rollback { .. } => 9,
    };
    buf.push(tag);
    put_u64(buf, ev.ts.0);
    match ev.body {
        InputBody::NewOrder(o, sig) => {
            put_u64(buf, o.account.0);
            buf.push(o.signer.code());
            buf.push(o.side.code());
            buf.push(o.kind.code());
            put_u64(buf, o.price.0);
            put_u64(buf, o.qty.0);
            put_u64(buf, o.creation_ts.0);
            put_u64(buf, o.client_order_id);
            put_u64(buf, o.expiry_ts.0);
            buf.extend_from_slice(&sig.0);
        }
        InputBody::Cancel(c, sig) => {
            put_u64(buf, c.account.0);
            put_u64(buf, c.target_client_order_id);
            put_u64(buf, c.creation_ts.0);
            put_u64(buf, c.client_order_id);
            buf.extend_from_slice(&sig.0);
        }
        InputBody::Tick | InputBody::Checkpoint => {}
        InputBody::Finalize { fill } => put_u64(buf, fill.0),
        InputBody::Rollback { fill, at_fault } => {
            put_u64(buf, fill.0);
            buf.push(at_fault.code());
        }
    }
}

/// Encodes an output log: header plus every record.
#[must_use]
pub fn encode_output_log(records: &[OutputRecord]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&OUTPUT_MAGIC);
    buf.push(FORMAT_VERSION);
    for rec in records {
        encode_output_record(&mut buf, rec);
    }
    buf
}

/// Appends one output record.
pub(crate) fn encode_output_record(buf: &mut Vec<u8>, rec: &OutputRecord) {
    put_u64(buf, rec.input_seq);
    put_u64(buf, rec.ts.0);
    match rec.event {
        OutputEvent::Accepted { order } => {
            buf.push(1);
            put_u64(buf, order.0);
        }
        OutputEvent::Rejected { reason } => {
            buf.push(2);
            buf.push(reason.code());
        }
        OutputEvent::Delayed { order, release_ts } => {
            buf.push(3);
            put_u64(buf, order.0);
            put_u64(buf, release_ts.0);
        }
        OutputEvent::Released { order } => {
            buf.push(4);
            put_u64(buf, order.0);
        }
        OutputEvent::Trade(t) => {
            buf.push(5);
            put_u64(buf, t.fill.0);
            put_u64(buf, t.taker_order.0);
            put_u64(buf, t.maker_order.0);
            put_u64(buf, t.taker_account.0);
            put_u64(buf, t.maker_account.0);
            buf.push(t.taker_side.code());
            put_u64(buf, t.price.0);
            put_u64(buf, t.qty.0);
        }
        OutputEvent::Rested {
            order,
            side,
            price,
            remaining,
            priority,
        } => {
            buf.push(6);
            put_u64(buf, order.0);
            buf.push(side.code());
            put_u64(buf, price.0);
            put_u64(buf, remaining.0);
            put_u64(buf, priority);
        }
        OutputEvent::Cancelled {
            order,
            remaining,
            reason,
        } => {
            buf.push(7);
            put_u64(buf, order.0);
            put_u64(buf, remaining.0);
            buf.push(reason.code());
        }
        OutputEvent::Rematched { order, qty } => {
            buf.push(12);
            put_u64(buf, order.0);
            put_u64(buf, qty.0);
        }
        OutputEvent::Checkpointed { checkpoint } => {
            buf.push(13);
            put_u64(buf, checkpoint);
        }
        OutputEvent::FillFinalized { fill } => {
            buf.push(14);
            put_u64(buf, fill.0);
        }
        OutputEvent::FillRolledBack { fill, reason } => {
            buf.push(15);
            put_u64(buf, fill.0);
            buf.push(reason.code());
        }
        OutputEvent::InputMalformed { error } => {
            buf.push(11);
            put_u64(buf, error.offset);
            buf.push(error.kind.code());
        }
    }
}

// ---------------------------------------------------------------- reading

/// Bounds-checked cursor over a byte slice. Never panics.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

pub(crate) type R<T> = Result<T, DecodeErrorKind>;

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8], pos: usize) -> Self {
        Reader { buf, pos }
    }

    pub(crate) fn offset(&self) -> u64 {
        u64::try_from(self.pos).unwrap_or(u64::MAX)
    }

    pub(crate) fn at_end(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// The bytes from `start` to the cursor.
    pub(crate) fn since(&self, start: u64) -> &'a [u8] {
        let start = usize::try_from(start).unwrap_or(usize::MAX);
        self.buf.get(start..self.pos).unwrap_or_default()
    }

    pub(crate) fn bytes<const N: usize>(&mut self) -> R<[u8; N]> {
        let end = self.pos.checked_add(N).ok_or(DecodeErrorKind::Truncated)?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or(DecodeErrorKind::Truncated)?;
        let arr = <[u8; N]>::try_from(slice).map_err(|_| DecodeErrorKind::Truncated)?;
        self.pos = end;
        Ok(arr)
    }

    pub(crate) fn u8(&mut self) -> R<u8> {
        let [b] = self.bytes::<1>()?;
        Ok(b)
    }

    pub(crate) fn u64(&mut self) -> R<u64> {
        Ok(u64::from_le_bytes(self.bytes::<8>()?))
    }

    fn u32(&mut self) -> R<u32> {
        Ok(u32::from_le_bytes(self.bytes::<4>()?))
    }

    pub(crate) fn code<T>(&mut self, from_code: fn(u8) -> Option<T>) -> R<T> {
        from_code(self.u8()?).ok_or(DecodeErrorKind::BadEnumValue)
    }
}

fn at(offset: u64) -> impl Fn(DecodeErrorKind) -> DecodeError {
    move |kind| DecodeError { offset, kind }
}

fn read_header(r: &mut Reader<'_>, magic: [u8; 4]) -> R<()> {
    if r.bytes::<4>()? != magic {
        return Err(DecodeErrorKind::BadMagic);
    }
    if r.u8()? != FORMAT_VERSION {
        return Err(DecodeErrorKind::UnsupportedVersion);
    }
    Ok(())
}

/// Decodes an input log's header plus an iterator over its records. A
/// header error's offset is that of the bad field.
pub fn decode_input_log(bytes: &[u8]) -> Result<(ValidHeader, InputRecords<'_>), DecodeError> {
    let mut r = Reader::new(bytes, 0);
    let header = read_input_header(&mut r)?;
    let header_bytes = r.since(0);
    Ok((
        header,
        InputRecords {
            r,
            done: false,
            header_bytes,
        },
    ))
}

/// Reads one header field; an error is reported at the field's start.
fn field<'a, T>(
    r: &mut Reader<'a>,
    read: impl FnOnce(&mut Reader<'a>) -> R<T>,
) -> Result<T, DecodeError> {
    let start = r.offset();
    read(r).map_err(at(start))
}

/// Offset of the registry entry for `account`.
fn entry_at(header: &Header, account: AccountId) -> u64 {
    let index = u64::try_from(header.accounts.range(..account).count()).unwrap_or(u64::MAX);
    index.saturating_mul(ENTRY_LEN).saturating_add(REGISTRY_AT)
}

/// Where a header error is, and what kind it is.
fn header_error(header: &Header, e: HeaderError) -> DecodeError {
    let (offset, kind) = match e {
        HeaderError::Config(c) => {
            let offset = match c {
                ConfigError::ZeroMaxPrice => MAX_PRICE_AT,
                ConfigError::ZeroMaxQty => MAX_QTY_AT,
                ConfigError::SpeedBumpTooLarge => SPEED_BUMP_AT,
                ConfigError::BadMaxOpenOrders => MAX_OPEN_ORDERS_AT,
                ConfigError::BadMaxPendingFills => MAX_PENDING_FILLS_AT,
                ConfigError::BadMaxReverts => MAX_REVERTS_AT,
                ConfigError::BadMaxOpenOrdersPerAccount => PER_ACCOUNT_AT,
                ConfigError::BadMaxRecentOrdersPerKey => RECENT_AT,
            };
            (offset, DecodeErrorKind::BadConfig)
        }
        HeaderError::BadAccountCount | HeaderError::SeenSetTooLarge => {
            (COUNT_AT, DecodeErrorKind::BadRegistry)
        }
        HeaderError::BadLiquidatorKey => (LIQUIDATOR_AT, DecodeErrorKind::BadKey),
        HeaderError::BadSignerKey(i) => (
            SIGNERS_AT.saturating_add(u64::from(i).saturating_mul(32)),
            DecodeErrorKind::BadKey,
        ),
        HeaderError::BadAccountKey(a) | HeaderError::DuplicateKey(a) => (
            entry_at(header, a).saturating_add(8),
            DecodeErrorKind::BadKey,
        ),
    };
    DecodeError { offset, kind }
}

fn read_input_header(r: &mut Reader<'_>) -> Result<ValidHeader, DecodeError> {
    field(r, |r| read_header(r, INPUT_MAGIC))?;
    let config = Config {
        max_price: Price(field(r, Reader::u64)?),
        max_qty: Qty(field(r, Reader::u64)?),
        speed_bump_ns: field(r, Reader::u64)?,
        self_trade: field(r, |r| r.code(SelfTradePolicy::from_code))?,
        max_open_orders: field(r, Reader::u64)?,
        max_pending_fills: field(r, Reader::u64)?,
        max_reverts: field(r, Reader::u64)?,
        max_open_orders_per_account: field(r, Reader::u64)?,
        max_recent_orders_per_key: field(r, Reader::u64)?,
    };
    let domain = Domain {
        deployment_id: field(r, Reader::u64)?,
        market_id: field(r, Reader::u64)?,
    };
    let liquidator = field(r, Reader::bytes::<32>)?;
    let signers = [
        field(r, Reader::bytes::<32>)?,
        field(r, Reader::bytes::<32>)?,
        field(r, Reader::bytes::<32>)?,
    ];
    // The count is checked before any entry is read.
    let n = u64::from(field(r, Reader::u32)?);
    if n == 0 || n > MAX_ACCOUNTS_LIMIT {
        return Err(at(COUNT_AT)(DecodeErrorKind::BadRegistry));
    }
    let mut accounts = BTreeMap::new();
    let mut prev: Option<u64> = None;
    for _ in 0..n {
        let start = r.offset();
        let account = field(r, Reader::u64)?;
        let key = field(r, Reader::bytes::<32>)?;
        // Strictly increasing ids: no duplicates, one encoding per header.
        if prev.is_some_and(|p| account <= p) {
            return Err(at(start)(DecodeErrorKind::BadRegistry));
        }
        prev = Some(account);
        accounts.insert(AccountId(account), key);
    }
    let header = Header {
        config,
        domain,
        liquidator,
        signers,
        accounts,
    };
    header.validate().map_err(|e| header_error(&header, e))
}

/// Iterator over input records. After the first error it yields nothing.
pub struct InputRecords<'a> {
    r: Reader<'a>,
    done: bool,
    header_bytes: &'a [u8],
}

impl<'a> InputRecords<'a> {
    /// The header's exact bytes, from the magic to the last registry entry.
    #[must_use]
    pub fn header_bytes(&self) -> &'a [u8] {
        self.header_bytes
    }

    /// Byte offset of the next record. Before the first record, this is
    /// the length of the header.
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.r.offset()
    }

    /// Like `next`, but also gives the record's exact bytes. After an error
    /// they are the bytes read so far, and nothing more is yielded.
    pub fn next_with_bytes(&mut self) -> Option<(Result<InputEvent, DecodeError>, &'a [u8])> {
        if self.done || self.r.at_end() {
            return None;
        }
        let start = self.r.offset();
        let item = read_input_event(&mut self.r).map_err(at(start));
        self.done = item.is_err();
        Some((item, self.r.since(start)))
    }
}

impl Iterator for InputRecords<'_> {
    type Item = Result<InputEvent, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_with_bytes().map(|(item, _)| item)
    }
}

fn read_input_event(r: &mut Reader<'_>) -> R<InputEvent> {
    let tag = r.u8()?;
    let ts = Ts(r.u64()?);
    let body = match tag {
        1 => {
            let order = NewOrder {
                account: AccountId(r.u64()?),
                signer: r.code(Signer::from_code)?,
                side: r.code(Side::from_code)?,
                kind: r.code(OrderKind::from_code)?,
                price: Price(r.u64()?),
                qty: Qty(r.u64()?),
                creation_ts: Ts(r.u64()?),
                client_order_id: r.u64()?,
                expiry_ts: Ts(r.u64()?),
            };
            InputBody::NewOrder(order, Sig(r.bytes::<64>()?))
        }
        2 => {
            let cancel = CancelOrder {
                account: AccountId(r.u64()?),
                target_client_order_id: r.u64()?,
                creation_ts: Ts(r.u64()?),
                client_order_id: r.u64()?,
            };
            InputBody::Cancel(cancel, Sig(r.bytes::<64>()?))
        }
        3 => InputBody::Tick,
        7 => InputBody::Checkpoint,
        8 => InputBody::Finalize {
            fill: FillId(r.u64()?),
        },
        9 => InputBody::Rollback {
            fill: FillId(r.u64()?),
            at_fault: r.code(Fault::from_code)?,
        },
        _ => return Err(DecodeErrorKind::UnknownTag),
    };
    Ok(InputEvent { ts, body })
}

/// Decodes a whole output log, failing on the first malformed record.
pub fn decode_output_log(bytes: &[u8]) -> Result<Vec<OutputRecord>, DecodeError> {
    let mut r = Reader::new(bytes, 0);
    read_header(&mut r, OUTPUT_MAGIC).map_err(at(0))?;
    let mut records = Vec::new();
    while !r.at_end() {
        let start = r.offset();
        records.push(read_output_record(&mut r).map_err(at(start))?);
    }
    Ok(records)
}

fn read_output_record(r: &mut Reader<'_>) -> R<OutputRecord> {
    let input_seq = r.u64()?;
    let ts = Ts(r.u64()?);
    let event = match r.u8()? {
        1 => OutputEvent::Accepted {
            order: OrderId(r.u64()?),
        },
        2 => OutputEvent::Rejected {
            reason: r.code(RejectReason::from_code)?,
        },
        3 => OutputEvent::Delayed {
            order: OrderId(r.u64()?),
            release_ts: Ts(r.u64()?),
        },
        4 => OutputEvent::Released {
            order: OrderId(r.u64()?),
        },
        5 => OutputEvent::Trade(Trade {
            fill: FillId(r.u64()?),
            taker_order: OrderId(r.u64()?),
            maker_order: OrderId(r.u64()?),
            taker_account: AccountId(r.u64()?),
            maker_account: AccountId(r.u64()?),
            taker_side: r.code(Side::from_code)?,
            price: Price(r.u64()?),
            qty: Qty(r.u64()?),
        }),
        6 => OutputEvent::Rested {
            order: OrderId(r.u64()?),
            side: r.code(Side::from_code)?,
            price: Price(r.u64()?),
            remaining: Qty(r.u64()?),
            priority: r.u64()?,
        },
        7 => OutputEvent::Cancelled {
            order: OrderId(r.u64()?),
            remaining: Qty(r.u64()?),
            reason: r.code(CancelReason::from_code)?,
        },
        12 => OutputEvent::Rematched {
            order: OrderId(r.u64()?),
            qty: Qty(r.u64()?),
        },
        13 => OutputEvent::Checkpointed {
            checkpoint: r.u64()?,
        },
        14 => OutputEvent::FillFinalized {
            fill: FillId(r.u64()?),
        },
        15 => OutputEvent::FillRolledBack {
            fill: FillId(r.u64()?),
            reason: r.code(RevertReason::from_code)?,
        },
        11 => OutputEvent::InputMalformed {
            error: DecodeError {
                offset: r.u64()?,
                kind: r.code(DecodeErrorKind::from_code)?,
            },
        },
        _ => return Err(DecodeErrorKind::UnknownTag),
    };
    Ok(OutputRecord {
        input_seq,
        ts,
        event,
    })
}

// ------------------------------------------- commit log and proof

/// Encodes a commit log. The replay produces commits in increasing input
/// order, which is the only order `decode_commit_log` accepts.
#[must_use]
pub fn encode_commit_log(commits: &[SignedCommit]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&COMMIT_MAGIC);
    buf.push(FORMAT_VERSION);
    for s in commits {
        let Commit {
            input_seq,
            checkpoint,
            leaf_count,
            root,
            chain_head,
        } = &s.commit;
        put_u64(&mut buf, *input_seq);
        put_u64(&mut buf, *checkpoint);
        put_u64(&mut buf, *leaf_count);
        buf.extend_from_slice(root);
        buf.extend_from_slice(chain_head);
        buf.extend_from_slice(&s.sig.0);
    }
    buf
}

/// Decodes a whole commit log without checking signatures.
pub fn decode_commit_log(bytes: &[u8]) -> Result<Vec<SignedCommit>, DecodeError> {
    let mut r = Reader::new(bytes, 0);
    read_header(&mut r, COMMIT_MAGIC).map_err(at(0))?;
    let mut commits: Vec<SignedCommit> = Vec::new();
    while !r.at_end() {
        let start = r.offset();
        let s = read_commit(&mut r).map_err(at(start))?;
        if commits
            .last()
            .is_some_and(|p| s.commit.input_seq <= p.commit.input_seq)
        {
            return Err(at(start)(DecodeErrorKind::BadCommitOrder));
        }
        commits.push(s);
    }
    Ok(commits)
}

fn read_commit(r: &mut Reader<'_>) -> R<SignedCommit> {
    let commit = Commit {
        input_seq: r.u64()?,
        checkpoint: r.u64()?,
        leaf_count: r.u64()?,
        root: r.bytes::<32>()?,
        chain_head: r.bytes::<32>()?,
    };
    Ok(SignedCommit {
        commit,
        sig: Sig(r.bytes::<64>()?),
    })
}

fn put_proof(buf: &mut Vec<u8>, p: &Proof) -> Option<()> {
    p.key.encode(buf);
    match &p.bottom {
        None => buf.push(0),
        Some(leaf) => {
            buf.push(1);
            leaf.encode(buf);
        }
    }
    if p.siblings.len() > DEPTH {
        return None;
    }
    let n = u16::try_from(p.siblings.len()).ok()?;
    buf.extend_from_slice(&n.to_le_bytes());
    for h in &p.siblings {
        buf.extend_from_slice(h);
    }
    Some(())
}

/// Encodes a proof; `None` if it has more than 256 siblings, which no
/// tree here gives.
#[must_use]
pub fn encode_proof(p: &InclusionProof) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&PROOF_MAGIC);
    buf.push(FORMAT_VERSION);
    put_u64(&mut buf, p.input_seq);
    put_proof(&mut buf, &p.proof)?;
    Some(buf)
}

/// Reads one proof; each error is reported at its field.
fn read_proof(r: &mut Reader<'_>) -> Result<Proof, DecodeError> {
    let key = field(r, LeafKey::read)?;
    let flag_at = r.offset();
    let bottom = match field(r, Reader::u8)? {
        0 => None,
        1 => Some(field(r, Leaf::read)?),
        _ => return Err(at(flag_at)(DecodeErrorKind::BadProof)),
    };
    let count_at = r.offset();
    let n = u16::from_le_bytes(field(r, Reader::bytes::<2>)?);
    if usize::from(n) > DEPTH {
        return Err(at(count_at)(DecodeErrorKind::BadProof));
    }
    let mut siblings = Vec::new();
    for _ in 0..n {
        siblings.push(field(r, Reader::bytes::<32>)?);
    }
    Ok(Proof {
        key,
        bottom,
        siblings,
    })
}

/// Decodes an inclusion proof without checking it. An error's offset is
/// that of the bad field.
pub fn decode_proof(bytes: &[u8]) -> Result<InclusionProof, DecodeError> {
    let mut r = Reader::new(bytes, 0);
    read_header(&mut r, PROOF_MAGIC).map_err(at(0))?;
    let input_seq = field(&mut r, Reader::u64)?;
    let proof = read_proof(&mut r)?;
    if !r.at_end() {
        return Err(at(r.offset())(DecodeErrorKind::BadProof));
    }
    Ok(InclusionProof { input_seq, proof })
}

// ------------------------------------------------------------ hex text

/// Parses exactly 64 hex digits (either case; no sign, prefix or spaces)
/// into 32 bytes.
#[must_use]
pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let digits = s.as_bytes();
    if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = digits.as_chunks::<2>();
    for (o, pair) in out.iter_mut().zip(pairs) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

// ------------------------------------------- simulated quotes

/// Encodes a simulated quote file, sorted by signer key. `None` if there
/// are more than [`ROOT_SIGNERS`] quotes or two name the same signer.
#[must_use]
pub fn encode_quotes(quotes: &[Quote]) -> Option<Vec<u8>> {
    let mut quotes = quotes.to_vec();
    quotes.sort_by_key(|q| q.signer);
    let twice = quotes
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.signer == b.signer));
    if quotes.len() > ROOT_SIGNERS || twice {
        return None;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(&QUOTES_MAGIC);
    buf.push(FORMAT_VERSION);
    buf.push(u8::try_from(quotes.len()).ok()?);
    for q in &quotes {
        buf.extend_from_slice(&q.signer);
        buf.extend_from_slice(&q.measurement);
        buf.extend_from_slice(&q.sig.0);
    }
    Some(buf)
}

/// Decodes a simulated quote file without checking signatures. An error's
/// offset is that of the bad field or quote.
pub fn decode_quotes(bytes: &[u8]) -> Result<Vec<Quote>, DecodeError> {
    let mut r = Reader::new(bytes, 0);
    read_header(&mut r, QUOTES_MAGIC).map_err(at(0))?;
    let count_at = r.offset();
    let n = field(&mut r, Reader::u8)?;
    if usize::from(n) > ROOT_SIGNERS {
        return Err(at(count_at)(DecodeErrorKind::BadQuotes));
    }
    let mut quotes: Vec<Quote> = Vec::new();
    for _ in 0..n {
        let start = r.offset();
        let q = (|| -> R<Quote> {
            Ok(Quote {
                signer: r.bytes::<32>()?,
                measurement: r.bytes::<32>()?,
                sig: Sig(r.bytes::<64>()?),
            })
        })()
        .map_err(at(start))?;
        if quotes.last().is_some_and(|p| q.signer <= p.signer) {
            return Err(at(start)(DecodeErrorKind::BadQuotes));
        }
        quotes.push(q);
    }
    if !r.at_end() {
        return Err(at(r.offset())(DecodeErrorKind::BadQuotes));
    }
    Ok(quotes)
}

/// Encoding unit tests.
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::types::MAX_SPEED_BUMP_NS;
    use Side::{Buy, Sell};

    #[test]
    fn every_enum_code_round_trips() {
        for &p in SelfTradePolicy::ALL {
            assert_eq!(SelfTradePolicy::from_code(p.code()), Some(p));
        }
        for &r in RejectReason::ALL {
            assert_eq!(RejectReason::from_code(r.code()), Some(r));
        }
        for &r in CancelReason::ALL {
            assert_eq!(CancelReason::from_code(r.code()), Some(r));
        }
        for &k in DecodeErrorKind::ALL {
            assert_eq!(DecodeErrorKind::from_code(k.code()), Some(k));
        }
        for &r in RevertReason::ALL {
            assert_eq!(RevertReason::from_code(r.code()), Some(r));
        }
        for &f in Fault::ALL {
            assert_eq!(Fault::from_code(f.code()), Some(f));
        }
        assert_eq!(Fault::from_code(2), None);
        assert_eq!(Side::from_code(2), None);
        assert_eq!(OrderKind::from_code(4), None);
        assert_eq!(Signer::from_code(2), None);
        // Retired codes stay unused.
        for code in [6, 7, 8, 9, 12, 13] {
            assert_eq!(RejectReason::from_code(code), None);
        }
    }

    /// Every input kind round-trips; the retired batch tags 4 to 6 are
    /// refused.
    #[test]
    fn input_records_round_trip_and_retired_tags_are_refused() {
        let h = crate::test_util::header(crate::test_util::config(0, SelfTradePolicy::Allow));
        let at = |body| InputEvent { ts: Ts(5), body };
        let events = [
            at(InputBody::Tick),
            at(InputBody::Checkpoint),
            at(InputBody::Finalize { fill: FillId(7) }),
            at(InputBody::Rollback {
                fill: FillId(8),
                at_fault: Fault::Taker,
            }),
        ];
        let bytes = encode_input_log(&h, &events);
        let (_, records) = decode_input_log(&bytes).unwrap();
        let got: Vec<_> = records.map(Result::unwrap).collect();
        assert_eq!(got, events);
        for tag in [4u8, 5, 6, 10] {
            let mut b = encode_input_log(&h, &[]);
            b.push(tag);
            b.extend_from_slice(&[0; 17]);
            let (_, mut records) = decode_input_log(&b).unwrap();
            let e = records.next().unwrap().unwrap_err();
            assert_eq!(e.kind, DecodeErrorKind::UnknownTag);
        }
    }

    #[test]
    fn output_log_round_trips_every_variant() {
        let t = Trade {
            fill: FillId(1),
            taker_order: OrderId(3),
            maker_order: OrderId(4),
            taker_account: AccountId(5),
            maker_account: AccountId(6),
            taker_side: Sell,
            price: Price(7),
            qty: Qty(8),
        };
        let events = [
            OutputEvent::Accepted { order: OrderId(1) },
            OutputEvent::Rejected {
                reason: RejectReason::DuplicateClientOrderId,
            },
            OutputEvent::Delayed {
                order: OrderId(1),
                release_ts: Ts(9),
            },
            OutputEvent::Released { order: OrderId(1) },
            OutputEvent::Rematched {
                order: OrderId(1),
                qty: Qty(5),
            },
            OutputEvent::Trade(t),
            OutputEvent::Rested {
                order: OrderId(1),
                side: Buy,
                price: Price(2),
                remaining: Qty(3),
                priority: 4,
            },
            OutputEvent::Cancelled {
                order: OrderId(1),
                remaining: Qty(2),
                reason: CancelReason::ReduceOnly,
            },
            OutputEvent::Checkpointed { checkpoint: 3 },
            OutputEvent::FillFinalized { fill: FillId(4) },
            OutputEvent::FillRolledBack {
                fill: FillId(5),
                reason: RevertReason::Stale,
            },
            OutputEvent::InputMalformed {
                error: DecodeError {
                    offset: 42,
                    kind: DecodeErrorKind::UnknownTag,
                },
            },
        ];
        let records: Vec<_> = events
            .iter()
            .zip(0u64..)
            .map(|(e, i)| OutputRecord {
                input_seq: i,
                ts: Ts(u64::MAX),
                event: *e,
            })
            .collect();
        let bytes = encode_output_log(&records);
        assert_eq!(decode_output_log(&bytes).unwrap(), records);
    }

    /// An invalid header can only reach the decoder as edited bytes, which
    /// it refuses.
    #[test]
    fn config_bounds_are_checked_on_decode() {
        let h = crate::test_util::header(crate::test_util::config(
            MAX_SPEED_BUMP_NS,
            SelfTradePolicy::Allow,
        ));
        let mut bytes = encode_input_log(&h, &[]);
        let (decoded, _) = decode_input_log(&bytes).unwrap();
        assert_eq!(decoded, h);
        bytes[21..29].copy_from_slice(&(MAX_SPEED_BUMP_NS + 1).to_le_bytes());
        let err = decode_input_log(&bytes).err();
        assert_eq!(
            err,
            Some(DecodeError {
                offset: SPEED_BUMP_AT,
                kind: DecodeErrorKind::BadConfig
            })
        );
    }
    fn signed(input_seq: u64) -> SignedCommit {
        SignedCommit {
            commit: Commit {
                input_seq,
                checkpoint: input_seq + 10,
                leaf_count: input_seq + 20,
                root: [1; 32],
                chain_head: [2; 32],
            },
            sig: Sig([3; 64]),
        }
    }

    #[test]
    fn commit_log_round_trips_and_refuses_bad_logs() {
        let commits = vec![signed(0), signed(1), signed(5)];
        let bytes = encode_commit_log(&commits);
        // Header, then 152 bytes per commit.
        assert_eq!(bytes.len(), 5 + 3 * 152);
        assert_eq!(decode_commit_log(&bytes).unwrap(), commits);
        assert_eq!(decode_commit_log(&encode_commit_log(&[])).unwrap(), vec![]);
        let err = |b: &[u8]| decode_commit_log(b).err().map(|e| (e.offset, e.kind));
        // Cut anywhere inside a commit: truncated, at that commit.
        for cut in 5..bytes.len() {
            if (cut - 5) % 152 != 0 {
                let start = 5 + (cut - 5) / 152 * 152;
                assert_eq!(
                    err(&bytes[..cut]),
                    Some((start as u64, DecodeErrorKind::Truncated))
                );
            }
        }
        // Input sequence numbers must strictly increase.
        for order in [[1, 1], [2, 1]] {
            let b = encode_commit_log(&[signed(order[0]), signed(order[1])]);
            assert_eq!(err(&b), Some((157, DecodeErrorKind::BadCommitOrder)));
        }
        let mut magic = bytes.clone();
        magic[0] = b'X';
        assert_eq!(err(&magic), Some((0, DecodeErrorKind::BadMagic)));
        let mut version = bytes.clone();
        version[4] = FORMAT_VERSION - 1;
        assert_eq!(
            err(&version),
            Some((0, DecodeErrorKind::UnsupportedVersion))
        );
        // Another file type's magic is refused too.
        let out = encode_output_log(&[]);
        assert_eq!(err(&out), Some((0, DecodeErrorKind::BadMagic)));
    }

    fn leaf_proof(path_len: usize) -> Proof {
        Proof {
            key: LeafKey::Watermark(AccountId(1), crate::Stream::Cancels),
            bottom: Some(Leaf::Watermark(AccountId(1), crate::Stream::Cancels, Ts(2))),
            siblings: (0..path_len).map(|i| [i as u8; 32]).collect(),
        }
    }

    fn live(path_len: usize) -> InclusionProof {
        InclusionProof {
            input_seq: 7,
            proof: leaf_proof(path_len),
        }
    }

    #[test]
    fn proof_round_trips_and_refuses_bad_proofs() {
        for n in [0, 1, 4, DEPTH] {
            let p = live(n);
            assert_eq!(decode_proof(&encode_proof(&p).unwrap()).unwrap(), p);
        }
        assert_eq!(encode_proof(&live(DEPTH + 1)), None);
        let empty = InclusionProof {
            input_seq: 7,
            proof: Proof {
                bottom: None,
                ..leaf_proof(3)
            },
        };
        assert_eq!(decode_proof(&encode_proof(&empty).unwrap()).unwrap(), empty);
        let err = |b: &[u8]| decode_proof(b).err().map(|e| (e.offset, e.kind));
        let bytes = encode_proof(&live(2)).unwrap();
        // magic+version 5, input_seq to 13, key 10 bytes to 23, flag at 23,
        // leaf 18 bytes to 42, count 2 bytes to 44, then 2 × 32.
        assert_eq!(bytes.len(), 44 + 2 * 32);
        for cut in 0..bytes.len() {
            assert!(err(&bytes[..cut]).is_some(), "cut {cut}");
        }
        assert_eq!(err(&bytes[..10]), Some((5, DecodeErrorKind::Truncated)));
        assert_eq!(err(&bytes[..30]), Some((24, DecodeErrorKind::Truncated)));
        assert_eq!(err(&bytes[..43]), Some((42, DecodeErrorKind::Truncated)));
        let mut extra = bytes.clone();
        extra.push(0);
        assert_eq!(
            err(&extra),
            Some((bytes.len() as u64, DecodeErrorKind::BadProof))
        );
        let mut long = encode_proof(&live(DEPTH)).unwrap();
        long[42..44].copy_from_slice(&(DEPTH as u16 + 1).to_le_bytes());
        assert_eq!(err(&long), Some((42, DecodeErrorKind::BadProof)));
        let mut key_type = bytes.clone();
        key_type[13] = 0;
        assert_eq!(err(&key_type), Some((13, DecodeErrorKind::UnknownTag)));
        let mut key_stream = bytes.clone();
        key_stream[22] = 9;
        assert_eq!(err(&key_stream), Some((13, DecodeErrorKind::BadEnumValue)));
        let mut flag = bytes.clone();
        flag[23] = 2;
        assert_eq!(err(&flag), Some((23, DecodeErrorKind::BadProof)));
        let mut leaf_type = bytes.clone();
        leaf_type[24] = 0;
        assert_eq!(err(&leaf_type), Some((24, DecodeErrorKind::UnknownTag)));
        let mut stream = bytes.clone();
        stream[33] = 9;
        assert_eq!(err(&stream), Some((24, DecodeErrorKind::BadEnumValue)));
        let mut version = bytes.clone();
        version[4] = FORMAT_VERSION - 1;
        assert_eq!(
            err(&version),
            Some((0, DecodeErrorKind::UnsupportedVersion))
        );
    }

    /// The simulated quote file: round trip, and every malformed shape
    /// refused at its offset.
    #[test]
    fn quote_files_round_trip_and_refuse_bad_shapes() {
        use crate::sim::{measure, sign_quote};
        let vendor = crate::test_keys::sim_vendor();
        let mut quotes: Vec<Quote> = (0..3)
            .map(|i| {
                let k = crate::test_keys::signer(i).verifying_key().to_bytes();
                sign_quote(&vendor, 7, k, measure(&[u8::try_from(i).unwrap()]))
            })
            .collect();
        quotes.sort_by_key(|q| q.signer);
        for n in 0..=3 {
            let bytes = encode_quotes(&quotes[..n]).unwrap();
            assert_eq!(bytes.len(), 6 + 128 * n);
            assert_eq!(decode_quotes(&bytes).unwrap(), quotes[..n]);
        }
        // The encoder sorts, and refuses what no file can hold.
        let mut reversed = quotes.clone();
        reversed.reverse();
        assert_eq!(encode_quotes(&reversed), encode_quotes(&quotes));
        assert_eq!(encode_quotes(&[quotes[0], quotes[1], quotes[0]]), None);
        assert_eq!(
            encode_quotes(&[quotes.clone(), quotes.clone()].concat()),
            None
        );
        let good = encode_quotes(&quotes).unwrap();
        let err = |b: &[u8]| decode_quotes(b).err().map(|e| (e.offset, e.kind));
        let mut four = good.clone();
        four[5] = 4;
        assert_eq!(err(&four), Some((5, DecodeErrorKind::BadQuotes)));
        let mut extra = good.clone();
        extra.push(0);
        assert_eq!(err(&extra), Some((390, DecodeErrorKind::BadQuotes)));
        assert_eq!(err(&good[..389]), Some((262, DecodeErrorKind::Truncated)));
        // Out of order, or one signer twice.
        let mut swapped = good.clone();
        swapped[6..134].copy_from_slice(&good[134..262]);
        swapped[134..262].copy_from_slice(&good[6..134]);
        assert_eq!(err(&swapped), Some((134, DecodeErrorKind::BadQuotes)));
        let mut twice = good.clone();
        twice[134..262].copy_from_slice(&good[6..134]);
        assert_eq!(err(&twice), Some((134, DecodeErrorKind::BadQuotes)));
        let mut magic = good.clone();
        magic[0] = b'X';
        assert_eq!(err(&magic), Some((0, DecodeErrorKind::BadMagic)));
        let mut version = good.clone();
        version[4] = FORMAT_VERSION - 1;
        assert_eq!(
            err(&version),
            Some((0, DecodeErrorKind::UnsupportedVersion))
        );
    }

    #[test]
    fn hex32_takes_exactly_64_hex_digits() {
        let lower = "00ff".repeat(16);
        let want: Vec<u8> = (0..32).map(|i| if i % 2 == 0 { 0 } else { 0xff }).collect();
        assert_eq!(parse_hex32(&lower).map(|b| b.to_vec()), Some(want));
        assert_eq!(parse_hex32(&lower.to_uppercase()), parse_hex32(&lower));
        for bad in [
            &lower[1..],
            &format!("{lower}0"),
            &format!("+{}", &lower[1..]),
            &format!(" {}", &lower[1..]),
            &lower.replace('f', "g"),
        ] {
            assert_eq!(parse_hex32(bad), None, "{bad:?}");
        }
        // Non-ASCII input of the right byte length is refused, not split.
        assert_eq!(parse_hex32(&"é".repeat(32)), None);
    }
}
