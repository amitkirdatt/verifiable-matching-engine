//! Writes a small signed input log with the **test-only** keys. With a second
//! argument PREFIX, also writes each signer's commit log and SIMULATED quote files.

use std::process::ExitCode;

use vme_engine::auth::{sign_cancel, sign_order};
use vme_engine::codec::{encode_commit_log, encode_input_log, encode_quotes};
use vme_engine::commit::sign_commit;
use vme_engine::{
    sim, test_keys, AccountId, CancelOrder, Config, Domain, Fault, FillId, InputBody, InputEvent,
    NewOrder, OrderKind, Price, Qty, SelfTradePolicy, Side, Signer, Ts, STALE_FILL_NS,
};

/// One millisecond in ns.
const MS: u64 = 1_000_000;

const DOMAIN: Domain = Domain {
    deployment_id: 1,
    market_id: 1,
};

/// A signed order, created at `ts`, valid for an hour; `ts` is also its
/// client order id.
fn order(ts: u64, account: u64, side: Side, kind: OrderKind, price: u64, qty: u64) -> InputEvent {
    let o = NewOrder {
        account: AccountId(account),
        signer: Signer::Account,
        side,
        kind,
        price: Price(price),
        qty: Qty(qty),
        creation_ts: Ts(ts),
        client_order_id: ts,
        expiry_ts: Ts(ts.saturating_add(3_600_000 * MS)),
    };
    let sig = sign_order(&test_keys::account(account), DOMAIN, &o);
    InputEvent {
        ts: Ts(ts),
        body: InputBody::NewOrder(o, sig),
    }
}

/// A signed cancel, created at `ts`, of the account's live order with
/// client order id `target`.
fn cancel(ts: u64, account: u64, target: u64) -> InputEvent {
    let c = CancelOrder {
        account: AccountId(account),
        target_client_order_id: target,
        creation_ts: Ts(ts),
        client_order_id: ts,
    };
    let sig = sign_cancel(&test_keys::account(account), DOMAIN, &c);
    InputEvent {
        ts: Ts(ts),
        body: InputBody::Cancel(c, sig),
    }
}

fn at(ts: u64, body: InputBody) -> InputEvent {
    InputEvent { ts: Ts(ts), body }
}

fn main() -> ExitCode {
    let Some(path) = std::env::args().nth(1) else {
        eprintln!("usage: sample_log <output.vmei> [<prefix>]");
        return ExitCode::from(2);
    };
    let prefix = std::env::args().nth(2);
    let config = Config {
        max_price: Price(1_000_000),
        max_qty: Qty(1_000_000),
        speed_bump_ns: MS,
        self_trade: SelfTradePolicy::CancelMaker,
        max_open_orders: 10_000,
        max_pending_fills: 1_024,
        max_reverts: 3,
        max_open_orders_per_account: 200,
        max_recent_orders_per_key: 10_000,
    };
    let header = match test_keys::header(config, DOMAIN, &[1, 2, 3, 4, 5]).validate() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("bad header: {e}");
            return ExitCode::from(1);
        }
    };
    use OrderKind::{Ioc, Limit, PostOnly, ReduceOnlyIoc};
    use Side::{Buy, Sell};
    // The comments say what `vme replay --text` printed for this log.
    let events = [
        // Build a book, then a taker sweeps it after the bump.
        order(0, 1, Sell, PostOnly, 101, 5), // seq 0: post-only, rests at once
        order(MS, 2, Sell, Limit, 100, 3),   // seq 1: waits until 2 ms
        order(MS + 1, 3, Buy, Limit, 99, 8), // seq 2: waits until 2 ms + 1 ns
        at(5 * MS, InputBody::Tick),         // seq 3: releases 1 and 2; both rest
        order(6 * MS, 4, Buy, Limit, 101, 6), // seq 4: waits until 7 ms
        order(6 * MS + 1, 1, Sell, PostOnly, 99, 1), // seq 5: would cross 99, rejected
        at(8 * MS, InputBody::Tick), // seq 6: releases 4: fill 0 (3 at 100), fill 1 (3 at 101)
        order(9 * MS, 4, Sell, ReduceOnlyIoc, 99, 10), // seq 7: waits until 10 ms
        // seq 8 releases 7 first: fill 2 sells 6 at 99, account 4 is flat, so
        // the other 4 are cancelled (ReduceOnly). Then checkpoint 0.
        at(10 * MS, InputBody::Checkpoint),
        order(11 * MS, 5, Sell, Ioc, 90, 2), // seq 9: waits until 12 ms
        at(13 * MS, InputBody::Checkpoint),  // seq 10: releases 9 (fill 3: 2 at 99), checkpoint 1
        at(14 * MS, InputBody::Finalize { fill: FillId(0) }), // seq 11
        // seq 12: account 1 failed to settle fill 1: its order's 2 lots left
        // are cancelled, and seq 4's 3 lots come back and rest at 101.
        at(
            15 * MS,
            InputBody::Rollback {
                fill: FillId(1),
                at_fault: Fault::Maker,
            },
        ),
        // seq 13: account 5 failed to settle fill 3: its balances are undone.
        at(
            15 * MS + 1,
            InputBody::Rollback {
                fill: FillId(3),
                at_fault: Fault::Taker,
            },
        ),
        // seq 14: account 4 cancels its 3 lots resting at 101 (client order
        // id 6 ms, its creation time).
        cancel(16 * MS, 4, 6 * MS),
        // seq 15: account 3 sells 1 at 99; at release (seq 16) it rests.
        order(17 * MS, 3, Sell, Limit, 99, 1),
        at(20 * MS, InputBody::Tick),
        // seq 17: rejected, the timestamp goes backwards.
        at(19 * MS, InputBody::Tick),
        // seq 18: seq 14's signed cancel sent again: rejected (Replayed).
        InputEvent {
            ts: Ts(21 * MS),
            ..cancel(16 * MS, 4, 6 * MS)
        },
        // seq 19: more than 5 minutes after fill 2 matched, it is still
        // pending, so it is rolled back as stale. Then checkpoint 2.
        at(10 * MS + STALE_FILL_NS + 1, InputBody::Checkpoint),
    ];
    let bytes = encode_input_log(&header, &events);
    if let Err(e) = std::fs::write(&path, &bytes) {
        eprintln!("write {path}: {e}");
        return ExitCode::from(1);
    }
    println!(
        "wrote {} events ({} bytes) to {path}",
        events.len(),
        bytes.len()
    );
    if let Some(prefix) = prefix {
        let replayed = match vme_engine::replay(&bytes) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("replay: {e:?}");
                return ExitCode::from(1);
            }
        };
        let write = |path: &str, data: &[u8]| {
            std::fs::write(path, data).map_err(|e| eprintln!("write {path}: {e}"))
        };
        // Each root signer replays and signs its own commit log.
        for i in 0..3 {
            let key = test_keys::signer(i);
            let signed: Vec<_> = replayed
                .commits
                .iter()
                .map(|c| sign_commit(&key, DOMAIN, *c))
                .collect();
            let path = format!("{prefix}-signer{i}.vmec");
            if write(&path, &encode_commit_log(&signed)).is_err() {
                return ExitCode::from(1);
            }
            println!(
                "wrote {} commits, signed with TEST-ONLY root signer key {i}, to {path}",
                signed.len()
            );
        }
        // SIMULATION: every signer is said to run the same build file, and
        // the TEST-ONLY vendor key signs a quote for each.
        let build_path = format!("{prefix}-build.txt");
        let m = sim::measure(SIM_BUILD.as_bytes());
        let vendor = test_keys::sim_vendor();
        let quotes: Vec<_> = (0..3)
            .map(|i| {
                let key = test_keys::signer(i).verifying_key().to_bytes();
                sim::sign_quote(&vendor, DOMAIN.deployment_id, key, m)
            })
            .collect();
        let quotes_path = format!("{prefix}.vmeq");
        let allow_path = format!("{prefix}-allow.txt");
        let allow = format!(
            "# SIMULATED measurement allow-list: not attestation.\n# The measurement of {build_path}.\n{}\n",
            hex(&m)
        );
        let Some(quote_file) = encode_quotes(&quotes) else {
            return ExitCode::from(1);
        };
        if write(&build_path, SIM_BUILD.as_bytes()).is_err()
            || write(&quotes_path, &quote_file).is_err()
            || write(&allow_path, allow.as_bytes()).is_err()
        {
            return ExitCode::from(1);
        }
        println!(
            "wrote SIMULATED quotes by the TEST-ONLY vendor key {} to {quotes_path}, the stand-in build to {build_path}, and the allow-list to {allow_path}",
            hex(&vendor.verifying_key().to_bytes())
        );
    }
    ExitCode::SUCCESS
}

/// SIMULATION: the contents of the file that stands for the signers'
/// build.
const SIM_BUILD: &str = "SIMULATED root signer build: vme sample\n";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
