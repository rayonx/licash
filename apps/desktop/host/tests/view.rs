//! The JSON the host answers, as the shared view's types read it: one
//! value of each, written as TypeScript to `apps/ui/test/fixtures.ts`,
//! which the view's type check then reads against `apps/ui/src/types.ts`.
//! Changed here, the file is written again with `LICASH_BLESS=1`.

use licash_desktop::{failure, Connection, ConnectionKind, Reach, State};
use licash_mobile::{
    Activity, Balance, Code, ContractRange, ContractTerms, FoundHub, Hub, HubRails, HubWay,
    HubWays, InvoiceQuote, Kind, LicashError, LightningInvoice, LnurlPay, Network, Paid, PayQuote,
    PayoutQuote, Rate, Scan, Scanned, State as Stage, UpgradeCount, UpgradeHub, UpgradeSummary,
    ViaProvider,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

fn activity() -> Activity {
    Activity {
        id: "a1".into(),
        kind: Kind::Received,
        state: Stage::Pending,
        amount_msat: 21_000,
        fee_msat: 1_000,
        detail: "hub.example".into(),
        at: Some(1_700_000_000),
        memo: Some("coffee".into()),
        from: None,
        code: None,
        to: None,
    }
}

fn hub() -> Hub {
    let rate = Rate {
        base_msat: 1_000,
        ppm: 100,
    };
    Hub {
        url: "https://hub.example".into(),
        fee_base_msat: 1_000,
        fee_output_msat: 0,
        silent: true,
        mailbox: true,
        lock_fee: rate,
        refund_fee: rate,
        contracts: None,
        rune: None,
    }
}

fn payout() -> PayoutQuote {
    PayoutQuote {
        address: "bcrt1q...".into(),
        amount: 10_000,
        fee_msat: 300_000,
        provider_fee_msat: 100_000,
        claim_fee: 150,
        lock_fee_msat: 1_000,
        least_amount: 7_600,
        hub: "https://hub.example".into(),
        provider: "https://swaps.example".into(),
        provider_name: Some("Swaps".into()),
        depth: 1,
    }
}

/// `value` as the wallet's own type: its fields all named, as its type
/// has them, and written as that type writes them.
fn of<T: Serialize + DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("a value of the wallet's type")
}

/// A host's answer to `method`, for a fixture.
fn answered(host: &licash_desktop::Host, method: &str, args: Value) -> Value {
    host.call(method, args)
        .unwrap_or_else(|e| panic!("{method}: {e}"))
}

/// `export const name: Type = json;`, a line of the fixtures.
fn constant(name: &str, ty: &str, value: impl Serialize) -> String {
    let json = serde_json::to_string_pretty(&value).unwrap();
    format!("export const {name}: {ty} = {json};\n")
}

#[test]
fn the_view_reads_what_the_host_answers() {
    let state = State {
        open: true,
        network: Some(Network::Mutinynet),
        chain: Some("esplora+https://mutinynet.example/api".into()),
        tor: false,
        scan: Some(Scan {
            from: 10,
            next: 21,
            height: 20,
            tweaks: true,
            found: 1,
            found_value: 50_000,
        }),
        incoming: vec![activity()],
        exits: vec![],
        backup: None,
        problem: Some("the mailbox: unreachable".into()),
        upgrade: None,
        connections: vec![
            Connection {
                kind: ConnectionKind::Bitcoin,
                name: "Bitcoin".into(),
                state: Reach::Trying,
                detail: "Catching up: block 21 of 20".into(),
                ms: None,
                url: None,
            },
            Connection {
                kind: ConnectionKind::Hub,
                name: "hub.example".into(),
                state: Reach::Ok,
                detail: "Reached".into(),
                ms: Some(241),
                url: Some("https://hub.example".into()),
            },
            Connection {
                kind: ConnectionKind::Relays,
                name: "Mailbox relays".into(),
                state: Reach::Down,
                detail: "None reached: payments to you wait there until one is".into(),
                ms: None,
                url: None,
            },
            Connection {
                kind: ConnectionKind::Tor,
                name: "Tor".into(),
                state: Reach::Down,
                detail: "Stuck: no route".into(),
                ms: None,
                url: None,
            },
        ],
        checking: false,
        revision: 7,
    };
    let scanned = [
        Scanned::Code {
            amount_msat: Some(1_000),
            notes: true,
            reference: None,
            memo: None,
        },
        Scanned::Visit {
            amount_msat: None,
            reference: None,
            memo: None,
        },
        Scanned::Bitcoin {
            address: "bcrt1q...".into(),
            amount: Some(1_000),
        },
        Scanned::Payment,
        Scanned::Invoice {
            amount_msat: 1_000,
            description: None,
        },
        Scanned::Lnurl {
            payee: "someone@example.com".into(),
        },
    ];
    let failures = [
        failure(LicashError::Insufficient {
            needed_msat: 2_000,
            available_msat: 1_000,
        }),
        failure(LicashError::UnknownHub {
            url: "https://hub.example".into(),
        }),
        failure(LicashError::NeedsTor),
    ];
    let mut fixtures = String::from(
        "// Written by licash-desktop's tests (apps/desktop/host/tests/view.rs):\n\
         // what the host answers, typed as the view reads it. Not by hand.\n\n\
         import type {\n  Activity,\n  AppTerms,\n  Balance,\n  BalancePoint,\n  BalanceSample,\n  \
         BackupFound,\n  BackupStep,\n  Bridge,\n  BridgeAccount,\n  BridgeTopUp,\n  Code,\n  ColdStorage,\n  \
         ConnectedApp,\n  Contact,\n  Contract,\n  ContractExit,\n  ContractFee,\n  ContractFit,\n  ContractInspection,\n  \
         ContractOffer,\n  ContractQuote,\n  ContractSafety,\n  DonationAddress,\n  ExitConsent,\n  \
         ExportedNotes,\n  ExtraCode,\n  Failure,\n  FeesRaised,\n  ForceCloseFees,\n  \
         FoundHub,\n  FrozenHub,\n  Holding,\n  HostState,\n  Hub,\n  HubExport,\n  HubWays,\n  \
         ImportedNotes,\n  ImportSource,\n  InvoiceQuote,\n  LightningInvoice,\n  LnurlPay,\n  \
         MoveQuote,\n  Notes,\n  Paid,\n  PaidContract,\n  PaidContractQuote,\n  \
         PayoutQuote,\n  PayQuote,\n  PreparedBackup,\n  Recovery,\n  Scanned,\n  \
         StateBundle,\n  Stats,\n  Storage,\n  TorStatus,\n  UpgradeSummary,\n} from \"../src/types\";\n\n",
    );
    fixtures += &constant("state", "HostState", &state);
    fixtures += &constant("history", "Activity[]", [activity()]);
    fixtures += &constant(
        "upgrade",
        "UpgradeSummary",
        UpgradeSummary {
            network: "mutinynet".into(),
            notes: vec![UpgradeHub {
                hub: "https://hub.example".into(),
                count: 3,
                msat: 12_500_000,
            }],
            contracts: UpgradeCount {
                count: 1,
                total: 200_000,
            },
            payouts: 1,
            deposits: 0,
            owed_locks: 0,
            unconfirmed_spends: 0,
            coins: UpgradeCount {
                count: 2,
                total: 150_000,
            },
            cold: Some(UpgradeCount {
                count: 1,
                total: 40_000,
            }),
            pending: true,
        },
    );
    fixtures += &constant(
        "balance",
        "Balance",
        Balance {
            notes_msat: 1_000_000,
            notes_pending_msat: 0,
            onchain: 50_000,
            moving: 0,
            kept: 0,
            opening: 0,
            covered_msat: 0,
            reserved: 0,
            fees: 0,
            opening_coins: 0,
            returning: 0,
        },
    );
    fixtures += &constant(
        "found",
        "FoundHub[]",
        [FoundHub {
            name: Some("Hub".into()),
            hub: hub(),
            ways: None,
        }],
    );
    let way = |providers, most: Option<u64>, fee: Option<u64>| HubWay {
        providers,
        most_msat: most.map(|sat| sat * 1_000),
        fee_msat: fee.map(|sat| sat * 1_000),
    };
    let none = way(0, None, None);
    fixtures += &constant(
        "hubWays",
        "HubWays",
        HubWays {
            amount_msat: 100_000_000,
            into: way(3, Some(2_000_000), Some(250)),
            out: way(2, Some(500_000), Some(400)),
            into_by: HubRails {
                licash: way(1, Some(1_000_000), Some(250)),
                onchain: way(2, Some(2_000_000), Some(300)),
                lightning: none,
            },
            out_by: HubRails {
                licash: none,
                onchain: way(2, Some(500_000), Some(400)),
                lightning: way(1, Some(100_000), Some(0)),
            },
        },
    );
    fixtures += &constant(
        "noWays",
        "HubWays",
        HubWays {
            amount_msat: 100_000_000,
            into: way(1, Some(300_000), Some(500)),
            out: none,
            into_by: HubRails {
                licash: none,
                onchain: way(1, Some(300_000), Some(500)),
                lightning: none,
            },
            out_by: HubRails {
                licash: none,
                onchain: none,
                lightning: none,
            },
        },
    );
    fixtures += &constant(
        "code",
        "Code",
        Code {
            text: "licash1...".into(),
            qr: "LICASH1...".into(),
            address: None,
            silent: Some("sprt1...".into()),
        },
    );
    fixtures += &constant("scanned", "Scanned[]", scanned);
    fixtures += &constant(
        "payQuote",
        "PayQuote",
        PayQuote {
            hub: "https://hub.example".into(),
            amount_msat: 10_000,
            fee_msat: 1_000,
            swap_from: None,
            swapped_msat: 0,
            swap_fee_msat: 0,
            trusted: true,
            reference: None,
            memo: None,
        },
    );
    fixtures += &constant(
        "paid",
        "Paid",
        Paid {
            id: "p1".into(),
            amount_msat: 10_000,
            hub: "https://hub.example".into(),
            kept: true,
            delivered: false,
            handover: None,
            undelivered: None,
        },
    );
    fixtures += &constant(
        "invoiceQuote",
        "InvoiceQuote",
        InvoiceQuote {
            hub: "https://hub.example".into(),
            amount_msat: 10_000,
            fee_msat: 2_000,
            description: Some("coffee".into()),
            provider: ViaProvider {
                url: "https://swaps.example".into(),
                name: None,
                fee_msat: 1_000,
                lock_fee_msat: 1_000,
                refund_blocks: 144,
            },
        },
    );
    fixtures += &constant(
        "invoice",
        "LightningInvoice",
        LightningInvoice {
            hash: "00".repeat(32),
            hub: "https://hub.example".into(),
            amount_msat: 10_000,
            request: Some("lnbcrt...".into()),
            asks_msat: Some(10_100),
            state: Stage::Done,
            reason: None,
        },
    );
    fixtures += &constant(
        "lnurl",
        "LnurlPay",
        LnurlPay {
            payee: "someone@example.com".into(),
            min_msat: 1_000,
            max_msat: 1_000_000,
            description: None,
            callback: "https://example.com/callback".into(),
            metadata: "[]".into(),
        },
    );
    fixtures += &constant("payout", "PayoutQuote", payout());
    fixtures += &constant("failures", "Failure[]", failures);
    fixtures += &more();

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ui/test/fixtures.ts");
    if std::env::var_os("LICASH_BLESS").is_some() {
        std::fs::write(path, &fixtures).unwrap();
    }
    let written = std::fs::read_to_string(path).unwrap_or_default();
    assert!(
        written == fixtures,
        "{path} is not what the host answers: write it again with LICASH_BLESS=1"
    );
}

/// What the calls beyond a payment answer, one of each: from a real host
/// where one is at hand without a network, else a value of the wallet's
/// type with every field named.
fn more() -> String {
    let mut out = String::new();
    let (dir, rate) = (
        tempfile::tempdir().unwrap(),
        json!({"base_msat": 1000, "ppm": 100}),
    );
    let host = licash_desktop::Host::new(dir.path(), |_: &State| {}).unwrap();
    answered(&host, "create", json!({"network": "regtest"}));
    let fees = json!({"spend": rate, "lock": rate, "refund": rate, "output_msat": 0});
    let coin = json!({"outpoint": "00".repeat(32) + ":0", "value": 100_000});
    let range = json!({"min_cap": 10_000, "max_cap": 1_000_000, "min_blocks": 144,
        "max_blocks": 52_560, "per_coin": 10, "reserve": 1_000, "fee": 500,
        "ppm_year": 20_000, "ppm_year_funded": 10_000, "year_blocks": 52_560});
    let quote = json!({"hub": "https://hub.example", "price": 900, "cap": 100_000,
        "blocks": 4_320, "protects_for": 4_000, "mock": false, "coin": 120_000,
        "download": 1_000_000, "range": range, "after_assert": 144, "lost_blocks": 600, "coins": [coin],
        "suggested_cap": 100_000, "suggested_blocks": 4_320, "dust": 330,
        "exit_blocks": 2_016, "costly": []});
    let app = json!({"key": "ab".repeat(32), "name": "Wallet app", "pay": true,
        "receive": true, "max_payment_msat": 1_000_000, "budget_msat": 10_000_000,
        "period": "monthly", "spent_msat": 5_000, "expires_at": null, "revoked": false,
        "created_at": 1_700_000_000});
    let imported = json!({"source": "bridge", "added": 3, "amount_msat": 7_000, "known": 1,
        "unknown": 0, "locks": 0, "locked_msat": 0});
    let tpub = {
        use bitcoin::bip32::{Xpriv, Xpub};
        let master = Xpriv::new_master(bitcoin::NetworkKind::Test, &[0xc0; 32]).unwrap();
        Xpub::from_priv(&bitcoin::secp256k1::Secp256k1::new(), &master).to_string()
    };
    let cold = answered(
        &host,
        "set_cold",
        json!({"key": tpub, "script": "tr", "threshold": 50_000, "keep": 0,
               "max_fee_percent": 1.0, "birthday": 1, "privacy": true}),
    );
    let mut add = |name: &str, ty: &str, value: Value| out += &constant(name, ty, value);
    // Everyday.
    add(
        "contacts",
        "Contact[]",
        json!([of::<licash_mobile::Contact>(
            json!({"name": "Alice", "code": "licash1..."})
        )]),
    );
    add(
        "holdings",
        "Holding[]",
        json!([{"hub": "https://hub.example",
        "available_msat": 5_000, "pending_msat": 0}]),
    );
    add(
        "notes",
        "Notes[]",
        json!([{"hub": "https://hub.example",
        "amount_msat": 5_000, "known_to_hub": false}]),
    );
    add(
        "stats",
        "Stats",
        json!(of::<licash_mobile::Stats>(json!({
        "events": [{"id": "e1", "flow": "sent", "way": "licash", "state": "done",
            "at": 1_700_000_000, "took": 2, "amount_msat": 1_000, "fee_msat": 10,
            "hub_fee_msat": 5, "provider_fee_msat": null, "network_fee_msat": null}]}))),
    );
    add(
        "balancePoints",
        "BalancePoint[]",
        json!([of::<licash_mobile::BalancePoint>(json!({
        "at": 1_700_000_000, "licash_msat": 5_000, "bitcoin_msat": 1_000,
        "hubs": [{"hub": "https://hub.example", "amount_msat": 5_000}]}))]),
    );
    let balance = answered(&host, "balance", Value::Null);
    add(
        "balanceSamples",
        "BalanceSample[]",
        json!([of::<licash_mobile::BalanceSample>(
            json!({"at": 1_700_000_000, "balance": balance})
        )]),
    );
    add(
        "feesRaised",
        "FeesRaised[]",
        json!([{"hub": "https://hub.example",
        "charged": fees, "agreed": fees}]),
    );
    add(
        "extraCodes",
        "ExtraCode[]",
        json!([{"index": 1, "label": "Shop", "created_at": 1_700_000_000,
        "code": null, "received_msat": 2_000, "payments": 2, "fees_msat": 4}]),
    );
    add(
        "donation",
        "DonationAddress",
        json!({"lnurl": "lnurl1...", "address": "me@example.com",
        "provider": "https://swaps.example", "name": null, "fee_base_msat": 1_000,
        "fee_ppm": 100, "min_msat": 1_000, "max_msat": 1_000_000, "stocked": true,
        "reachable": true, "name_fee_msat": 0}),
    );
    add(
        "moveQuote",
        "MoveQuote[]",
        json!([{"from": "https://a.example", "to": "https://b.example",
        "amount_msat": 5_000, "fee_msat": 30, "lock_fee_msat": 1, "margin": 6,
        "provider": "https://swaps.example", "provider_name": null}]),
    );
    add(
        "torStatus",
        "TorStatus | null",
        json!({"percent": 100, "ready": true,
        "summary": "ready", "blocked": null}),
    );
    // What the host keeps: sizes depend on the machine, the shape does not.
    add(
        "storage",
        "Storage",
        json!({"total": 5_300_000, "wallet": 1_200_000, "tor": 4_000_000, "logs": 100_000}),
    );
    add(
        "logLines",
        "string[]",
        json!(["2026-12-05T10:00:00.000000Z  INFO licash_desktop: opened a wallet of mutinynet"]),
    );
    add(
        "frozen",
        "FrozenHub[]",
        json!([of::<licash_mobile::FrozenHub>(json!({
        "hub": "https://hub.example", "pairing": "pair", "frozen_at": 1_700_000_000}))]),
    );
    add(
        "hubExport",
        "HubExport",
        json!(of::<licash_mobile::HubExport>(json!({
        "hub": "https://hub.example", "export": "notes...", "notes": 3,
        "amount_msat": 3_000, "locks": 0, "locked_msat": 0}))),
    );
    // Vaults.
    add(
        "contract",
        "Contract",
        json!({"id": "c1", "hub": "https://hub.example",
        "state": {"type": "protecting"}, "mock": false, "cap": 100_000, "covers_msat": 100_000_000,
        "price": 900, "reserve": 1_000, "funded": 0, "funded_received": false, "paid_from": 0,
        "protects_until": 900_000, "renew_by": 899_000, "closes_at": 901_000, "funding": null, "created_at": 1_700_000_000,
        "step": {"type": "preparing", "seconds": 4}, "transfer": {"bytes": 10, "seconds": 2, "expected": 100, "expected_known": true},
        "seconds_left": 900, "progress": 20}),
    );
    add("contractQuote", "ContractQuote", quote.clone());
    // A hub's vaults as the wallet reads them: of a range to choose within, and fixed.
    let ranged = ContractTerms {
        cap: 10_000,
        price: 1_500,
        blocks: 144,
        mock: false,
        range: Some(of::<ContractRange>(range.clone())),
        funds: Some(500_000),
        full: false,
        exit_blocks: Some(2_016),
    };
    add(
        "hubWithVaults",
        "Hub",
        json!(Hub {
            contracts: Some(ranged),
            ..hub()
        }),
    );
    add(
        "hubWithFixedVault",
        "Hub",
        json!(Hub {
            contracts: Some(ContractTerms {
                range: None,
                funds: None,
                exit_blocks: None,
                ..ranged
            }),
            ..hub()
        }),
    );
    add(
        "contractFee",
        "ContractFee",
        answered(
            &host,
            "contract_fee",
            json!({"range": range, "cap": 100_000, "blocks": 4_320, "funded": 50_000}),
        ),
    );
    add(
        "contractFit",
        "ContractFit",
        answered(
            &host,
            "contract_fit",
            json!({"range": range, "blocks": 4_320, "coin": 300_000, "least_cap": 0,
            "inbound": 0, "dust": 330}),
        ),
    );
    add(
        "contractOffers",
        "ContractOffer[]",
        json!([{"type": "quoted", "quote": quote},
        {"type": "not_offered", "why": {"type": "busy", "hub": "https://hub.example", "closing": false}}]),
    );
    add(
        "inspection",
        "ContractInspection",
        json!({"address": "bcrt1p...", "locked": 100_000,
        "payout_pool": 0, "holder_reserve": 1_000, "hub_reserve": 1_000, "claim_limit": 10,
        "note_limit": 100,
        "keyset": "ks", "graph_version": 1, "program": "p", "payout_unit": 1, "smallest_output": 512, "extra_output": 0}),
    );
    add(
        "paidQuote",
        "PaidContractQuote",
        json!({"hub": "https://hub.example", "blocks": 4_320,
        "least": null, "value": 50_000, "price": 900, "cap": 100_000, "funded": 50_000,
        "payout": payout_json()}),
    );
    add(
        "paidContracts",
        "PaidContract[]",
        json!([{"ticket": "t1", "hub": "https://hub.example", "value": 50_000}]),
    );
    add(
        "forceFees",
        "ForceCloseFees",
        json!({"minimum_rate": 1.0, "hour_rate": 5.0,
        "publication_rate": 4.0, "publication": "enough", "challenge_rate": 4.0,
        "challenge": "tight", "challenge_shortfall": null}),
    );
    add(
        "recovery",
        "Recovery",
        json!({
        "id": "r1", "stage": "claimed", "irrevocable": false,
        "claimed": 5_000, "notes": 3, "request": null, "publication": null, "timeout": null,
        "sweep": null, "next_at": 100, "error": null, "response": null, "deadline": null,
        "proved": false, "assertion": null, "payout": null, "corrected": null,
        "received": null, "fold": null, "fee_capped": false,
        "steps": [
            {"kind": "claimed", "mark": "done", "txid": null, "height": null,
            "by": null, "amount": 5_000},
            {"kind": "request", "mark": "now", "txid": null, "height": null,
            "by": 100, "amount": null},
            {"kind": "publication", "mark": "next", "txid": null, "height": null,
            "by": null, "amount": null},
            {"kind": "sweep", "mark": "next", "txid": null, "height": null,
            "by": null, "amount": null}]}),
    );
    add(
        "safety",
        "ContractSafety",
        json!({"request_by": 100, "assert_height": 90,
        "response_window": 10, "exit_margin": 2_016, "timeout_slack": 6,
        "challenge_window": 144, "exit_blocks": 2_016}),
    );
    add(
        "exitConsent",
        "ExitConsent",
        json!({"address": "bcrt1q...", "exit_margin": 2_016,
        "given_at": 1_700_000_000}),
    );
    add(
        "exits",
        "ContractExit[]",
        json!([{"id": "c1", "hub": "https://hub.example",
        "step": "needs_consent", "cash_at": 10, "force_at": 20, "uncovered": 5, "error": null, "owed": 0}]),
    );
    // Cold storage: a real answer.
    add("cold", "ColdStorage", cold);
    // Backups.
    add(
        "backupStep",
        "BackupStep",
        json!({"type": "write", "run": {"folder": "f",
        "generation": 3, "write": ["a.blob"], "delete": []}}),
    );
    add(
        "backupFound",
        "BackupFound",
        json!({"generation": 3, "made_at": 1_700_000_000, "newer_unusable": 0, "writers": 1}),
    );
    add(
        "preparedBackup",
        "PreparedBackup",
        json!({"step": {"type": "unchanged"}, "files": [
        {"name": "a.blob", "base64": "AAAA"}]}),
    );
    add(
        "stateBundle",
        "StateBundle",
        json!({"name": "licash-state-regtest.bundle", "base64": "AAAA"}),
    );
    // Bridges.
    let bridge = json!({"url": "https://bridge.example", "name": "Bridge", "hub": "https://hub.example",
        "open": true, "max_balance_msat": null, "max_payment_msat": 1_000_000, "addresses": true,
        "rules": {"below_msat": 1_000, "up_to_msat": 5_000, "daily_msat": 10_000, "max_fee_msat": null},
        "created_at": 1_700_000_000});
    add(
        "bridges",
        "Bridge[]",
        json!([of::<licash_mobile::Bridge>(bridge)]),
    );
    add(
        "bridgeAccount",
        "BridgeAccount",
        json!(of::<licash_mobile::BridgeAccount>(json!({
        "balance_msat": 5_000, "reserved_msat": 0, "apps": [app.clone()],
        "activity": [{"incoming": true, "state": "done", "amount_msat": 1_000, "fee_msat": 0,
            "app": null, "description": "top up", "created_at": 1_700_000_000, "settled_at": null}],
        "lightning_address": "me@bridge.example",
        "zap_key": "npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6"}))),
    );
    add(
        "appTerms",
        "AppTerms",
        json!(of::<licash_mobile::AppTerms>(json!({
        "name": "Wallet app", "pay": true, "receive": true, "max_payment_msat": null,
        "budget_msat": 10_000_000, "period": "monthly", "expires_at": null}))),
    );
    add(
        "connectedApp",
        "ConnectedApp",
        json!(of::<licash_mobile::ConnectedApp>(
            json!({"uri": "nostr+walletconnect://...", "app": app})
        )),
    );
    add(
        "bridgeTopUps",
        "BridgeTopUp[]",
        json!([of::<licash_mobile::BridgeTopUp>(
            json!({"url": "https://bridge.example", "credits_msat": 1_000, "error": null})
        )]),
    );
    add(
        "exportedNotes",
        "ExportedNotes",
        json!(of::<licash_mobile::ExportedNotes>(
            json!({"imported": imported, "export": "notes..."})
        )),
    );
    add(
        "importedNotes",
        "ImportedNotes",
        json!(of::<licash_mobile::ImportedNotes>(imported.clone())),
    );
    add(
        "importSources",
        "ImportSource[]",
        json!([of::<licash_mobile::ImportSource>(json!({
        "source": "bridge", "notes": 3, "amount_msat": 7_000, "claimed": 0, "dropped": 0,
        "locks": 0, "locked_msat": 0}))]),
    );
    out
}

fn payout_json() -> Value {
    serde_json::to_value(payout()).unwrap()
}

/// The calls the sheet choosing a vault's terms sizes it with answer as the
/// core does (its own tests, `a_contract_chosen_is_of_her_part_its_coin_takes_whole`
/// and `the_app_prices_a_contract_chosen_as_its_hub_does`, say the same):
/// the view has no copy of this arithmetic to drift from them.
#[test]
fn the_host_prices_and_fits_a_contract_as_the_core_does() {
    let dir = tempfile::tempdir().unwrap();
    let host = licash_desktop::Host::new(dir.path(), |_: &State| {}).unwrap();
    answered(&host, "create", json!({"network": "regtest"}));
    let range = json!({"min_cap": 131_071, "max_cap": 67_108_863, "min_blocks": 432,
        "max_blocks": 26_280, "per_coin": 2, "reserve": 20_000, "fee": 3_000,
        "ppm_year": 10_000, "ppm_year_funded": 0, "year_blocks": 52_560});
    let at = |method: &str, args: Value| answered(&host, method, args);
    let price = |cap: u64, blocks: u32, funded: u64| {
        at(
            "contract_price",
            json!({"range": range, "cap": cap, "blocks": blocks, "funded": funded}),
        )
    };
    assert_eq!(price(16_777_215, 26_280, 0), json!(106_886));
    assert_eq!(price(131_071, 1_000, 0), json!(23_024));
    assert_eq!(
        price(16_777_215, 26_280, 8_388_607),
        json!(20_000 + 3_000 + 41_943)
    );
    // A cap past what a hub could offer: priced as the most.
    assert_eq!(
        price(u64::MAX, 26_280, 0),
        price(u64::from(u32::MAX), 26_280, 0)
    );
    assert_eq!(
        at(
            "contract_fee",
            json!({"range": range, "cap": 16_777_215, "blocks": 26_280, "funded": 8_388_607})
        ),
        json!({"opening": 3_000, "interest": 41_943, "interest_funded": 0})
    );
    let cap_at_least = |sat: u64| at("contract_cap_at_least", json!({"range": range, "sat": sat}));
    assert_eq!(cap_at_least(0), json!(131_071));
    assert_eq!(cap_at_least(131_100), json!(131_583));
    assert_eq!(cap_at_least(5_000_000), json!(5_000_000));
    assert_eq!(cap_at_least(67_108_864), Value::Null);
    let max_cap = |coin: u64| at("contract_max_cap", json!({"range": range, "coin": coin}));
    assert_eq!(max_cap(10_000_000), json!(20_000_000));
    assert_eq!(max_cap(65_535), Value::Null);
    let fit = |coin: u64, least: u64| {
        at(
            "contract_fit",
            json!({"range": range, "blocks": 26_280, "coin": coin, "least_cap": least,
            "inbound": 0, "dust": 330}),
        )
    };
    let small = fit(70_000, 131_071);
    assert_eq!(small["cap"], json!(131_071));
    let paid = small["funded"].as_u64().unwrap()
        + price(131_071, 26_280, small["funded"].as_u64().unwrap())
            .as_u64()
            .unwrap();
    assert!(70_000 - paid < 330);
    assert_eq!(fit(10_000_000, 16_777_215)["cap"], json!(16_777_215));
    assert_eq!(fit(23_000, 131_071), Value::Null);
    assert_eq!(fit(1_000_000_000, 131_071), Value::Null);
    // Arguments are named as the view names them, and no others.
    let refused = host.call("contract_price", json!({"range": range, "cap": 1}));
    assert!(refused.is_err());
}

/// A hub's room for a vault, as the sheet choosing a first hub asks it
/// (the core's `contract_room`): open, full, or lending too little.
#[test]
fn the_host_says_whether_a_hub_has_room_for_a_vault() {
    let dir = tempfile::tempdir().unwrap();
    let host = licash_desktop::Host::new(dir.path(), |_: &State| {}).unwrap();
    answered(&host, "create", json!({"network": "regtest"}));
    let terms = |full: bool, funds: Value| {
        json!({"terms": {"cap": 131_071, "price": 5_000, "blocks": 4_032, "mock": false, "range": null,
        "funds": funds, "full": full, "exit_blocks": null}})
    };
    let room = |full: bool, funds: Value| answered(&host, "contract_room", terms(full, funds));
    assert_eq!(room(false, Value::Null), json!("open"));
    assert_eq!(room(false, json!(2_000_000)), json!("open"));
    assert_eq!(room(true, json!(2_000_000)), json!("full"));
    assert_eq!(room(false, json!(100)), json!("unfunded"));
}

/// The ways in and out of a hub as the view reads them: the core's
/// records written as the wallet's own types write them, nothing said of
/// a hub whose ways are unknown, and the call for an added hub.
#[test]
fn the_host_says_the_ways_in_and_out_of_a_hub() {
    let way = |providers: u32, most: Option<u64>, fee: Option<u64>| licash_mobile::HubWay {
        providers,
        most_msat: most,
        fee_msat: fee,
    };
    let none = way(0, None, None);
    let rails = licash_mobile::HubRails {
        licash: way(3, Some(500_000_000), Some(120_000_000)),
        onchain: none,
        lightning: none,
    };
    let ways = licash_mobile::HubWays {
        amount_msat: 100_000_000,
        into: rails.licash,
        out: none,
        into_by: rails,
        out_by: licash_mobile::HubRails::default(),
    };
    let found = FoundHub {
        name: None,
        hub: hub(),
        ways: Some(ways),
    };
    let shown = serde_json::to_value(&found).unwrap();
    let licash = json!({"providers": 3, "most_msat": 500_000_000, "fee_msat": 120_000_000});
    let nothing = json!({"providers": 0});
    assert_eq!(
        shown["ways"],
        json!({"amount_msat": 100_000_000, "into": licash, "out": nothing,
            "into_by": {"licash": licash, "onchain": nothing, "lightning": nothing},
            "out_by": {"licash": nothing, "onchain": nothing, "lightning": nothing}})
    );
    let unknown = FoundHub {
        ways: None,
        ..found
    };
    assert!(serde_json::to_value(&unknown)
        .unwrap()
        .get("ways")
        .is_none());

    let dir = tempfile::tempdir().unwrap();
    let host = licash_desktop::Host::new(dir.path(), |_: &State| {}).unwrap();
    answered(&host, "create", json!({"network": "regtest"}));
    let refused = host.call("hub_ways", json!({"url": "https://hub.example"}));
    assert!(refused.is_err());
}

/// Bearer notes' calls dispatch with the names and JSON the other hosts
/// share: the frames' reader kept by the host, the lists of a wallet with
/// none, and the specific errors.
#[test]
fn the_host_answers_the_bearer_calls_as_the_other_hosts_do() {
    let dir = tempfile::tempdir().unwrap();
    let host = licash_desktop::Host::new(dir.path(), |_: &State| {}).unwrap();
    // The frames' reader needs no wallet.
    assert_eq!(answered(&host, "bearer_frame_ms", Value::Null), json!(200));
    let read = |text: &str| answered(&host, "bearer_scan", json!({"text": text}));
    assert_eq!(read("not a frame"), json!({"type": "not_a_frame"}));
    let frames =
        licash_wallet::frames::encode(licash_wallet::bearer::UR_TYPE, &[7; 400], 150).unwrap();
    assert!(frames.len() > 1);
    assert_eq!(read(&frames[0])["type"], "progress");
    answered(&host, "bearer_scan_reset", Value::Null);
    let mut last = Value::Null;
    for frame in &frames {
        last = read(frame);
    }
    // Whole, but no bearer note: said so, and reading starts afresh.
    assert_eq!(last["type"], "invalid");
    assert!(last["reason"].is_string());
    assert_eq!(read(&frames[0])["type"], "progress");
    let refused = host.call("bearer_frames", json!({"text": "licash1..."}));
    assert_eq!(refused.unwrap_err()["kind"], "invalid");
    assert!(host.call("bearer_scan", json!({"text": 1})).is_err());

    // The wallet's: none made, none taken; and no hub to make one at.
    answered(&host, "create", json!({"network": "regtest"}));
    assert_eq!(answered(&host, "bearers", Value::Null), json!([]));
    assert_eq!(answered(&host, "check_bearers", Value::Null), json!([]));
    let quoted = host.call("quote_bearer", json!({"hub": null, "amount_msat": 1_000}));
    assert_eq!(quoted.unwrap_err()["kind"], "invalid");
    let made = host.call("make_bearer", json!({"hub": null, "amount_msat": 1_000}));
    assert_eq!(made.unwrap_err()["kind"], "invalid");
    let taken = host.call("take_bearer", json!({"text": "licash1...", "trust": false}));
    assert_eq!(taken.unwrap_err()["kind"], "invalid");
    let recovered = host.call("recover_bearer", json!({"id": "00"}));
    assert_eq!(recovered.unwrap_err()["kind"], "invalid");
    let left = host.call("bearer_drop", json!({"id": "00"}));
    assert_eq!(left.unwrap_err()["kind"], "invalid");
    let opened = host.call("open_bearer_drop", json!({"text": "not a drop"}));
    assert_eq!(opened.unwrap_err()["kind"], "invalid");
    assert!(host.call("bearer_drop", json!({})).is_err());
    assert_eq!(
        serde_json::to_value(Scanned::BearerDrop {
            relays: vec!["wss://relay.example".into()],
            text: "licash-drop1...".into(),
        })
        .unwrap(),
        json!({"type": "bearer_drop", "relays": ["wss://relay.example"], "text": "licash-drop1..."})
    );
    let claimed = failure(LicashError::BearerClaimed);
    assert_eq!(claimed["kind"], "bearer_claimed");
    assert_eq!(claimed["message"], "someone already took this bearer note");
    let none = failure(LicashError::NoBridge);
    assert_eq!(none["kind"], "no_bridge");
    assert_eq!(
        none["message"],
        "No bridge found. Add one by its address below."
    );
    let unprotected = failure(LicashError::Unprotected {
        hub: "https://h.test".into(),
    });
    assert_eq!(unprotected["kind"], "unprotected");
    assert_eq!(unprotected["hub"], "https://h.test");
}
