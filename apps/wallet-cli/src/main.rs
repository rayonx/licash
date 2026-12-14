//! `licash-wallet`: pay and get paid through Licash hubs.

use std::{
    io::{IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use anyhow::{bail, Context};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use licash::{
    address::Address,
    spend::{lock_hash, ChainProfile},
};
use licash_api::Payment;
use licash_nostr::{wallet::swap_providers, Role, Route};
use licash_transport::Http;
use licash_wallet::{
    Deposit, DepositState, Error, Invoice, InvoiceState, Lock, LockState, Msat, PaymentCode,
    PaymentNote, State, Swap, SwapLimits, SwapState, Wallet,
};
use rand_core::{OsRng, RngCore};
use serde_json::json;
use tracing::Instrument;
use tracing_subscriber::EnvFilter;

mod background;
mod backup;
mod bearer;
mod bridge;
mod cold;
mod contract;
mod device;
mod onchain;
mod parts;
mod pay;
mod payout;
mod qr;
mod receive;
mod restore;
mod say;
mod setup;
mod upgrade;

/// The exit status of a payment recorded but not finished: retry later.
const PENDING: u8 = 75;

#[derive(Parser)]
#[command(
    name = "licash-wallet",
    version,
    about = "Pay and get paid through Licash hubs",
    next_help_heading = "Global options"
)]
struct Cli {
    /// The wallet file [default: $XDG_DATA_HOME/licash/wallet.sqlite].
    #[arg(long, global = true, env = "LICASH_WALLET")]
    wallet: Option<PathBuf>,
    /// Reach hubs, providers and relays through this proxy.
    ///
    /// Such as socks5h://127.0.0.1:9050 for Tor's.
    #[arg(long, global = true, env = "LICASH_WALLET_PROXY")]
    proxy: Option<String>,
    /// Reach hubs, providers and relays through Tor.
    ///
    /// Through a Tor client of the wallet's own, instead of --proxy, keeping
    /// its state in `tor` next to the wallet file.
    #[arg(long, global = true, env = "LICASH_WALLET_TOR", conflicts_with = "proxy",
          value_parser = clap::builder::BoolishValueParser::new())]
    tor: bool,
    /// Skip opportunistic collection for this command.
    #[arg(long, global = true, env = "LICASH_WALLET_NO_COLLECT",
          value_parser = clap::builder::BoolishValueParser::new())]
    no_collect: bool,
    /// Print results as JSON.
    #[arg(long, global = true)]
    json: bool,
    /// Collect no payment paying less, in sat, from hubs' inboxes or the
    /// mailbox: neither kept nor acknowledged, so that a flood of tiny
    /// payments costs nothing to keep or spend. Their payers mail them
    /// after the hour, then hand them over; one handed over (`receive`) is
    /// taken whatever it pays. 0 collects all.
    #[arg(
        long,
        global = true,
        env = "LICASH_WALLET_COLLECT_MIN",
        default_value = "0"
    )]
    collect_min: Msat,
    /// External `ord` HTTP server (`--index-runes`) used to independently
    /// verify Runes funding transactions before signing.
    #[arg(long = "ord-url", global = true, env = "LICASH_ORD_URL")]
    ord_url: Option<String>,
    /// Diagnostic logs on stderr, as text or JSON.
    ///
    /// Off by default. RUST_LOG also enables diagnostics; explicit --log
    /// defaults to warn.
    #[arg(long, global = true, env = "LICASH_WALLET_LOG", value_enum)]
    log: Option<Log>,
    #[command(subcommand)]
    command: Command,
}

/// The sections of the top-level help, in order, each command visible in
/// one: the everyday ones first.
const SECTIONS: &[(&str, &[&str])] = &[
    (
        "Everyday",
        &["balance", "pay", "receive", "history", "resume", "watch"],
    ),
    ("Setup", &["init", "hub", "discover", "upgrade"]),
    (
        "More",
        &[
            "bearer", "code", "swap", "lock", "tx-lock", "onchain", "payment", "notes", "backup",
        ],
    ),
    ("Contracts", &["contract"]),
    ("Other wallets and apps", &["bridge", "device", "cold"]),
];

/// The command line, its help listing the commands by [`SECTIONS`].
fn command() -> clap::Command {
    let command = Cli::command();
    let header = command.get_styles().get_header();
    let literal = command.get_styles().get_literal();
    let width = SECTIONS
        .iter()
        .flat_map(|(_, names)| names.iter().map(|n| n.len()))
        .max()
        .unwrap_or(0);
    let mut sections = String::new();
    for (section, names) in SECTIONS {
        sections.push_str(&format!("{header}{section}:{header:#}\n"));
        for name in *names {
            let about = command
                .find_subcommand(name)
                .and_then(|c| c.get_about())
                .map(|a| a.to_string())
                .unwrap_or_default();
            let pad = " ".repeat(width - name.len());
            sections.push_str(&format!("  {literal}{name}{literal:#}{pad}  {about}\n"));
        }
        sections.push('\n');
    }
    let template = format!(
        "{{before-help}}{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{sections}\
         {header}Options:{header:#}\n{{options}}{{after-help}}"
    );
    command.help_template(template)
}

#[derive(Clone, Copy, ValueEnum)]
enum Log {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Command {
    #[command(hide = true)]
    CollectBackground,
    /// Available balance; --details shows where it is held.
    Balance {
        #[arg(long)]
        details: bool,
    },
    /// Pay a code, an invoice, an address or a Lightning Address.
    ///
    /// TARGET is read as the app reads what it scans. A payment code is
    /// paid in notes at a hub it names, through a swap first if this wallet
    /// holds too little there. A Lightning invoice, Lightning Address or
    /// LNURL is paid through a swap provider, from notes locked to it. An
    /// address on Bitcoin, or a `bitcoin:` code, is paid out on chain
    /// through a swap provider (--chain needed). A Licash address (hex) is
    /// paid, the payment printed to hand over. Payments within --max-fee are
    /// made at once; one costing more is asked about on a terminal, else
    /// refused. --ask shows each payment and asks first.
    Pay(pay::Args),
    /// Show the payment code, or ask for a payment some other way.
    ///
    /// With no argument, the wallet's payment code (`licash:...`, what the
    /// app calls a Licash address): payers pay it in notes at a hub it names
    /// that they trust, else once a swap brought their notes there. With
    /// AMOUNT, a code asking for it. --lightning makes an invoice, --deposit
    /// an address on Bitcoin paying notes, --onchain shows the code to pay on
    /// Bitcoin, --address the Licash address. Given a FILE (`-` for stdin)
    /// holding a payment handed over, takes it and refreshes its notes. Given
    /// the text of a bearer note (as the argument, in a FILE or on stdin,
    /// or the parts of its animated QR code, one a line), takes its money.
    Receive(receive::Args),
    /// Payments sent and received, newest first (JSON lists sends only).
    ///
    /// With --kind, those of one kind alone, in more detail: the payments
    /// sent or received, the Lightning invoices asked for, the deposits, the
    /// swaps, the payouts on Bitcoin or the locks made.
    History {
        /// Only those of this kind, in more detail.
        #[arg(long, value_enum)]
        kind: Option<HistoryKind>,
    },
    /// Finish the payments under way and refresh the notes their hub knows.
    Resume {
        /// The chain, for its height: a protected invoice's payment, or a
        /// deposit's, is taken only at a height the wallet knows of itself
        /// (this, or the last block it scanned), not on its hub's word. The
        /// payments of deposits through a provider are looked for there.
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
    },
    /// Collect and deliver payments until stopped.
    ///
    /// Receive and deliver until stopped, as `notes collect` does, every so
    /// often: payments made reach their payees even if they never collect
    /// them at the hub. Bridges with rules are topped up as they say, and
    /// backups at hubs written and audited when due (`backup hub status`).
    Watch {
        /// Seconds between looks.
        #[arg(long, default_value_t = 60)]
        every: u64,
    },
    /// Create a wallet, with a new seed.
    ///
    /// Create a wallet, with a new seed. Back up its file: the seed alone
    /// does not restore its notes.
    Init {
        /// The network of the hubs it trusts: bitcoin, regtest, signet or
        /// mutinynet.
        #[arg(long, env = "LICASH_WALLET_NETWORK", default_value_t = ChainProfile::Core30Mainnet)]
        network: ChainProfile,
        /// A chain source (as `onchain --chain`): the wallet, of a new
        /// seed, looks for its coins on Bitcoin from its tip, not from the
        /// first block its hubs serve tweaks of.
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
        /// Restore from recovery words (`backup words` shows them) instead
        /// of making a new seed: read from stdin, not shown on a terminal,
        /// never an argument. The hubs asked for backups are those of
        /// --hub, else the recommended ones; its coins on Bitcoin are
        /// looked for from the first block its hubs serve tweaks of.
        #[arg(long)]
        restore: bool,
        /// A hub to ask for backups when restoring. Repeat it for more.
        #[arg(long = "hub", value_name = "URL", requires = "restore")]
        hubs: Vec<String>,
        /// Also ask the hubs announced on Nostr when restoring.
        #[arg(long, requires = "restore")]
        discover: bool,
    },
    /// Hubs: trust one, list them, agree to their fees.
    Hub {
        #[command(subcommand)]
        command: HubCommand,
    },
    /// Find hubs, swap providers or bridges on Nostr.
    ///
    /// Hubs announced on Nostr relays, at the URLs that answer as the hub
    /// that announced them. Needs no wallet.
    Discover {
        /// A relay to ask, such as `wss://relay.example`. Repeat it, or
        /// separate relays with commas, for more [default: those the
        /// wallet's hubs name, else well-known public relays, their onion
        /// services only through --tor or --proxy; none on regtest].
        #[arg(
            long = "relay",
            value_name = "URL",
            env = "LICASH_WALLET_RELAYS",
            value_delimiter = ','
        )]
        relays: Vec<String>,
        /// The network of the hubs: bitcoin, regtest, signet or mutinynet
        /// [default: the wallet's, else bitcoin].
        #[arg(long)]
        network: Option<ChainProfile>,
        /// Swap providers instead of hubs.
        #[arg(long)]
        swaps: bool,
        /// NWC bridges keeping accounts for anyone instead of hubs: those
        /// at hubs the wallet trusts first.
        #[arg(long, conflicts_with = "swaps")]
        bridges: bool,
        /// The amount, in sat, the ways in and out of each hub are counted
        /// for, as the swap providers announced advertise them: hubs are
        /// listed best first by those and what each hub says of itself.
        #[arg(
            long,
            value_name = "SAT",
            default_value = "100000",
            conflicts_with_all = ["swaps", "bridges"]
        )]
        amount: Msat,
    },
    /// Money as text, to hand over: make, list, drop, recover.
    ///
    /// A bearer note is money written as text (or an animated QR code):
    /// whoever holds it can take it, with `receive`. It has no expiry and no
    /// cap; until someone takes it, its maker can take it back. `bearer drop`
    /// leaves it, encrypted, on relays for a short static QR code instead.
    Bearer {
        #[command(subcommand)]
        command: bearer::BearerCommand,
    },
    /// Extra payment codes, that no one can tell are this wallet's.
    Code {
        #[command(subcommand)]
        command: CodeCommand,
    },
    /// Swap notes at one hub for notes at another.
    ///
    /// Swap notes at one hub for AMOUNT at another through a swap provider,
    /// its fee and the hub's on top. `resume` takes a pending swap on.
    Swap {
        amount: Msat,
        /// The hub to get AMOUNT at.
        #[arg(long)]
        to: String,
        /// The swap provider, by its URL [default: of those announced on
        /// the relays that swap AMOUNT within the limits, one swapped
        /// through before, else the cheapest; else the cheapest over them].
        #[arg(long, env = "LICASH_WALLET_PROVIDER")]
        provider: Option<String>,
        /// A relay to find a provider on [default: those the wallet's hubs
        /// name]. Repeat it, or separate relays with commas, for more.
        #[arg(
            long = "relay",
            value_name = "URL",
            env = "LICASH_WALLET_RELAYS",
            value_delimiter = ',',
            conflicts_with = "provider"
        )]
        relays: Vec<String>,
        /// The hub to pay at [default: the other one holding the most, or,
        /// if none covers AMOUNT and the fees, the hubs that do together,
        /// from a provider taking parts].
        #[arg(long)]
        from: Option<String>,
        /// The provider's fee at most, in sat [default: 1% and 100]: one
        /// costing more is asked about on a terminal, refused otherwise.
        #[arg(long)]
        max_fee: Option<Msat>,
        /// The provider's margin at most, in blocks: how much longer the
        /// notes stay locked should it never pay [default: what hub `to`
        /// forces on a provider and 72 more, a week at most].
        #[arg(long)]
        max_margin: Option<u32>,
        /// The chain, for its height: the provider's lock is claimed only
        /// with blocks left at the highest of this, the last block the
        /// wallet scanned, and the heights both hubs say.
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
        /// Show what it does and costs, and ask first.
        #[arg(long, env = "LICASH_WALLET_ASK",
              value_parser = clap::builder::BoolishValueParser::new())]
        ask: bool,
    },
    /// Payments locked to a secret: hash locks, by hand.
    Lock {
        #[command(subcommand)]
        command: LockCommand,
    },
    /// Payments locked to a transaction: a CoinJoin's makers, paid with it.
    #[command(name = "tx-lock")]
    TxLock {
        #[command(subcommand)]
        command: TxLockCommand,
    },
    /// Coins on Bitcoin: scan, spend, move to notes.
    ///
    /// The coins paid on Bitcoin to the wallet's silent payment and
    /// fallback addresses: found, spent, or moved to notes.
    Onchain {
        /// The chain to read and broadcast to: a Bitcoin Core node as
        /// `http://user:password@127.0.0.1:8332`, which with
        /// `-blockfilterindex` spares fetching blocks that pay the wallet
        /// nothing, or Esplora as `esplora+https://esplora.example/api`.
        #[arg(long, global = true, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
        #[command(subcommand)]
        command: onchain::Onchain,
    },
    /// Payments made: hand one over again, give one up, deliver.
    Payment {
        #[command(subcommand)]
        command: PaymentCommand,
    },
    /// The wallet's notes: collect, refresh, check.
    Notes {
        #[command(subcommand)]
        command: NotesCommand,
    },
    /// Backups the wallet keeps at hubs: status, now, on, off.
    Backup {
        #[command(subcommand)]
        command: backup::BackupCommand,
    },
    /// Recovery contracts: open, close, force closed, recover.
    Contract {
        #[command(subcommand)]
        command: ContractCommand,
    },
    /// Nostr Wallet Connect bridges for apps.
    ///
    /// Licash bridges: Nostr Wallet Connect for apps, out of an account the
    /// wallet tops up there, by hand or by rules. Custodial: the bridge
    /// holds what the account does.
    Bridge {
        #[command(subcommand)]
        command: bridge::BridgeCommand,
    },
    /// Hand notes from a phone to a wallet with contracts.
    ///
    /// Notes of a wallet of yours without contracts (on a phone, say)
    /// handed to one with them (on a laptop or a server), for its
    /// recoveries to claim should their hub stop cooperating.
    Device {
        #[command(subcommand)]
        command: device::DeviceCommand,
    },
    /// Withdraw notes to cold storage now and then.
    ///
    /// Cold storage: notes withdrawn now and then to an external wallet by
    /// its extended public key, never to an address twice, and what it
    /// holds.
    Cold {
        /// The chain to read: a Bitcoin Core node as
        /// `http://user:password@127.0.0.1:8332`, or Esplora as
        /// `esplora+https://esplora.example/api`.
        #[arg(long, global = true, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
        #[command(subcommand)]
        command: cold::ColdCommand,
    },
    /// Keep the coins of a wallet of a build before value notes, giving up its notes.
    ///
    /// A wallet of a build before value notes is refused, and left as it
    /// is. This lists what it holds: what is kept (its coins on Bitcoin,
    /// the transactions it made of them, its cold storage and its seed) and
    /// what is given up (its notes, its contracts, and what is under way:
    /// payouts, deposits, locks owed). With --give-up-notes the wallet is
    /// made one of this build, the file as it was and the files beside it
    /// set aside in a directory next to it, for a build before value notes
    /// to read. Notes worth less than a sat, and anything not finished, are
    /// given up: spend or pay out the notes and let the contracts close with
    /// that build first to keep them. Nothing is reached on the network.
    Upgrade {
        /// Give the notes up and keep the coins.
        #[arg(long)]
        give_up_notes: bool,
        /// Confirm giving up notes, contracts or what is under way.
        #[arg(long, requires = "give_up_notes")]
        yes: bool,
    },
}

/// The wallet's extra payment codes: codes of keys of their own, that no one
/// can tell are this wallet's, or each other's.
#[derive(Subcommand)]
enum CodeCommand {
    /// The wallet's extra codes, by number.
    List,
    /// Make a new extra code, called LABEL.
    ///
    /// A payment code of keys of its own, the next number's, that no one can
    /// tell is this wallet's, naming no mailbox. What it is paid is
    /// collected by `notes collect` and paid on to this wallet, less its
    /// hub's fee. `receive --extra N` shows it.
    New { label: String },
}

/// What `history --kind` lists.
#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum HistoryKind {
    Sent,
    Received,
    Invoices,
    Deposits,
    Swaps,
    Payouts,
    Locks,
}

#[derive(Subcommand)]
enum HubCommand {
    /// Trust the hub at URL, or learn again what it charges.
    Add { url: String },
    /// Stop trusting an unused hub. Payments there will no longer be collected.
    Remove { url: String },
    /// The hubs trusted, and their fees.
    List,
    /// What a hub charges now, and agree to it.
    ///
    /// What the hub at URL charges now, asked again, beside what the
    /// wallet agreed to pay it at most: its fees as the wallet's contracts
    /// there opened. A hub charging more is paid nothing, and its notes
    /// are not refreshed, until --yes agrees to what was shown.
    Fees {
        url: String,
        /// Agree to its fees, as last shown.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum LockCommand {
    /// Make a secret to lock payments to.
    ///
    /// A new secret to lock payments to: its preimage, to keep, and its
    /// hash, to hand the payer.
    Secret,
    /// Lock notes to a hash, claimed with its preimage.
    ///
    /// Lock AMOUNT to ADDRESS, paid on the preimage of HASH until the
    /// lock expires, else refunded; the hub's fee on top. Prints the lock,
    /// whose id the payee claims it with.
    New {
        address: String,
        amount: Msat,
        hash: String,
        /// Through this hub [default: the one holding the most].
        #[arg(long)]
        hub: Option<String>,
        /// The height the lock expires at [default: the latest the hub
        /// admits].
        #[arg(long)]
        expiry: Option<u32>,
    },
    /// Take what lock ID pays this wallet, revealing PREIMAGE.
    Claim {
        id: String,
        preimage: String,
        /// The hub holding the lock [default: the only one trusted].
        #[arg(long)]
        hub: Option<String>,
    },
}

#[derive(Subcommand)]
enum TxLockCommand {
    /// Lock what PAYEES are paid until TX is in a block, or a conflict is.
    ///
    /// TX is the CoinJoin's transaction in hex, without witnesses. Each
    /// payee is ADDRESS=AMOUNT. Prints each payee's handover, in the order
    /// given, to hand it: a file of hex it accepts with `tx-lock accept`.
    /// The lock pays them all, or refunds you, once the hub decides it
    /// (`resume` asks it).
    New {
        tx: String,
        #[arg(required = true, value_name = "ADDRESS=AMOUNT")]
        payees: Vec<String>,
        /// Through this hub [default: the one holding the most].
        #[arg(long)]
        hub: Option<String>,
        /// The block above which the transaction counts [default: the
        /// hub's height now].
        #[arg(long)]
        start: Option<u32>,
        /// The block below which it counts [default: the latest the hub
        /// admits].
        #[arg(long)]
        expiry: Option<u32>,
        /// Blocks it must be buried at, the hub's least at least [default:
        /// the hub's least].
        #[arg(long)]
        depth: Option<u32>,
        /// Write each handover to DIR/handover-N.hex instead of printing it.
        #[arg(long, value_name = "DIR")]
        out: Option<std::path::PathBuf>,
    },
    /// Take the lock a payer handed over, if it pays exactly what you expect.
    ///
    /// HANDOVER is its hex, or `@FILE` holding it. Refused unless it pays
    /// AMOUNT for the transaction TXID, buried at DEPTH blocks at least,
    /// expiring by block EXPIRY at most, and a contract of yours of graph 20
    /// or later protects it.
    Accept {
        handover: String,
        #[arg(long)]
        txid: String,
        #[arg(long)]
        amount: Msat,
        #[arg(long, default_value_t = 6)]
        depth: u32,
        #[arg(long)]
        expiry: u32,
    },
    /// The transaction locks you made and those that pay you.
    Show,
    /// Ask the hub to decide lock ID, and keep what it pays you.
    Decide { id: String },
}

#[derive(Subcommand)]
enum PaymentCommand {
    /// A payment made, to hand its payee again.
    Show {
        id: String,
        #[arg(long, short)]
        out: Option<PathBuf>,
    },
    /// Give up a payment its hub never signed for, freeing its notes.
    Abandon { id: String },
    /// Mail the payments due to their payees' mailboxes.
    ///
    /// Mail the payments made to payment codes that are due to their
    /// payees' mailboxes: those their payees did not collect at the hub
    /// within an hour, or that their hub does not keep.
    Deliver,
}

#[derive(Subcommand)]
enum NotesCommand {
    /// Collect the payments kept for this wallet.
    ///
    /// Receive the payments the wallet's hubs keep for it and those sent to
    /// its mailbox, on the relays its hubs name, and refresh their notes;
    /// then mail the payments due to their payees, as `payment deliver` does.
    Collect,
    /// Pay the notes a hub knows the amount of to the wallet itself.
    ///
    /// A note issued in public (a deposit, a payment received over
    /// Lightning) or named in a close that did not complete is known to its
    /// hub with its amount. Paying it to the wallet itself makes notes the
    /// hub knows nothing of. Batches costing more than the limit wait.
    Refresh {
        /// Fee at most per spend, in sat [default: the lesser of 2 sat
        /// and 10% of the notes spent]. A hub may need several spends.
        #[arg(long)]
        max_fee: Option<Msat>,
    },
    /// Drop the notes a restored copy of this wallet spent.
    ///
    /// Drop the notes a copy of this wallet spent, as after restoring an
    /// old backup of its file. Each hub learns which notes are this
    /// wallet's.
    Check,
}

#[derive(Subcommand)]
enum ContractCommand {
    /// What a contract at a hub costs, itemized.
    ///
    /// What a contract at HUB costs, itemized, before opening it: the
    /// hub's opening fee, its interest by the year on the part it funds
    /// and on yours, your reserve and your part, and the caps and
    /// durations it lets holders choose.
    Terms {
        hub: String,
        /// Blocks from now to its close [default: half a year, within the
        /// hub's range].
        #[arg(long)]
        blocks: Option<u32>,
        /// The notes it protects, in sat, within the hub's range [default:
        /// the hub's fixed terms].
        #[arg(long)]
        cap: Option<u32>,
        /// Sat of it to fund yourself [default: none].
        #[arg(long, default_value_t = 0)]
        funded: u32,
    },
    /// Open a recovery contract at a hub.
    ///
    /// Open a recovery contract at HUB, a hub the wallet trusts: its
    /// collateral protects the wallet's notes there, up to its cap, until
    /// the contract's deadline. Paid from one coin of the wallet's on
    /// Bitcoin, spent whole. On regtest under the mock authority,
    /// protecting nothing; on signet under the genuine programs, a trial:
    /// `contract force-close` recovers from it, not yet tried on signet itself. No
    /// other network for now.
    Open {
        hub: String,
        /// Blocks from now to its close [default: half a year, within the
        /// hub's range].
        #[arg(long)]
        blocks: Option<u32>,
        /// The most to pay to open it, in sat, its reserve and the hub's
        /// fee and interest [default: fee and interest no more than half
        /// the coin paying it, --any-fees aside].
        #[arg(long)]
        max_price: Option<u64>,
        /// The least notes it protects, in sat, if the hub lets holders
        /// choose (its info's range), over --blocks [default: your part
        /// and --inbound, up to a cap the hub takes].
        #[arg(long, requires = "blocks")]
        cap: Option<u32>,
        /// Sat it protects past your part, the hub funding them on its
        /// terms (its interest on its part): room to receive in. Of a hub
        /// letting holders choose [default: none, the contract all yours
        /// but what makes it a cap the hub takes, under 512 sat, or its
        /// least].
        #[arg(long, default_value_t = 0)]
        inbound: u32,
        /// The coin on Bitcoin to pay it from, as TXID:VOUT [default: the
        /// smallest free that a contract takes whole]. The coin is spent
        /// whole: it pays the reserve and the hub's fee, and all the rest
        /// of it funds your part of the contract, issued back to you as
        /// notes at the hub once its funding is buried. No change comes
        /// back from it.
        #[arg(long)]
        coin: Option<bitcoin::OutPoint>,
        /// Open it at a hub charging more than is sane too: over 10 sat
        /// or 1% a payment, lock or refund, or a sat for each note made;
        /// or its fee and interest more than half the coin paying it, of
        /// no --max-price.
        #[arg(long)]
        any_fees: bool,
        /// With no coin of the wallet's: pay for one with notes, a payout
        /// through a swap provider to the wallet's own address. Its coin is
        /// worth the price and 1000 sat of the contract yours, the hub
        /// funding the rest. The contract opens on it once the coin is the
        /// wallet's, as `contract list --chain` carries it on; should it not,
        /// the coin stays yours. For notes on Lightning, receive them at a
        /// hub first.
        #[arg(long, conflicts_with_all = ["coin", "any_fees", "setup"])]
        with_notes: bool,
        /// Under your own Groth16 setup at DIR (`licash-setup make`'s
        /// output; `contract setup upload`), one the hub holds ready, for its fee
        /// for one more: none but you verifies its proofs [default: SP1's
        /// public setup].
        #[arg(long, value_name = "DIR")]
        setup: Option<std::path::PathBuf>,
        /// The swap provider paying the coin, by its URL [default: of those
        /// announced on the relays that pay it within --max-fee, one paid
        /// out through before, else the cheapest].
        #[arg(long, env = "LICASH_WALLET_PROVIDER", requires = "with_notes")]
        provider: Option<String>,
        /// A relay to find a provider on [default: those the wallet's hubs
        /// name]. Repeat it, or separate relays with commas, for more.
        #[arg(
            long = "relay",
            value_name = "URL",
            env = "LICASH_WALLET_RELAYS",
            value_delimiter = ',',
            conflicts_with = "provider",
            requires = "with_notes"
        )]
        relays: Vec<String>,
        /// The hub whose notes pay for the coin [default: the one holding
        /// the most].
        #[arg(long, requires = "with_notes")]
        from: Option<String>,
        /// What the coin costs at most on top of its value, in sat: its
        /// claim's fee, the provider's and the hub's [default: 1% and
        /// 2000].
        #[arg(long, requires = "with_notes")]
        max_fee: Option<Msat>,
        /// The fee rate the coin's claim is budgeted at least, in sat/vB
        /// [default: the chain's estimate within 6 blocks, at least 1].
        #[arg(long, requires = "with_notes")]
        fee_rate: Option<u64>,
        /// The chain to check the hub's quote on and broadcast to.
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
    },
    /// The wallet's contracts, newest first.
    ///
    /// The wallet's contracts, the newest first. With --chain, those
    /// under way carried on, where each one's funding stands, and what
    /// each protecting notes would claim of them now, sharing them with
    /// the others at its hub.
    List {
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
    },
    /// Close a contract early, cooperatively.
    ///
    /// Close contract ID (its id, or the start of it) early with its hub,
    /// cooperatively: the wallet's reserve paid back on Bitcoin at once,
    /// the hub's share less the fee to it. The contract protects nothing
    /// from then on.
    Close {
        id: String,
        /// The chain to read and broadcast to.
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
        /// After restoring a backup, confirm no other copy closed this
        /// contract. A close of a stale copy can retire newer notes.
        #[arg(long)]
        confirm_unused: bool,
    },
    /// Force a contract closed when its hub stopped answering.
    ///
    /// Force contract ID (its id, or the start of it) closed when its hub
    /// stopped answering: the wallet's notes at the hub, up to its cap,
    /// claimed on Bitcoin, and once the hub's window to answer passed
    /// unanswered, paid to the wallet on Bitcoin with its reserve, if it has
    /// one (and the hub's, on a contract opened before graph id 8). From
    /// graph 18 on it has none: the wallet's coins on Bitcoin pay the
    /// close, which is refused without them. Past
    /// its first step, irrevocable: those notes leave the wallet's balance
    /// for good. Run `contract recoveries --chain` until it is done.
    ForceClose {
        id: String,
        /// Its fees' rate, in sat/vB [default: the chain's estimate].
        #[arg(long)]
        fee_rate: Option<u64>,
        /// The chain to read and broadcast to.
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
        /// After restoring a backup, confirm no other copy started this
        /// contract's recovery. A different claim can lose its payout.
        #[arg(long)]
        confirm_unused: bool,
        /// Test networks only: ask the hub to dispute the claim though it
        /// is owed whole, as a dishonest hub would. Only a hub naming the
        /// `forced-disputes` feature takes it; the wallet contests, and the
        /// contest's timeout pays the claim and the hub's reserve.
        #[arg(long)]
        dispute: bool,
        /// Test networks only: claim, besides the wallet's notes, notes it
        /// already spent, as many as the claim has room for. The hub
        /// responds with their spends, and the claim is paid what is left.
        #[arg(long)]
        overclaim: bool,
        /// Test networks only: contest the hub's response even where its
        /// evidence bears it out, for the hub to prove it.
        #[arg(long)]
        contest_anyway: bool,
    },
    /// The contracts forced closed, carried on.
    ///
    /// The contracts the wallet forced closed. With --chain, each carried
    /// on as far as the chain lets it: the payouts followed and the coins
    /// looked for first, and a coin one needs for its fees, should its
    /// purse and no coin alone pay them, paid out of notes to the wallet
    /// through a swap provider announced on its hubs' relays.
    Recoveries {
        /// Its fees' rate, in sat/vB [default: the chain's estimate].
        #[arg(long)]
        fee_rate: Option<u64>,
        #[arg(long, env = "LICASH_WALLET_CHAIN")]
        chain: Option<String>,
    },
    /// Give up forcing a contract closed.
    ///
    /// Give up forcing contract ID closed, its notes back to the wallet:
    /// only before its request is signed.
    GiveUp { id: String },
    /// Let a forced close pay more in publication fees.
    ///
    /// Let the forced close of contract ID pay SATS in all for its
    /// publication's fees, more than its reserve holds: its coins on
    /// Bitcoin pay the rest. Without it, its publication pays at most what
    /// its reserve holds, however high the chain says fees are, and
    /// `contract recoveries` says when that falls short. A contract of
    /// graph 18 on has no reserve: the coins its forced close set aside pay
    /// it at the chain's rate, and this lifts what they may pay.
    AllowFee { id: String, sats: u64 },
    /// Your own Groth16 setup for contracts.
    ///
    /// A Groth16 setup of your own, which contracts open under instead of
    /// SP1's public one (docs/sp1.md, "A setup of her own"): uploaded to a
    /// hub that opens such contracts, then named at `contract open
    /// --setup`.
    Setup {
        #[command(subcommand)]
        command: setup::SetupCommand,
    },
}

fn main() -> ExitCode {
    let mut command = command();
    let matches = command.get_matches_mut();
    let cli = Cli::from_arg_matches(&matches)
        .map_err(|e| e.format(&mut command))
        .unwrap_or_else(|e| e.exit());
    if let Some(ref url) = cli.ord_url {
        // Propagate to `licash_contracts::holder::driver` for Runes funding verification.
        std::env::set_var("LICASH_ORD_URL", url);
    }
    logging(cli.log);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let mut collection = None;
    let result = runtime.block_on(run(cli, &mut collection));
    drop(runtime);
    if let Some(collection) = collection {
        collection.start();
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let pending = matches!(e.downcast_ref(), Some(Error::Pending { .. }));
            eprintln!("error: {}", licash_api::text::terminal(&format!("{e:#}")));
            if pending {
                ExitCode::from(PENDING)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn log_filter(format: Option<Log>, rust_log: Option<&str>) -> EnvFilter {
    rust_log
        .and_then(|value| EnvFilter::try_new(value).ok())
        .unwrap_or_else(|| {
            EnvFilter::new(if format.is_some() {
                "warn"
            } else {
                "off,licash_wallet=warn"
            })
        })
}

fn logging(format: Option<Log>) {
    let filter = log_filter(format, std::env::var("RUST_LOG").ok().as_deref());
    let logs = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        // A step's time told as it ends, the time it waited included.
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE);
    match format.unwrap_or(Log::Text) {
        Log::Text => logs
            .with_ansi(false)
            .with_writer(|| licash_api::text::TerminalWriter(std::io::stderr()))
            .without_time()
            .with_target(false)
            .init(),
        Log::Json => logs.json().init(),
    }
}

fn transport_at(
    path: &Path,
    use_tor: bool,
    proxy: Option<&str>,
) -> anyhow::Result<(Http, Option<licash_tor::Tor>)> {
    let tor = if use_tor {
        let dir = path.parent().unwrap_or(Path::new(".")).join("tor");
        Some(licash_tor::Tor::for_wallet(&dir).context("a Tor client")?)
    } else {
        None
    };
    let http = match &tor {
        Some(tor) => Http::tor(tor.clone()),
        None => Http::new(proxy)?,
    };
    Ok((http, tor))
}

async fn run(cli: Cli, collection: &mut Option<background::Collection>) -> anyhow::Result<()> {
    let path = match cli.wallet.as_ref() {
        Some(path) => path.clone(),
        None => default_path()?,
    };
    if matches!(cli.command, Command::CollectBackground) {
        return background::Collection::new(path, &cli).work().await;
    }
    if let Command::Upgrade { give_up_notes, yes } = cli.command {
        return upgrade::run(&path, give_up_notes, yes, cli.json);
    }
    let (transport, tor) = transport_at(&path, cli.tor, cli.proxy.as_deref())?;
    let json = cli.json;
    match cli.command {
        Command::Init {
            network,
            chain,
            restore,
            hubs: asked,
            discover,
        } => {
            if restore {
                let route = route(tor, cli.proxy.as_deref())?;
                return restore::init(&path, network, transport, (route, asked, discover), json)
                    .await;
            }
            let hubs = recommended_hubs_env(network)?;
            let route = match hubs.is_empty() {
                true => None,
                false => Some(route(tor, cli.proxy.as_deref())?),
            };
            return init(
                &path,
                network,
                chain.as_deref(),
                transport,
                (&hubs, route),
                json,
            )
            .await;
        }
        Command::Discover {
            relays,
            network,
            swaps,
            bridges,
            amount,
        } => {
            // Opening it reaches nothing.
            let known = match path.exists() {
                true => Some(Wallet::open(&path, Http::new(None)?)?),
                false => None,
            };
            let network = match (network, &known) {
                (Some(network), _) => network,
                (None, Some(wallet)) => wallet.network(),
                (None, None) => ChainProfile::Core30Mainnet,
            };
            let role = match (swaps, bridges) {
                (true, _) => Role::Swaps,
                (_, true) => Role::Bridge,
                _ => Role::Hub,
            };
            let trusted = match &known {
                Some(wallet) => wallet.hubs()?.into_iter().map(|(url, _)| url).collect(),
                None => Vec::new(),
            };
            let route = route(tor, cli.proxy.as_deref())?;
            let relays = discovery_relays(relays, known.as_ref(), network, &route)?;
            let at = (&relays[..], network.name(), role, &trusted[..]);
            return discover(transport, route, at, amount, json).await;
        }
        _ => {}
    }
    if !path.exists() {
        bail!(
            "no wallet at {}: `licash-wallet init` creates one",
            path.display()
        );
    }
    let wallet = Wallet::open(&path, transport)?;
    if !cli.no_collect {
        let background = background::Collection::new(path.clone(), &cli);
        background.report();
        if !matches!(
            cli.command,
            Command::Notes {
                command: NotesCommand::Collect
            } | Command::Watch { .. }
        ) {
            *collection = Some(background);
        }
    }
    wallet.set_collect_minimum(cli.collect_min);
    contract::agree(&wallet, &path);
    match cli.command {
        Command::Init { .. }
        | Command::Discover { .. }
        | Command::CollectBackground
        | Command::Upgrade { .. } => {
            unreachable!("handled above")
        }
        Command::Pay(args) => {
            let hubs = || contract::code_hubs(&wallet, &path);
            let from = match (args.share_code, args.share_extra) {
                (_, Some(index)) => wallet.extra_code(index, &hubs()?)?.licash,
                (true, None) => wallet.payment_code(&hubs()?)?.licash,
                (false, None) => None,
            };
            let note = PaymentNote {
                text: args.note.clone(),
                from,
            };
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            return pay::run(&wallet, route, args, &note, json).await;
        }
        Command::Bearer { command } => {
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            return bearer::run(&wallet, &route, command, json).await;
        }
        Command::Code {
            command: CodeCommand::List,
        } => {
            let hubs = contract::code_hubs(&wallet, &path)?;
            let mut rows = Vec::new();
            let mut lines = Vec::new();
            for at in wallet.code_activity()? {
                let code = at.code;
                let text = match hubs.is_empty() {
                    true => None,
                    false => Some(wallet.extra_code(code.index, &hubs)?.to_string()),
                };
                let received: Msat = at.received.iter().map(|r| r.amount).sum();
                let fees: Msat = at.swept.iter().map(|s| s.fee).sum();
                lines.push(format!(
                    "{}  {}  received {} in {} payments, {} in fees  {}",
                    code.index,
                    licash_api::text::terminal(&code.label),
                    say::sat(received),
                    at.received.len(),
                    say::sat(fees),
                    text.as_deref().unwrap_or("(no hub)"),
                ));
                rows.push(json!({
                    "index": code.index, "label": code.label, "code": text,
                    "created_at": code.created_at, "received": say::json_sat(received),
                    "payments": at.received.len(), "fees": say::json_sat(fees),
                }));
            }
            if lines.is_empty() {
                lines.push("no extra codes: `licash-wallet code new LABEL` makes one".into());
            }
            show(json, json!({ "codes": rows }), lines.join("\n"));
        }
        Command::Code {
            command: CodeCommand::New { ref label },
        } => {
            let code = {
                let _turn = background::Collection::new(path.clone(), &cli)
                    .wait_for_turn()
                    .await;
                wallet.add_code(label).await?
            };
            let hubs = contract::code_hubs(&wallet, &path)?;
            let text = match hubs.is_empty() {
                true => None,
                false => Some(wallet.extra_code(code.index, &hubs)?.to_string()),
            };
            show(
                json,
                json!({ "index": code.index, "label": code.label, "code": text }),
                format!(
                    "extra code {}: {}",
                    code.index,
                    text.as_deref()
                        .unwrap_or("no hub yet, `licash-wallet hub add URL` trusts one")
                ),
            );
        }
        Command::Notes {
            command: NotesCommand::Collect,
        } => {
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            let background = background::Collection::new(path.clone(), &cli);
            mailbox(&wallet, &route, &background, json).await?;
        }
        Command::Payment {
            command: PaymentCommand::Deliver,
        } => {
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            deliver(&wallet, &route, json).await?;
        }
        Command::Watch { every } => {
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            let background = background::Collection::new(path.clone(), &cli);
            watch(&wallet, &route, &background, every, json).await?;
        }
        Command::Hub {
            command: HubCommand::Add { url },
        } => {
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            let (info, witnessed) = trust_hub(&wallet, &route, &url).await?;
            let fees = info.fees;
            let charges =
                match fees.spend == licash_api::SpendFee::default() && fees.output_msat.is_zero() {
                    true => "trusted: it charges no fee".to_owned(),
                    false => format!("trusted: it charges {} a payment", say::payment_fee(&fees)),
                };
            show(
                json,
                json!({
                    "fees": info.fees, "keysets": info.keysets.len(), "locks": info.locks.is_some(),
                    "keysets_confirmed": witnessed.confirmed.len(),
                    "keysets_not_stated": witnessed.not_stated.len(),
                    "keysets_unproven": witnessed.unproven.len(),
                }),
                match say::witnessed(&witnessed) {
                    Some(said) => format!("{charges}\n{said}"),
                    None => charges,
                },
            );
        }
        Command::Hub {
            command: HubCommand::Remove { url },
        } => {
            let tip = wallet.silent_next()?.unwrap_or(0).saturating_sub(1);
            licash_contracts::holder::check_hub_removal(&wallet, &url, tip)?;
            wallet.remove_hub(&url)?;
            show(json, json!({ "removed": url }), "hub removed".into());
        }
        Command::Hub {
            command: HubCommand::List,
        } => {
            let hubs = wallet.hubs()?;
            let rows = hubs.iter().map(|(url, info)| {
                let mut row = json!({
                    "url": url, "fees": info.fees, "locks": info.locks.is_some(),
                    "address": hex::encode(info.address.to_bytes()),
                });
                if let Some(rune) = &info.rune {
                    row["rune"] = json!(rune);
                }
                row
            });
            let lines = hubs.iter().map(|(url, info)| {
                let agreed = wallet.fee_ceilings(url).ok().flatten();
                let raised = match agreed.is_some_and(|agreed| info.fees.above(&agreed)) {
                    true => "  more than agreed: hub fees",
                    false => "",
                };
                let rune = match &info.rune {
                    Some(r) => format!(
                        "  rune {} ({}, div {}, unit {})",
                        r.spaced_rune, r.id, r.divisibility, r.unit_subunits
                    ),
                    None => String::new(),
                };
                format!("{url}  {}{rune}{raised}", say::payment_fee(&info.fees))
            });
            show(json, rows.collect(), lines.collect::<Vec<_>>().join("\n"));
        }
        Command::Balance { details } => {
            let balance = wallet.balance()?;
            let hub_runes: std::collections::HashMap<String, licash_api::RuneAsset> = wallet
                .hubs()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(url, info)| info.rune.map(|r| (url, r)))
                .collect();
            let fmt_hub_amt = |hub: &str, msat: Msat| -> String {
                if let Some(r) = hub_runes.get(hub) {
                    let units = msat.sat_floor();
                    if let Some(fmt) = r.format_units(units) {
                        return format!("{fmt} {} ({units} units)", r.spaced_rune);
                    }
                }
                say::sat(msat)
            };
            let rows = balance.iter().map(|b| {
                let mut row = json!({
                    "hub": b.hub, "available": say::json_sat(b.available),
                    "pending": say::json_sat(b.pending),
                });
                if let Some(r) = hub_runes.get(&b.hub) {
                    row["rune"] = json!(r);
                    if let Some(fmt) = r.format_units(b.available.sat_floor()) {
                        row["available_rune"] = json!(fmt);
                    }
                }
                row
            });
            let total: Msat = balance.iter().map(|b| b.available).sum();
            let mut lines = vec![format!("balance  {}", say::sat(total))];
            let pending: Msat = balance.iter().map(|b| b.pending).sum();
            if !pending.is_zero() {
                lines.push(format!("pending  {}", say::sat(pending)));
            }
            if details {
                lines.extend(balance.iter().map(|b| match b.pending {
                    Msat::ZERO => format!("{}  {}", b.hub, fmt_hub_amt(&b.hub, b.available)),
                    p => format!(
                        "{}  {} ({} pending)",
                        b.hub,
                        fmt_hub_amt(&b.hub, b.available),
                        fmt_hub_amt(&b.hub, p)
                    ),
                }));
            }
            // Left at hubs visited to pay there, apart from the total (and
            // from the JSON rows, which sum to it) until added.
            for b in wallet.visited_balance()? {
                if !(b.available + b.pending).is_zero() {
                    let held = b.available + b.pending;
                    lines.push(format!(
                        "not counted  {} at {} (hub not added: hub add to count it)",
                        say::sat(held),
                        b.hub
                    ));
                }
            }
            // Found on Bitcoin, apart from the total (and the JSON rows)
            // until moved to notes: as found last, no chain read here.
            let (count, held) = onchain::free(&wallet)?;
            if held > 0 {
                lines.push(format!(
                    "on Bitcoin  {} in {} (onchain move to count it)",
                    say::sat(held),
                    onchain::coins(count)
                ));
            }
            // Hers in contracts, apart from the total (and the JSON rows):
            // not to spend until each ends.
            match contract::in_reserve(&wallet, &path) {
                Ok(0) => {}
                Ok(held) => lines.push(format!(
                    "in reserve  {} in contracts (yours, to spend once each ends)",
                    say::sat(held)
                )),
                Err(e) => tracing::warn!("reserves in contracts: {e:#}"),
            }
            // Worth protecting, or cashing part out.
            match contract::unprotected(&wallet, &path) {
                Ok(found) => lines.extend(found.iter().map(|u| {
                    format!(
                        "not protected  {} of {} at {}: contract open to protect it, or payout part of it",
                        say::sat(u.missing()),
                        say::sat(u.held),
                        u.hub
                    )
                })),
                Err(e) => tracing::warn!("what contracts protect: {e:#}"),
            }
            show(json, rows.collect(), lines.join("\n"));
        }
        Command::Resume { chain } => {
            if let Some(chain) = &chain {
                contract::saw_tip(&wallet, chain).await?;
                let blocks = onchain::Blocks(payout::source(chain)?);
                match wallet.find_deposit_payments(&blocks).await {
                    Ok(pending) => {
                        for (hash, reason) in pending {
                            tracing::info!(hash, reason, "deposit through a provider pending");
                        }
                    }
                    Err(e) => tracing::warn!("looking for the deposits' payments: {e}"),
                }
                // The payouts under way too, their claims broadcast.
                if let Err(e) = payout::follow_all(&wallet, &blocks.0).await {
                    tracing::warn!("taking the payouts on: {e:#}");
                }
            }
            let resumed = resume(&wallet, json).await;
            // The payments it made among them.
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            deliver_due(&wallet, &route).await;
            resumed?
        }
        Command::History {
            kind: kind @ (None | Some(HistoryKind::Sent)),
        } => {
            let sends = wallet.sends()?;
            let notes = wallet.payment_notes()?;
            // The wallet's notes paid to itself by a refresh, no payment.
            let refreshes = wallet.journal()?.maintenance;
            if json {
                let rows = sends.iter().map(|s| {
                    let (note, from) = note_json(notes.get(&s.id));
                    let row = json!({
                        "id": s.id, "hub": s.hub, "payee": encode(&s.payee),
                        "amount": say::json_sat(s.amount), "fee": say::json_sat(s.fee), "state": state(&s.state), "created_at": s.created_at,
                        "refresh": refreshes.contains(&s.id),
                        "note": note, "shared_code": from.is_some(),
                    });
                    row
                });
                show(true, rows.collect(), String::new());
            } else {
                let receipts = wallet.receipts()?;
                let sent = sends.iter().map(|s| {
                    let amount = if refreshes.contains(&s.id) {
                        format!("refreshed notes, fee {}", say::sat(s.fee))
                    } else {
                        say::plus(s.amount, s.fee)
                    };
                    let said = notes
                        .get(&s.id)
                        .and_then(|n| n.text.as_deref())
                        .map_or_else(String::new, |text| {
                            format!("  \"{}\"", licash_api::text::terminal(text))
                        });
                    let line = format!(
                        "{}  {amount}  via {}  {}{said}",
                        state(&s.state),
                        s.hub,
                        s.id
                    );
                    (s.created_at, &s.id, line)
                });
                let received = receipts.iter().map(|r| {
                    let amount = say::sat(r.amount);
                    let said = note_said(notes.get(&r.id));
                    let line = format!("received  {amount}  via {}  {}{said}", r.hub, r.id);
                    (r.received_at, &r.id, line)
                });
                // Sent alone, if asked.
                let received = received.filter(|_| kind.is_none());
                let mut rows: Vec<_> = sent.chain(received).collect();
                rows.sort_by_key(|(at, id, _)| (std::cmp::Reverse(*at), *id));
                let lines: Vec<_> = rows
                    .into_iter()
                    .map(|(at, _, line)| format!("{}  {line}", say::when(at)))
                    .collect();
                show(false, serde_json::Value::Null, lines.join("\n"));
            }
        }
        Command::History {
            kind: Some(HistoryKind::Received),
        } => {
            let receipts = wallet.receipts()?;
            let notes = wallet.payment_notes()?;
            let rows = receipts.iter().map(|r| {
                let (note, from) = note_json(notes.get(&r.id));
                json!({
                    "id": r.id, "hub": r.hub, "amount": say::json_sat(r.amount),
                    "received_at": r.received_at,
                    "note": note, "from": from,
                })
            });
            let lines = receipts.iter().map(|r| {
                let (at, amount) = (say::when(r.received_at), say::sat(r.amount));
                let said = note_said(notes.get(&r.id));
                format!("{at}  {amount}  via {}  {}{said}", r.hub, r.id)
            });
            show(json, rows.collect(), lines.collect::<Vec<_>>().join("\n"));
        }
        Command::Notes {
            command: NotesCommand::Check,
        } => {
            let checked = wallet.check().await?;
            let text = match (checked.dropped, checked.recovered) {
                (Msat::ZERO, Msat::ZERO) => "no note was spent elsewhere".into(),
                (d, Msat::ZERO) => format!("dropped {d} spent by a copy of this wallet, as its hub proved"),
                (d, r) => format!(
                    "dropped {d} spent by a copy of this wallet, as its hub proved, and took {r} of the change those spends paid it"
                ),
            };
            show(
                json,
                json!({
                    "dropped": say::json_sat(checked.dropped),
                    "recovered": say::json_sat(checked.recovered),
                }),
                text,
            );
        }
        Command::Payment {
            command: PaymentCommand::Show { id, out },
        } => write_payment(&wallet.payment(&id)?, out.as_deref())?,
        Command::Payment {
            command: PaymentCommand::Abandon { id },
        } => {
            wallet.abandon(&id)?;
            show(
                json,
                json!({ "abandoned": id }),
                "abandoned; its notes are free".into(),
            );
        }
        Command::Lock {
            command: LockCommand::Secret,
        } => {
            let mut preimage = [0; 32];
            OsRng.fill_bytes(&mut preimage);
            let hash = hex::encode(lock_hash(&preimage));
            let preimage = hex::encode(preimage);
            show(
                json,
                json!({ "preimage": preimage, "hash": hash }),
                format!("preimage {preimage}\nhash {hash}"),
            );
        }
        Command::Lock {
            command:
                LockCommand::New {
                    address,
                    amount,
                    hash,
                    hub,
                    expiry,
                },
        } => {
            let payee = decode(&address)?;
            let hub = match hub {
                Some(hub) => hub,
                None => richest(&wallet)?,
            };
            let lock = wallet
                .lock(&hub, &payee, amount, bytes(&hash)?, expiry)
                .await?;
            show(json, lock_json(&lock), lock_line(&lock));
        }
        Command::TxLock { command } => tx_lock(&wallet, command, json).await?,
        Command::History {
            kind: Some(HistoryKind::Locks),
        } => {
            let locks = wallet.locks()?;
            let lines = locks.iter().map(lock_line).collect::<Vec<_>>();
            show(
                json,
                locks.iter().map(lock_json).collect(),
                lines.join("\n"),
            );
        }
        Command::Lock {
            command: LockCommand::Claim { id, preimage, hub },
        } => {
            let hub = match hub {
                Some(hub) => hub,
                None => only_hub(&wallet)?,
            };
            let received = wallet.claim(&hub, &id, &bytes(&preimage)?).await?;
            let refreshed = refresh(&wallet).await;
            let amount = received.amount;
            show(
                json,
                json!({
                    "id": received.id, "hub": received.hub, "amount": say::json_sat(amount),
                    "refreshed": refreshed,
                }),
                format!("received {}", say::sat(amount)),
            );
        }
        Command::Notes {
            command: NotesCommand::Refresh { max_fee },
        } => {
            let refreshed = match max_fee {
                Some(limit) => wallet.refresh_within(limit).await?,
                None => wallet.refresh().await?,
            };
            show(
                json,
                json!({ "refreshed": refreshed }),
                format!("refreshed {refreshed} notes"),
            );
        }
        Command::History {
            kind: Some(HistoryKind::Invoices),
        } => {
            let invoices = wallet.invoices()?;
            let lines = invoices.iter().map(invoice_line).collect::<Vec<_>>();
            show(
                json,
                invoices.iter().map(invoice_json).collect(),
                lines.join("\n"),
            );
        }
        Command::History {
            kind: Some(HistoryKind::Deposits),
        } => {
            let deposits = wallet.deposits()?;
            let lines = deposits.iter().map(deposit_line).collect::<Vec<_>>();
            show(
                json,
                deposits.iter().map(deposit_json).collect(),
                lines.join("\n"),
            );
        }
        Command::Swap {
            amount,
            to,
            provider,
            relays,
            from,
            max_fee,
            max_margin,
            chain,
            ask,
        } => {
            if let Some(chain) = &chain {
                contract::saw_tip(&wallet, chain).await?;
            }
            let named = from.is_some();
            let from = match from {
                Some(from) => from,
                None => richest_but(&wallet, &to)?,
            };
            let usual = SwapLimits::usual(amount);
            let limits = SwapLimits {
                fee: max_fee.unwrap_or(usual.fee),
                ..max_margin.map_or(usual, |margin| SwapLimits {
                    margin,
                    spare: None,
                    ..usual
                })
            };
            // Quoted at any fee: one over the limit is asked about, not
            // refused unseen.
            let any = SwapLimits {
                fee: Msat::MAX,
                ..limits
            };
            let (provider, fee, found) = match provider {
                Some(provider) => {
                    let quote = wallet.swap_quote(&provider, &from, &to, amount, any);
                    let fee = quote.await?.fee;
                    (provider, fee, false)
                }
                None => {
                    let route = route(tor.clone(), cli.proxy.as_deref())?;
                    let pair = (from.as_str(), to.as_str());
                    let found = find_provider(&wallet, relays, &route, pair, amount, limits);
                    let (provider, fee) = found.await?;
                    (provider, fee, true)
                }
            };
            let what = format!(
                "Swapping {} at {from} for {} at {to} through {provider} costs {} in fees",
                say::sat(amount + fee),
                say::sat(amount),
                say::fee_of(fee, amount)
            );
            crate::pay::go_ahead(&what, fee, limits.fee, ask, json)?;
            // What was agreed to, if more.
            let limits = SwapLimits {
                fee: limits.fee.max(fee),
                ..limits
            };
            let before = parts::ids(&wallet)?;
            let swapping = |limits: SwapLimits| {
                let (provider, from, to) = (&provider, &from, &to);
                let wallet = &wallet;
                async move {
                    match named {
                        true => wallet.swap(provider, from, to, amount, limits).await,
                        false => wallet.swap_from_any(provider, to, amount, limits).await,
                    }
                }
            };
            let swap = match swapping(limits).await {
                Err(e @ licash_wallet::Error::FeeRose { .. }) => {
                    let fee = accept_raise(e, json)?;
                    swapping(SwapLimits { fee, ..limits }).await?
                }
                swap => swap?,
            };
            let refreshed = refresh(&wallet).await;
            let parts = parts::since(&wallet, &before)?;
            let mut shown = swap_json(&swap);
            shown["refreshed"] = json!(refreshed);
            parts::add_json(&mut shown, &parts);
            match &swap.state {
                SwapState::Failed(reason) => {
                    show(json, shown, swap_line(&swap));
                    bail!("the swap failed ({reason}): its lock returns once expired")
                }
                _ => {
                    let through = match found {
                        true => format!(" through {provider}"),
                        false => String::new(),
                    };
                    show(
                        json,
                        shown,
                        format!(
                            "swapped {} at {} for {} at {}{through}{}",
                            say::plus(swap.amount, swap.fee),
                            swap.from,
                            say::sat(swap.amount),
                            swap.to,
                            parts::text(&parts)
                        ),
                    )
                }
            }
        }
        Command::Onchain { chain, command } => {
            return onchain::run(&wallet, chain, command, json).await;
        }
        Command::Bridge { command } => {
            let route = route(tor, cli.proxy.as_deref())?;
            return bridge::run(&wallet, route, command, json).await;
        }
        Command::Device { command } => {
            return device::run(&wallet, command, json).await;
        }
        Command::Backup { ref command } => {
            let background = background::Collection::new(path.clone(), &cli);
            let route = route(tor, cli.proxy.as_deref())?;
            return backup::run(&wallet, command, (&background, &route), json).await;
        }
        Command::Contract {
            command: ContractCommand::Setup { command },
        } => {
            return setup::run(&wallet, command, cli.proxy.as_deref(), json).await;
        }
        Command::Cold { chain, command } => {
            let route = route(tor, cli.proxy.as_deref())?;
            return cold::run(&wallet, chain, route, command, json).await;
        }
        Command::History {
            kind: Some(HistoryKind::Payouts),
        } => payout::list(&wallet, json)?,
        Command::Receive(args) => {
            let route = route(tor.clone(), cli.proxy.as_deref())?;
            return receive::run(&wallet, &path, route, args, json).await;
        }
        Command::Contract {
            command:
                ContractCommand::Open {
                    hub,
                    blocks,
                    max_price,
                    cap,
                    inbound,
                    coin,
                    any_fees,
                    with_notes,
                    setup,
                    provider,
                    relays,
                    from,
                    max_fee,
                    fee_rate,
                    chain,
                },
        } => {
            let setup = setup.as_deref().map(setup::key_of).transpose()?;
            let ask = contract::Asked {
                blocks,
                max_price,
                cap,
                inbound,
                coin,
                any_fees,
                setup,
            };
            if with_notes {
                let provider = match provider {
                    Some(url) => payout::Provider::At(url),
                    None => payout::Provider::Announced(relays, route(tor, cli.proxy.as_deref())?),
                };
                let from = match from {
                    Some(from) => from,
                    None => richest_but(&wallet, "")?,
                };
                let payment = (provider, from, max_fee, fee_rate);
                let chain = chain.as_deref();
                return contract::open_paid(&wallet, &path, chain, &hub, ask, payment, json).await;
            }
            return contract::open(&wallet, &path, chain.as_deref(), &hub, ask, json).await;
        }
        Command::Contract {
            command:
                ContractCommand::Terms {
                    hub,
                    blocks,
                    cap,
                    funded,
                },
        } => return contract::terms(&wallet, &hub, (cap, blocks), funded, json),
        Command::Contract {
            command: ContractCommand::List { chain },
        } => {
            return contract::list(&wallet, &path, chain.as_deref(), json).await;
        }
        Command::Hub {
            command: HubCommand::Fees { url, yes },
        } => {
            return contract::approve_fees(&wallet, &path, &url, yes, json).await;
        }
        Command::Contract {
            command:
                ContractCommand::Close {
                    id,
                    chain,
                    confirm_unused,
                },
        } => {
            return contract::close(
                &wallet,
                &path,
                chain.as_deref(),
                (&id, confirm_unused),
                json,
            )
            .await;
        }
        Command::Contract {
            command:
                ContractCommand::ForceClose {
                    id,
                    fee_rate,
                    chain,
                    confirm_unused,
                    dispute,
                    overclaim,
                    contest_anyway,
                },
        } => {
            let trial = licash_contracts::holder::recovery::Trial {
                dispute,
                overclaim,
                contest_anyway,
            };
            let chain = chain.as_deref();
            return contract::force_close(
                &wallet,
                &path,
                chain,
                &id,
                (fee_rate, confirm_unused),
                trial,
                json,
            )
            .await;
        }
        Command::Contract {
            command: ContractCommand::Recoveries { fee_rate, chain },
        } => {
            let route = route(tor, cli.proxy.as_deref())?;
            let chain = (chain.as_deref(), &route);
            return contract::recoveries(&wallet, &path, chain, fee_rate, json).await;
        }
        Command::Contract {
            command: ContractCommand::GiveUp { id },
        } => contract::give_up(&wallet, &path, &id)?,
        Command::Contract {
            command: ContractCommand::AllowFee { id, sats },
        } => contract::allow_publication_fee(&path, &id, sats)?,
        Command::History {
            kind: Some(HistoryKind::Swaps),
        } => {
            let swaps = wallet.swaps()?;
            let lines = swaps.iter().map(swap_line).collect::<Vec<_>>();
            show(
                json,
                swaps.iter().map(swap_json).collect(),
                lines.join("\n"),
            );
        }
    }
    Ok(())
}

/// A fee risen past `--max-fee`, as `e` ([`licash_wallet::Error::FeeRose`])
/// says: on a terminal, the user asked whether to pay it, the fee to allow
/// then if so; else refused, saying how to accept it.
pub(crate) fn accept_raise(e: licash_wallet::Error, json: bool) -> anyhow::Result<Msat> {
    let licash_wallet::Error::FeeRose { asked, reason, .. } = e else {
        return Err(e.into());
    };
    let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if !json && terminal {
        eprint!(
            "{}. Pay {asked} in fees? [y/N] ",
            licash_api::text::terminal(&reason)
        );
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if matches!(answer.trim(), "y" | "Y" | "yes") {
            return Ok(asked);
        }
    }
    bail!("{reason}: --max-fee {} accepts it", say::arg(asked))
}

/// Follow `lock`, paying an invoice, for up to `wait` seconds: done once
/// paid, failed once refunded, pending while under way.
async fn pay_invoice(
    wallet: &Wallet<Http>,
    mut lock: Lock,
    before: &[String],
    wait: u64,
    json: bool,
) -> anyhow::Result<()> {
    let until = std::time::Instant::now() + std::time::Duration::from_secs(wait);
    let mut pending = None;
    // A provider's payment given up: its lock is refunded only once expired.
    let given_up = |lock: &Lock| lock.via.is_some() && lock.failure.is_some();
    while matches!(lock.state, LockState::Requested | LockState::Locked)
        && !given_up(&lock)
        && std::time::Instant::now() < until
    {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        match wallet.follow_lock(&lock.id).await {
            Ok(followed) => (lock, pending) = (followed, None),
            Err(Error::Pending { reason, .. }) => pending = Some(reason),
            Err(e) => return Err(e.into()),
        }
    }
    let parts = parts::since(wallet, before)?;
    let text = match &lock.state {
        LockState::Paid(preimage) => format!(
            "paid {}\npreimage {}{}",
            say::plus(lock.amount, lock.fee),
            hex::encode(preimage),
            parts::text(&parts)
        ),
        _ => lock_line(&lock) + &parts::text(&parts),
    };
    let mut shown = lock_json(&lock);
    parts::add_json(&mut shown, &parts);
    show(json, shown, text);
    let given_up = given_up(&lock);
    match (&lock.state, lock.failure) {
        (LockState::Paid(_), _) => Ok(()),
        (LockState::Locked, Some(failure)) if given_up => bail!(
            "the invoice was not paid ({failure}); its lock is refunded once expired at {}",
            lock.expiry
        ),
        (LockState::Requested | LockState::Locked, _) => Err(Error::Pending {
            id: lock.id,
            reason: pending.unwrap_or_else(|| "the payment is under way".into()),
        }
        .into()),
        (LockState::Refunded, Some(failure)) => {
            bail!("the invoice was not paid ({failure}); its lock was refunded")
        }
        (state, failure) => bail!(
            "the invoice was not paid: its lock {}{}",
            lock_state(state),
            failure.map(|f| format!(" ({f})")).unwrap_or_default()
        ),
    }
}

/// What the swap providers announced where the wallet's hubs and the hub
/// at `url` name relays say of the hub's keysets, before it is added:
/// none asked if they name none, or if none could be asked, which proves
/// nothing of the hub.
async fn keysets_witnessed(
    wallet: &Wallet<Http>,
    route: &Route,
    url: &str,
) -> anyhow::Result<licash_wallet::Witnessed> {
    let hub = wallet.hub_info(url).await?;
    let mut relays = licash_nostr::wallet::hub_relays(wallet)?;
    for relay in hub.mailbox_relays(wallet.network()) {
        if !relays.contains(&relay) {
            relays.push(relay);
        }
    }
    if relays.is_empty() {
        return Ok(Default::default());
    }
    match licash_nostr::wallet::witnesses(wallet, &Default::default(), &relays, route, &hub).await {
        Ok(witnessed) => Ok(witnessed),
        Err(e) => {
            tracing::warn!(%url, "no swap provider asked of the hub's keysets: {e}");
            Ok(Default::default())
        }
    }
}

/// Trust the hub at `url`, as `hub add` does: after asking the swap
/// providers of its keysets, refused if they prove it wrong ([`keysets_witnessed`]).
async fn trust_hub(
    wallet: &Wallet<Http>,
    route: &Route,
    url: &str,
) -> anyhow::Result<(licash_api::Info, licash_wallet::Witnessed)> {
    let witnessed = keysets_witnessed(wallet, route, url).await?;
    if let Some(refused) = witnessed.refusal(url) {
        return Err(refused.into());
    }
    let info = wallet.add_hub(url).await?;
    Ok((info, witnessed))
}

/// The env var naming the hubs `init` trusts at once, as JSON by network.
const RECOMMENDED_HUBS: &str = "LICASH_RECOMMENDED_HUBS";

/// The hubs [`RECOMMENDED_HUBS`] recommends for `network`.
fn recommended_hubs_env(network: ChainProfile) -> anyhow::Result<Vec<Recommended>> {
    let given = match std::env::var(RECOMMENDED_HUBS) {
        Ok(text) => Some(text),
        Err(std::env::VarError::NotPresent) => None,
        Err(e) => bail!("{RECOMMENDED_HUBS}: {e}"),
    };
    recommended_hubs(given.as_deref(), network)
}

/// Make the directory of the wallet's file, private to its owner.
fn private_parent(path: &Path) -> anyhow::Result<()> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        let mut create = std::fs::DirBuilder::new();
        create.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut create, 0o700);
        create
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))?;
    }
    Ok(())
}

/// A hub recommended to start with: its address and the name shown.
#[derive(Debug, PartialEq, Eq)]
struct Recommended {
    url: String,
    name: String,
}

/// The hubs `text` (the value of [`RECOMMENDED_HUBS`], JSON as
/// `{"mutinynet":[{"url":"https://hub.example.org","name":"example.org"}]}`)
/// recommends for `network`: none if it is absent, empty or names none
/// there. Fails, whatever the network, if any of it is malformed: a wrong
/// value must not pass as none.
fn recommended_hubs(text: Option<&str>, network: ChainProfile) -> anyhow::Result<Vec<Recommended>> {
    const NETWORKS: [&str; 4] = ["bitcoin", "signet", "mutinynet", "regtest"];
    let Some(text) = text.filter(|text| !text.trim().is_empty()) else {
        return Ok(Vec::new());
    };
    let parsed: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| anyhow::anyhow!("{RECOMMENDED_HUBS} is not JSON: {e}"))?;
    let Some(by_network) = parsed.as_object() else {
        bail!("{RECOMMENDED_HUBS} must be an object of hubs by network");
    };
    let mut found = Vec::new();
    for (name, hubs) in by_network {
        if !NETWORKS.contains(&name.as_str()) {
            bail!(
                "{RECOMMENDED_HUBS}: no network \"{name}\" ({})",
                NETWORKS.join(", ")
            );
        }
        let Some(hubs) = hubs.as_array() else {
            bail!("{RECOMMENDED_HUBS}: \"{name}\" must be a list of hubs");
        };
        for (i, hub) in hubs.iter().enumerate() {
            let field = |key: &str| hub.get(key).and_then(serde_json::Value::as_str);
            let url = field("url").filter(|url| {
                let host = url
                    .strip_prefix("https://")
                    .or_else(|| url.strip_prefix("http://"));
                host.and_then(|host| host.chars().next())
                    .is_some_and(|c| c != '/' && !c.is_whitespace())
            });
            let Some(url) = url else {
                bail!("{RECOMMENDED_HUBS}: \"{name}\"[{i}] needs a \"url\" of http or https");
            };
            let Some(label) = field("name").map(str::trim).filter(|name| !name.is_empty()) else {
                bail!("{RECOMMENDED_HUBS}: \"{name}\"[{i}] needs a \"name\"");
            };
            if name == network.name() {
                found.push(Recommended {
                    url: url.to_owned(),
                    name: label.to_owned(),
                });
            }
        }
    }
    Ok(found)
}

/// The relays `discover` asks: those `given`, else those the hubs of the
/// wallet `known` name if it is of `network`, else the well-known public
/// ones for `network` ([`licash_nostr::default_relays`]), their onion
/// services only if `route` goes through Tor or a proxy. Fails if none.
fn discovery_relays(
    given: Vec<String>,
    known: Option<&Wallet<Http>>,
    network: ChainProfile,
    route: &Route,
) -> anyhow::Result<Vec<String>> {
    let given: Vec<String> = (given.into_iter())
        .map(|relay| relay.trim().to_owned())
        .filter(|relay| !relay.is_empty())
        .collect();
    if !given.is_empty() {
        return Ok(given);
    }
    if let Some(wallet) = known.filter(|wallet| wallet.network() == network) {
        let named = licash_nostr::wallet::hub_relays(wallet)?;
        if !named.is_empty() {
            return Ok(named);
        }
    }
    let over_tor = !matches!(route, Route::Direct);
    let public = licash_nostr::default_relays(network.name(), over_tor);
    if public.is_empty() {
        bail!(
            "no relay to look on: none of the wallet's hubs names one, and {} has no \
             public ones: name one with --relay",
            network.name()
        );
    }
    Ok(public)
}

/// Each service of `found` with the URLs it announced that answer as the
/// key that announced it, and what each says of itself, in the order
/// announced.
async fn answers(
    http: &Arc<Http>,
    route: &Route,
    found: &[licash_nostr::Found],
    role: Role,
) -> anyhow::Result<Vec<Vec<(String, Answer)>>> {
    // Onion services are reached the way relays are, if through Tor.
    let onions = !matches!(route, Route::Direct);
    let mut checks = tokio::task::JoinSet::new();
    let at_once = Arc::new(tokio::sync::Semaphore::new(CHECKS_AT_ONCE));
    for (i, service) in found.iter().enumerate() {
        for url in &service.announcement.urls {
            if is_onion(url) && !onions {
                tracing::warn!(%url, "skipped: an onion service needs --proxy or --tor");
                continue;
            }
            let (http, url, at_once) = (http.clone(), url.clone(), at_once.clone());
            checks.spawn(async move {
                let _turn = at_once.acquire_owned().await;
                let info = tokio::time::timeout(CHECK_TIMEOUT, info_at(&http, &url, role)).await;
                let info = info.unwrap_or_else(|_| Err("no answer in time".into()));
                (i, url, info)
            });
        }
    }
    let mut answered: Vec<Vec<(String, Answer)>> = Vec::new();
    answered.resize_with(found.len(), Vec::new);
    while let Some(checked) = checks.join_next().await {
        let (i, url, info) = checked?;
        match info {
            Ok(info) if found[i].named_by(info.nostr()) => answered[i].push((url, info)),
            Ok(_) => tracing::warn!(%url, "skipped: not the service that announced it"),
            Err(e) => tracing::warn!(%url, "skipped: {e}"),
        }
    }
    for (service, at) in found.iter().zip(&mut answered) {
        let announced = &service.announcement.urls;
        at.sort_by_key(|(url, _)| announced.iter().position(|u| u == url));
    }
    Ok(answered)
}

/// What the swap providers announced on `relays` for `network` say of
/// themselves, to count the ways in and out of hubs by: none if they could
/// not be looked for, which leaves the hubs listed without ways.
async fn providers(
    http: &Arc<Http>,
    route: &Route,
    relays: &[String],
    network: &str,
) -> Option<Vec<licash_api::swaps::Info>> {
    let found = licash_nostr::discover(relays, route, Role::Swaps, network).await;
    let found = found.inspect_err(|e| tracing::warn!("swap providers not found: {e}"));
    let found = found.ok()?;
    let answered = answers(http, route, &found, Role::Swaps).await;
    let answered = answered.inspect_err(|e| tracing::warn!("swap providers not asked: {e}"));
    let first = answered
        .ok()?
        .into_iter()
        .filter_map(|at| at.into_iter().next());
    Some(
        first
            .filter_map(|(_, answer)| match answer {
                Answer::Swaps(info) => Some(*info),
                _ => None,
            })
            .collect(),
    )
}

/// Print the services of `role` announced on `relays` for `network`, each
/// at the URLs whose info names the key that announced it: bridges open to
/// anyone only, those at hubs `trusted` first; hubs best first, each with
/// the ways in and out of it for `amount` that the swap providers announced
/// advertise.
async fn discover(
    http: Http,
    route: Route,
    (relays, network, role, trusted): (&[String], &str, Role, &[String]),
    amount: Msat,
    json: bool,
) -> anyhow::Result<()> {
    let found = licash_nostr::discover(relays, &route, role, network).await?;
    let http = Arc::new(http);
    let (answered, providers) = match role {
        Role::Hub => {
            let asking = providers(&http, &route, relays, network);
            let (answered, providers) = tokio::join!(answers(&http, &route, &found, role), asking);
            (answered?, providers)
        }
        _ => (answers(&http, &route, &found, role).await?, None),
    };
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    let mut services: Vec<_> = (found.iter().zip(answered))
        .filter(|(_, at)| !at.is_empty())
        .collect();
    let same = |a: &str, b: &str| a.trim_end_matches('/') == b.trim_end_matches('/');
    let at_trusted = |info: &licash_api::bridge::Info| trusted.iter().any(|t| same(t, &info.hub));
    services.retain(|(_, at)| !matches!(at.first(), Some((_, Answer::Bridge(info))) if !info.open));
    // Stable: in the order found otherwise.
    services.sort_by_key(|(_, at)| match at.first() {
        Some((_, Answer::Bridge(info))) => !at_trusted(info),
        _ => false,
    });
    let mut hubs_ways: Vec<Option<licash_wallet::HubWays>> = vec![None; services.len()];
    if let Some(providers) = &providers {
        let ways = |(_, at): &(_, Vec<(String, Answer)>)| match at.first() {
            Some((_, Answer::Hub(info))) => {
                Some(licash_wallet::hub_ways(&info.address, providers, amount))
            }
            _ => None,
        };
        hubs_ways = services.iter().map(ways).collect();
    }
    if role == Role::Hub {
        let hubs: Vec<_> = (services.iter().zip(&hubs_ways))
            .filter_map(|((_, at), ways)| match at.first() {
                Some((_, Answer::Hub(info))) => Some((&**info, ways.as_ref())),
                _ => None,
            })
            .collect();
        let order = licash_wallet::rank_hubs(&hubs, amount);
        let mut ranked: Vec<_> = services.into_iter().zip(hubs_ways).map(Some).collect();
        let (services_ranked, ways_ranked): (Vec<_>, Vec<_>) =
            order.into_iter().filter_map(|i| ranked[i].take()).unzip();
        services = services_ranked;
        hubs_ways = ways_ranked;
    }
    for ((service, at), ways) in services.into_iter().zip(hubs_ways) {
        let urls: Vec<&str> = at.iter().map(|(url, _)| url.as_str()).collect();
        let name = service.announcement.name.as_deref().unwrap_or_default();
        let (key, shown) = (&service.key, &service.announcement.name);
        match &at[0].1 {
            Answer::Hub(info) => {
                let mut line = format!(
                    "{}  {}  {name}",
                    urls.join(" "),
                    say::payment_fee(&info.fees)
                );
                if let Some(ways) = &ways {
                    line += &format!("\n  {}", say::ways(ways));
                }
                lines.push(line);
                rows.push(json!({
                    "key": key, "name": shown, "urls": urls, "fees": info.fees,
                    "locks": info.locks.is_some(), "ways": ways,
                }));
            }
            Answer::Swaps(info) => {
                let fee = info.fee;
                lines.push(format!(
                    "{}  {}  {}  {} hubs  {name}",
                    urls.join(" "),
                    say::fee(fee.base, fee.ppm),
                    say::between(info.min, info.max),
                    info.hubs.len()
                ));
                let hubs = info.hubs.iter().map(|hub| {
                    let mut row = json!({
                        "address": encode(&hub.address), "max": say::json_sat(hub.max),
                        "margin": info.margin_at(hub),
                    });
                    if let Some(takes) = hub.takes {
                        row["takes"] = say::json_sat(takes);
                    }
                    row
                });
                rows.push(json!({
                    "key": key, "name": shown, "urls": urls, "fee": fee,
                    "min": say::json_sat(info.min), "max": say::json_sat(info.max), "margin": info.margin, "hubs": hubs.collect::<Vec<_>>(),
                }));
            }
            Answer::Bridge(info) => {
                let trusted = at_trusted(info);
                let most = |m: Option<u64>| {
                    m.map_or("no limit".to_owned(), |m| say::sat(Msat::from_msat(m)))
                };
                let address = if info.lightning_address.is_some() {
                    "  address"
                } else {
                    ""
                };
                lines.push(format!(
                    "{}  at {}{}  holds {}  pays {}{address}  {name}",
                    urls.join(" "),
                    info.hub,
                    if trusted { " (trusted)" } else { "" },
                    most(info.max_balance),
                    most(info.max_payment),
                ));
                rows.push(json!({
                    "key": key, "name": shown, "urls": urls, "hub": info.hub, "trusted": trusted,
                    "max_balance": info.max_balance, "max_payment": info.max_payment,
                    "receive_fee": info.receive_fee, "lightning_address": info.lightning_address,
                }));
            }
        }
    }
    show(json, rows.into(), lines.join("\n"));
    Ok(())
}

/// How long a service announced has to answer.
const CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The most URLs announced asked at once: announcing is free, so relays
/// may hold thousands, each naming a few.
const CHECKS_AT_ONCE: usize = 32;

/// What a service announced says of itself.
enum Answer {
    Hub(Box<licash_api::Info>),
    Swaps(Box<licash_api::swaps::Info>),
    Bridge(Box<licash_api::bridge::Info>),
}

impl Answer {
    /// The key it announces itself under.
    fn nostr(&self) -> Option<&str> {
        match self {
            Self::Hub(info) => info.nostr.as_deref(),
            Self::Swaps(info) => info.nostr.as_deref(),
            Self::Bridge(info) => Some(&info.nostr),
        }
    }
}

/// What the service of `role` at `url` says of itself.
async fn info_at(http: &Http, url: &str, role: Role) -> Result<Answer, String> {
    let path = match role {
        Role::Hub => licash_api::INFO,
        Role::Swaps => licash_api::swaps::SWAPS_INFO,
        Role::Bridge => licash_api::bridge::INFO,
    };
    let at = format!("{}{path}", url.trim_end_matches('/'));
    let response = licash_wallet::Transport::request(http, &at, None).await?;
    if response.status != 200 {
        return Err(format!("status {}", response.status));
    }
    let body = &response.body;
    let answer = match role {
        Role::Hub => serde_json::from_slice(body).map(|info| Answer::Hub(Box::new(info))),
        Role::Swaps => serde_json::from_slice(body).map(|info| Answer::Swaps(Box::new(info))),
        Role::Bridge => serde_json::from_slice(body).map(|info| Answer::Bridge(Box::new(info))),
    };
    answer.map_err(|e| format!("not a service's info: {e}"))
}

fn is_onion(url: &str) -> bool {
    let host = url.split("://").nth(1).unwrap_or(url);
    let host = host.split(['/', ':']).next().unwrap_or(host);
    host.ends_with(".onion")
}

async fn init(
    path: &Path,
    network: ChainProfile,
    chain: Option<&str>,
    transport: Http,
    (recommended, route): (&[Recommended], Option<Route>),
    json: bool,
) -> anyhow::Result<()> {
    private_parent(path)?;
    let mut seed = [0; 32];
    OsRng.fill_bytes(&mut seed);
    let source = chain.map(payout::source).transpose()?;
    let wallet = Wallet::create(path, &seed, network, transport)?;
    // Its seed new, no coin of its is in an earlier block: looked for from
    // the chain's tip. Unknown, from the first block its hubs serve tweaks
    // of, as before.
    let from = match source {
        Some(source) => match born(&wallet, network, source).await {
            Ok(tip) => Some(tip),
            Err(e) => {
                eprintln!(
                    "warning: no chain tip ({}): the first `onchain scan` looks from the \
                     first block its hubs serve tweaks of",
                    licash_api::text::terminal(&format!("{e:#}"))
                );
                None
            }
        },
        None => None,
    };
    let address = encode(&wallet.address());
    let scans = from.map_or(String::new(), |tip| {
        format!("\nlooks for its coins on Bitcoin from block {tip}")
    });
    let mut hubs = Vec::new();
    let mut said = String::new();
    if let Some(route) = &route {
        for hub in recommended {
            let shown = licash_api::text::terminal(&hub.name);
            let outcome = trust_hub(&wallet, route, &hub.url).await;
            let row = match &outcome {
                Ok((info, witnessed)) => {
                    said.push_str(&format!("\nadded recommended hub {shown}: {}", hub.url));
                    if let Some(w) = say::witnessed(witnessed) {
                        said.push_str(&format!("\n  {w}"));
                    }
                    json!({
                        "url": hub.url, "name": hub.name, "added": true, "error": null,
                        "fees": info.fees, "keysets_confirmed": witnessed.confirmed.len(),
                    })
                }
                Err(e) => {
                    let why = licash_api::text::terminal(&format!("{e:#}"));
                    said.push_str(&format!(
                        "\nrecommended hub {shown} not added: {why}\n  the wallet is created: \
                         `licash-wallet hub add {}` tries again",
                        hub.url
                    ));
                    json!({
                        "url": hub.url, "name": hub.name, "added": false, "error": format!("{e:#}"),
                    })
                }
            };
            hubs.push(row);
        }
    }
    show(
        json,
        json!({
            "wallet": path, "address": address, "network": network.name(), "from": from,
            "recommended_hubs": hubs,
        }),
        format!(
            "created {} for {network}\naddress {address}{scans}{said}\nBack up this file: the seed alone does not restore its notes.",
            path.display()
        ),
    );
    Ok(())
}

/// The tip of `source`, which `wallet`, new, of `network`, watches for its
/// coins from: refused, nothing kept, for a chain of another network, whose
/// tip would hide every block of its own.
async fn born(
    wallet: &Wallet<Http>,
    network: ChainProfile,
    source: licash_chain_client::Source,
) -> anyhow::Result<u32> {
    let profile = source.profile().await?;
    if profile.name() != network.name() {
        bail!("a chain of {}, not {}", profile.name(), network.name());
    }
    let tip = source.tip().await?.height;
    wallet.watch_silent(None, tip)?;
    Ok(tip)
}

async fn resume(wallet: &Wallet<Http>, json: bool) -> anyhow::Result<()> {
    let resumed = wallet.resume().await?;
    let bearers = wallet.resume_bearers().await?;
    let refreshed = refresh(wallet).await;
    let mut lines = Vec::new();
    for paid in &resumed.paid {
        let id = &paid.id;
        lines.push(format!(
            "done {id}: `licash-wallet payment show {id}` prints its payment"
        ));
    }
    lines.extend(resumed.locks.iter().map(lock_line));
    lines.extend(resumed.invoices.iter().map(invoice_line));
    lines.extend(resumed.swaps.iter().map(swap_line));
    lines.extend(resumed.deposits.iter().map(deposit_line));
    for (id, reason) in &resumed.abandoned {
        lines.push(format!("abandoned {id}: {reason}"));
    }
    for (id, reason) in &resumed.pending {
        lines.push(format!("pending {id}: {reason}"));
    }
    lines.extend(bearers.moved.iter().map(bearer::resumed_line));
    for (id, reason) in &bearers.failed {
        lines.push(format!("pending bearer note {id}: {reason}"));
    }
    let paid = resumed
        .paid
        .iter()
        .map(|p| json!({ "id": p.id, "payment": p.payment }));
    let abandoned = resumed
        .abandoned
        .iter()
        .map(|(id, r)| json!({ "id": id, "reason": r }));
    let pending = resumed
        .pending
        .iter()
        .map(|(id, r)| json!({ "id": id, "reason": r }));
    show(
        json,
        json!({
            "paid": paid.collect::<Vec<_>>(),
            "locks": resumed.locks.iter().map(lock_json).collect::<Vec<_>>(),
            "invoices": resumed.invoices.iter().map(invoice_json).collect::<Vec<_>>(),
            "swaps": resumed.swaps.iter().map(swap_json).collect::<Vec<_>>(),
            "deposits": resumed.deposits.iter().map(deposit_json).collect::<Vec<_>>(),
            "abandoned": abandoned.collect::<Vec<_>>(),
            "pending": pending.collect::<Vec<_>>(),
            "bearers": bearers.moved.iter().map(bearer::resumed_json).collect::<Vec<_>>(),
            "bearers_pending": bearers.failed.iter()
                .map(|(id, r)| json!({ "id": id, "reason": r })).collect::<Vec<_>>(),
            "refreshed": refreshed,
        }),
        lines.join("\n"),
    );
    let waiting = (resumed.pending.into_iter()).chain(bearers.failed).next();
    match waiting {
        Some((id, reason)) => Err(Error::Pending { id, reason }.into()),
        None => Ok(()),
    }
}

/// Pay the payee of payment code `text` `amount`, or what the code asks
/// for, at a hub it names that the wallet trusts and holds enough at, else
/// once a swap brought it there, fees of `max_fee` at most: sent to its
/// mailbox on the relays that hub names, if it has one, else written to
/// `out` or stdout to hand over. A swap is only made with a `max_fee`.
async fn pay(
    wallet: &Wallet<Http>,
    route: &Route,
    text: &str,
    amount: Option<Msat>,
    how: Paying<'_>,
) -> anyhow::Result<()> {
    let Paying {
        max_fee,
        out,
        json,
        details,
        note,
        ask,
    } = how;
    let code: PaymentCode = text.parse()?;
    let progress = !json && std::io::stderr().is_terminal();
    if progress {
        eprintln!("Preparing payment…");
    }
    // Its steps timed in spans, told as each closes (`RUST_LOG=licash_wallet=info`).
    let plan = licash_nostr::wallet::plan(wallet, &code, amount, route)
        .instrument(tracing::info_span!("plan"))
        .await?;
    let fees = plan.fees();
    let what = if let Some(swap) = &plan.swap {
        let (provider, quote) = (&swap.provider, &swap.provider.quote);
        let technical = format!(
            "paying {} at {} swaps {} from {} through {} first",
            plan.amount, plan.hub, quote.amount, swap.from, provider.url
        );
        let swapping = if json || details {
            technical
        } else {
            format!("A swap is needed to send {}", say::sat(plan.amount))
        };
        let swapping = if plan.trusted {
            swapping
        } else {
            format!("{swapping}; {} is not a hub you added: what the swap brings past the payment stays there", plan.hub)
        };
        if json || details || !plan.trusted {
            eprintln!("{}", licash_api::text::terminal(&swapping));
        }
        swapping
    } else {
        format!("Paying {} at {}", say::sat(plan.amount), plan.hub)
    };
    if let Some(memo) = &code.memo {
        eprintln!("memo        {}", licash_api::text::terminal(memo));
    }
    if let Some(reference) = &code.reference {
        eprintln!("reference   {}", licash_api::text::terminal(reference));
    }
    let limit = max_fee.unwrap_or(SwapLimits::usual(plan.amount).fee);
    let what = format!("{what}; fee up to {}", say::fee_of(fees, plan.amount));
    crate::pay::go_ahead(&what, fees, limit, ask, json)?;
    if progress {
        eprintln!("Sending {}…", say::sat(plan.amount));
    }
    let paid = licash_nostr::wallet::pay_planned(wallet, &code, &plan, note)
        .instrument(tracing::info_span!("send"))
        .await?;
    let (id, hub, amount, kept) = (&paid.paid.id, &paid.hub, paid.amount, paid.paid.kept);
    if json || details {
        eprintln!("payment {id}");
    }
    let fee = format!(
        "{}{}",
        if fees.is_zero() { "" } else { "up to " },
        say::fee_of(fees, amount)
    );
    let hub_line = match details {
        true => format!("\nhub              {hub}"),
        false => String::new(),
    };
    let mailbox = code.licash.as_ref().is_some_and(|c| c.mailbox.is_some());
    let with_code = |mut paid: serde_json::Value| {
        paid["memo"] = json!(code.memo);
        paid["reference"] = json!(code.reference);
        paid
    };
    // Not kept at its hub: to the payee's mailbox at once, the payer waiting.
    let mailed = match mailbox && !kept {
        true => Some(
            deliver_now(wallet, route, id)
                .instrument(tracing::info_span!("deliver"))
                .await,
        ),
        false => None,
    };
    match (&mailed, kept) {
        (Some(Ok(relays)), _) => show(
            json,
            with_code(json!({
                "id": id, "hub": hub, "amount": say::json_sat(amount), "kept": false,
                "relays": relays,
            })),
            format!(
                "sent to mailbox  {}\nfee              {fee}{hub_line}",
                say::sat(amount)
            ),
        ),
        (None, true) => {
            show(
                json,
                with_code(
                    json!({ "id": id, "hub": hub, "amount": say::json_sat(amount), "kept": true }),
                ),
                format!(
                    "kept at hub      {}\nfee              {fee}{hub_line}",
                    say::sat(amount)
                ),
            );
            if !json && mailbox {
                eprintln!(
                    "Kept at the hub, not yet collected: if the recipient has not collected it \
                     within an hour, `licash-wallet payment deliver` mails it to them."
                );
            } else if !json {
                // The code names no mailbox: the hub's inbox is its only way.
                let default = licash_api::inbox::DEFAULT_KEPT_FOR;
                let kept_for = match wallet.hub_info(hub).await {
                    Ok(info) => info.keeping.map_or(default, |k| k.kept_for),
                    Err(_) => default,
                };
                eprintln!(
                    "Kept at the hub for the recipient to collect within {} days: \
                     `licash-wallet payment show {id}` writes it out to hand over.",
                    kept_for / (24 * 60 * 60)
                );
            }
        }
        (mailed, _) => {
            if let Some(Err(reason)) = mailed {
                eprintln!(
                    "warning: not sent to the payee's mailbox ({}): hand it over, or \
                     `licash-wallet payment deliver` mails it again later",
                    licash_api::text::terminal(reason)
                );
            }
            write_payment(&paid.paid.payment, out)?;
            if !json {
                eprintln!(
                    "payment ready  {}\nfee            {fee}\nHand the payment to the recipient.",
                    say::sat(amount)
                );
            }
        }
    }
    // Refresh what its hub knows, but leave older receipts to delivery runs:
    // a relay timeout must not hold up a new payment kept at its hub.
    let _ = refresh(wallet)
        .instrument(tracing::info_span!("refresh"))
        .await;
    Ok(())
}

/// The payments `collected` took, warned of what it did not look through
/// or take.
fn collection_warnings(collected: &licash_nostr::wallet::Collected, mut warn: impl FnMut(String)) {
    for (index, reason) in &collected.codes.failed {
        warn(format!(
            "extra code {index} not collected ({}): again next time",
            licash_api::text::terminal(reason)
        ));
    }
    for (id, reason) in &collected.skipped {
        warn(format!(
            "{id} in the mailbox {}",
            licash_api::text::terminal(reason)
        ));
    }
    for relay in &collected.full {
        warn(format!(
            "mailbox relay {} holds more mail than a look reads through: newer mail, junk perhaps, may hide an older payment to you there",
            licash_api::text::terminal(relay)
        ));
    }
    for (at, reason) in &collected.failed {
        let at = match at.as_str() {
            licash_nostr::wallet::MAILBOX => "the mailbox".to_owned(),
            hub => format!("the payments kept at {hub}"),
        };
        warn(format!(
            "{at} not looked through ({}): looked through again next time",
            licash_api::text::terminal(reason)
        ));
    }
}

fn collected_said(collected: licash_nostr::wallet::Collected) -> Vec<licash_wallet::Received> {
    collection_warnings(&collected, |warning| eprintln!("warning: {warning}"));
    collected.received
}

/// Mail the payments due to their payees' mailboxes, now and as `watch`
/// does: those mailed, those not, and how many are still on their way.
async fn deliver(wallet: &Wallet<Http>, route: &Route, json: bool) -> anyhow::Result<()> {
    let delivered = licash_nostr::wallet::deliver(wallet, || Ok(route.clone())).await?;
    let on_their_way = wallet.delivering()?;
    let mut lines: Vec<String> = delivered
        .mailed
        .iter()
        .map(|(id, relays)| format!("mailed {id} to {relays} relays"))
        .collect();
    for (id, why) in &delivered.failed {
        lines.push(format!("not mailed {id}: {why}, mailed again later"));
    }
    lines.push(match (lines.is_empty(), on_their_way) {
        (true, 0) => "nothing to deliver".into(),
        (_, 0) => "nothing more on its way".into(),
        (_, n) => format!("{n} on their way: kept at their hubs, or to mail later"),
    });
    let mailed = delivered
        .mailed
        .iter()
        .map(|(id, r)| json!({ "id": id, "relays": r }));
    let failed = delivered
        .failed
        .iter()
        .map(|(id, r)| json!({ "id": id, "reason": r }));
    show(
        json,
        json!({
            "mailed": mailed.collect::<Vec<_>>(),
            "failed": failed.collect::<Vec<_>>(),
            "delivering": on_their_way,
        }),
        lines.join("\n"),
    );
    Ok(())
}

/// Receive and deliver every `every` seconds, until stopped: the payments
/// the wallet's hubs keep for it and those in its mailbox taken, its
/// relays kept connected between looks, the payments due mailed, and the
/// backups at hubs written and audited when due.
async fn watch(
    wallet: &Wallet<Http>,
    route: &Route,
    background: &background::Collection,
    every: u64,
    json: bool,
) -> anyhow::Result<()> {
    let mut kept = None;
    loop {
        let collected = {
            let _turn = background.wait_for_turn().await;
            licash_nostr::wallet::collect_kept(wallet, route, &mut kept).await
        };
        let received = match collected {
            Ok(collected) => {
                for (row, line) in at_codes(wallet, &collected.codes) {
                    show(json, json!({ "received_at_code": row }), line);
                }
                collected_said(collected)
            }
            Err(e) => {
                eprintln!(
                    "warning: nothing received ({})",
                    licash_api::text::terminal(&format!("{e:#}"))
                );
                Vec::new()
            }
        };
        let refreshing = async {
            if !received.is_empty() {
                refresh(wallet).await;
            }
        };
        let (_, mailed, _) = tokio::join!(
            refreshing,
            deliver_due(wallet, route),
            bridge::top_up_due(wallet, json)
        );
        for r in &received {
            show(
                json,
                json!({
                    "received": { "id": r.id, "hub": r.hub, "amount": say::json_sat(r.amount) },
                }),
                format!("received {} at {}", say::sat(r.amount), r.hub),
            );
        }
        for (id, relays) in &mailed {
            show(
                json,
                json!({ "mailed": { "id": id, "relays": relays } }),
                format!("mailed {id} to its payee"),
            );
        }
        backup::cycle(wallet, background, json).await;
        tokio::time::sleep(std::time::Duration::from_secs(every.max(1))).await;
    }
}

/// Mail the payment just made: to how many relays it went, or why not.
async fn deliver_now(wallet: &Wallet<Http>, route: &Route, id: &str) -> Result<usize, String> {
    licash_nostr::wallet::deliver_now(wallet, route, id)
        .await
        .map_err(|e| format!("{e:#}"))
}

/// Mail the payments due to their payees' mailboxes, if any is on its way
/// there: those mailed, and those not, warned of and mailed again later.
async fn deliver_due(wallet: &Wallet<Http>, route: &Route) -> Vec<(String, usize)> {
    match wallet.delivering() {
        Ok(0) => return Vec::new(),
        Ok(_) => {}
        Err(e) => {
            eprintln!(
                "warning: payments due not mailed ({})",
                licash_api::text::terminal(&e.to_string())
            );
            return Vec::new();
        }
    }
    match licash_nostr::wallet::deliver(wallet, || Ok(route.clone())).await {
        Ok(delivered) => {
            for (id, why) in &delivered.failed {
                not_mailed(id, why);
            }
            delivered.mailed
        }
        Err(e) => {
            eprintln!(
                "warning: payments due not mailed ({})",
                licash_api::text::terminal(&format!("{e:#}"))
            );
            Vec::new()
        }
    }
}

fn not_mailed(id: &str, why: &str) {
    eprintln!(
        "warning: payment {id} not mailed to its payee ({}): mailed again later",
        licash_api::text::terminal(why)
    );
}

/// Receive the payments the wallet's hubs keep for it, and those in its
/// mailbox, on the relays its hubs name: each once, of hubs it trusts
/// only. Then mail the payments due to their payees.
async fn mailbox(
    wallet: &Wallet<Http>,
    route: &Route,
    background: &background::Collection,
    json: bool,
) -> anyhow::Result<()> {
    let collected = {
        let _turn = background.wait_for_turn().await;
        licash_nostr::wallet::collect(wallet, route).await?
    };
    let (code_rows, code_lines): (Vec<_>, Vec<_>) =
        at_codes(wallet, &collected.codes).into_iter().unzip();
    let swept: Vec<String> = (collected.codes.swept.iter())
        .map(|(_, paid)| paid.id.clone())
        .collect();
    let received = collected_said(collected);
    let refreshing = async {
        match received.is_empty() {
            true => Some(0),
            false => refresh(wallet).await,
        }
    };
    let (refreshed, _) = tokio::join!(refreshing, deliver_due(wallet, route));
    let notes = wallet.payment_notes()?;
    let rows: Vec<_> = received
        .iter()
        .map(|r| {
            let (note, from) = note_json(notes.get(&r.id));
            json!({
                "id": r.id, "hub": r.hub, "amount": say::json_sat(r.amount), "note": note,
                "from": from,
            })
        })
        .collect();
    let mut lines: Vec<String> = received
        .iter()
        .map(|r| {
            let said = note_said(notes.get(&r.id));
            match swept.contains(&r.id) {
                true => format!(
                    "moved {} in from extra codes at {}",
                    say::sat(r.amount),
                    r.hub
                ),
                false => format!("received {} at {}{said}", say::sat(r.amount), r.hub),
            }
        })
        .collect();
    lines.extend(code_lines);
    if lines.is_empty() {
        lines.push("nothing new".into());
    }
    show(
        json,
        json!({ "received": rows, "at_codes": code_rows, "refreshed": refreshed }),
        lines.join("\n"),
    );
    Ok(())
}

/// The payments the wallet's extra codes took in `codes`, as JSON and as
/// lines, their notes said: their wallets' own notes.
fn at_codes(
    wallet: &Wallet<Http>,
    codes: &licash_wallet::CodesCollected,
) -> Vec<(serde_json::Value, String)> {
    if codes.received.is_empty() {
        return Vec::new();
    }
    let activity = wallet.code_activity().unwrap_or_default();
    codes
        .received
        .iter()
        .map(|(index, r)| {
            let at = activity.iter().find(|a| a.code.index == *index);
            let note = at.and_then(|a| a.notes.get(&r.id));
            let label = at.map(|a| a.code.label.as_str()).unwrap_or_default();
            let (text, from) = note_json(note);
            let row = json!({
                "code": index, "label": label, "id": r.id, "hub": r.hub,
                "amount": say::json_sat(r.amount), "note": text, "from": from,
            });
            let line = format!(
                "received {} at extra code {index} ({}){}",
                say::sat(r.amount),
                licash_api::text::terminal(label),
                note_said(note)
            );
            (row, line)
        })
        .collect()
}

/// How [`pay()`] pays: its fees at most, where to write a payment not
/// mailed, how it says so, and the note for its payee.
struct Paying<'a> {
    max_fee: Option<Msat>,
    out: Option<&'a Path>,
    json: bool,
    details: bool,
    note: &'a PaymentNote,
    ask: bool,
}

/// A payment's note, as JSON: its text and the payer's code, if any.
fn note_json(note: Option<&PaymentNote>) -> (Option<&str>, Option<String>) {
    let text = note.and_then(|n| n.text.as_deref());
    let from = note.and_then(|n| n.from.as_ref()).map(|c| c.to_string());
    (text, from)
}

/// A payment's note, as a line ends with it: its text quoted, and the
/// payer's code.
fn note_said(note: Option<&PaymentNote>) -> String {
    let Some(note) = note else {
        return String::new();
    };
    let text = (note.text.as_deref()).map(|t| format!("  \"{}\"", licash_api::text::terminal(t)));
    let from = (note.from.as_ref()).map(|c| format!("  from {c}"));
    text.unwrap_or_default() + &from.unwrap_or_default()
}

/// How to reach Nostr relays: through the wallet's own Tor client, else
/// `proxy`, else directly.
fn route(tor: Option<licash_tor::Tor>, proxy: Option<&str>) -> anyhow::Result<Route> {
    Ok(match (tor, proxy) {
        (Some(tor), _) => Route::Tor(tor),
        (None, Some(proxy)) => Route::socks(proxy)?,
        (None, None) => Route::Direct,
    })
}

/// Refresh what can be: a failure leaves notes their hub knows as they are
/// until the next try.
async fn refresh(wallet: &Wallet<Http>) -> Option<usize> {
    match wallet.refresh().await {
        Ok(refreshed) => Some(refreshed),
        Err(e) => {
            eprintln!(
                "warning: some notes stay known to their hub for now ({}); resume refreshes them",
                licash_api::text::terminal(&e.to_string())
            );
            None
        }
    }
}

/// The hub holding the most.
fn richest(wallet: &Wallet<Http>) -> anyhow::Result<String> {
    let balance = wallet.balance()?;
    let richest = balance.into_iter().max_by_key(|b| b.available);
    Ok(richest
        .context("no hub: `licash-wallet hub add URL` trusts one")?
        .hub)
}

/// The hub holding the most, other than `other`.
fn richest_but(wallet: &Wallet<Http>, other: &str) -> anyhow::Result<String> {
    let other = other.trim_end_matches('/');
    let balance = wallet.balance()?;
    let richest = balance
        .into_iter()
        .filter(|b| b.hub != other)
        .max_by_key(|b| b.available);
    Ok(richest
        .context("no other hub to pay at: `licash-wallet hub add URL` trusts one")?
        .hub)
}

/// The provider to swap `amount` from hub `from` to hub `to` through, and
/// its fee: of those [`swap_providers`] finds on `relays` (else on those
/// the wallet's hubs name), in the order the market ranks them, the first
/// within `limits`, else the first ranked beyond them (for the owner to be
/// asked about).
async fn find_provider(
    wallet: &Wallet<Http>,
    relays: Vec<String>,
    route: &Route,
    (from, to): (&str, &str),
    amount: Msat,
    limits: SwapLimits,
) -> anyhow::Result<(String, Msat)> {
    let relays = match relays {
        relays if !relays.is_empty() => relays,
        _ => licash_nostr::wallet::hub_relays(wallet)?,
    };
    if relays.is_empty() {
        bail!("no relay to find a provider on: name one with --relay, or a provider");
    }
    // Asked at any fee, so that one over the limit can be asked about.
    let any = SwapLimits {
        fee: Msat::MAX,
        ..limits
    };
    let found = swap_providers(wallet, &relays, route, (from, to), amount, any).await?;
    // Of those swapping that much exactly, not their least if more: the
    // first within the limit, else the first beyond it.
    let (within, over): (Vec<_>, Vec<_>) = (found.into_iter())
        .filter(|p| p.quote.amount == amount)
        .partition(|p| p.quote.fee <= limits.fee);
    let found = (within.into_iter().next())
        .or_else(|| over.into_iter().next())
        .with_context(|| format!("no provider announced swaps {amount} from {from} to {to}"))?;
    let fee = found.quote.fee;
    tracing::info!(provider = %found.url, %fee, "provider found");
    Ok((found.url, fee))
}

/// The only hub trusted.
fn only_hub(wallet: &Wallet<Http>) -> anyhow::Result<String> {
    let hubs = wallet.hubs()?;
    match &hubs[..] {
        [(url, _)] => Ok(url.clone()),
        [] => bail!("no hub: `licash-wallet hub add URL` trusts one"),
        _ => bail!("several hubs trusted: name one with --hub"),
    }
}

async fn tx_lock(wallet: &Wallet<Http>, command: TxLockCommand, json: bool) -> anyhow::Result<()> {
    match command {
        TxLockCommand::New {
            tx,
            payees,
            hub,
            start,
            expiry,
            depth,
            out,
        } => {
            let tx = hex::decode(tx.trim()).context("a transaction is hex")?;
            let payees = (payees.iter())
                .map(|p| {
                    let (address, amount) = p.split_once('=').context("ADDRESS=AMOUNT")?;
                    let amount: Msat = amount.parse().map_err(|e: String| anyhow::anyhow!(e))?;
                    Ok((decode(address)?, amount))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            let hub = match hub {
                Some(hub) => hub,
                None => richest(wallet)?,
            };
            let terms = licash_wallet::TxLockTerms {
                start,
                expiry,
                depth,
            };
            let (lock, handovers) = wallet.lock_tx(&hub, &payees, &tx, terms).await?;
            let handovers: Vec<String> = handovers
                .iter()
                .map(|h| hex::encode(h.to_bytes()))
                .collect();
            if let Some(dir) = &out {
                std::fs::create_dir_all(dir)?;
                for (i, h) in handovers.iter().enumerate() {
                    std::fs::write(dir.join(format!("handover-{i}.hex")), h)?;
                }
            }
            let shown = out.is_none().then_some(&handovers);
            show(
                json,
                json!({ "lock": lock_json(&lock), "handovers": shown }),
                match shown {
                    Some(hs) => format!("{}\n{}", lock_line(&lock), hs.join("\n")),
                    None => lock_line(&lock),
                },
            );
        }
        TxLockCommand::Accept {
            handover,
            txid,
            amount,
            depth,
            expiry,
        } => {
            let hex = match handover.strip_prefix('@') {
                Some(file) => read_file(Path::new(file)).context("the handover file")?,
                None => handover,
            };
            let blob = hex::decode(hex.trim()).context("a handover is hex")?;
            let expected = licash_wallet::TxExpected {
                txid: bytes(&txid)?,
                amount,
                min_depth: depth,
                latest_expiry: expiry,
            };
            let owed = wallet.accept_tx_lock(&blob, &expected).await?;
            show(json, owed_json(&owed), owed_line(&owed));
        }
        TxLockCommand::Show => {
            let made: Vec<_> = wallet.locks()?.into_iter().filter(|l| l.tx).collect();
            let owed = wallet.owed_tx_locks()?;
            let mut lines: Vec<String> = made.iter().map(lock_line).collect();
            lines.extend(owed.iter().map(owed_line));
            show(
                json,
                json!({
                    "made": made.iter().map(lock_json).collect::<Vec<_>>(),
                    "owed": owed.iter().map(owed_json).collect::<Vec<_>>(),
                }),
                lines.join("\n"),
            );
        }
        TxLockCommand::Decide { id } => {
            match wallet.owed_tx_locks()?.iter().any(|o| o.id == id) {
                true => {
                    let owed = wallet.follow_owed_tx_lock(&id).await?;
                    show(json, owed_json(&owed), owed_line(&owed));
                }
                false => {
                    let lock = wallet.follow_lock(&id).await?;
                    show(json, lock_json(&lock), lock_line(&lock));
                }
            };
        }
    }
    Ok(())
}

fn owed_state(owed: &licash_wallet::TxOwed) -> &'static str {
    match owed.settled {
        None => "owed",
        Some(licash_api::Settled::Pay) => "paid",
        Some(licash_api::Settled::Refund) => "refunded",
    }
}

fn owed_json(owed: &licash_wallet::TxOwed) -> serde_json::Value {
    json!({
        "id": owed.id, "hub": owed.hub, "txid": hex::encode(owed.txid),
        "amount": say::json_sat(owed.amount), "start": owed.start, "expiry": owed.expiry,
        "depth": owed.depth, "state": owed_state(owed), "created_at": owed.created_at,
    })
}

fn owed_line(owed: &licash_wallet::TxOwed) -> String {
    format!(
        "{}  tx lock {}  {}  until block {}  via {}  {}",
        say::when(owed.created_at),
        owed_state(owed),
        say::sat(owed.amount),
        owed.expiry,
        owed.hub,
        owed.id
    )
}

fn lock_state(state: &LockState) -> String {
    match state {
        LockState::Requested => "requested".into(),
        LockState::Locked => "locked".into(),
        LockState::Paid(_) => "paid".into(),
        LockState::Refunded => "refunded".into(),
        LockState::Abandoned(reason) => format!("abandoned ({reason})"),
        _ => "unknown".into(),
    }
}

fn lock_json(lock: &Lock) -> serde_json::Value {
    let preimage = match &lock.state {
        LockState::Paid(preimage) => Some(hex::encode(preimage)),
        _ => None,
    };
    json!({
        "id": lock.id, "hub": lock.hub, "payee": encode(&lock.payee),
        "amount": say::json_sat(lock.amount), "fee": say::json_sat(lock.fee), "hash": hex::encode(lock.hash), "expiry": lock.expiry,
        "state": lock_state(&lock.state), "preimage": preimage,
        "via": lock.via.as_ref().map(|v| json!({"provider": v.provider, "invoice": v.invoice})),
        "failure": lock.failure, "created_at": lock.created_at,
    })
}

fn lock_line(lock: &Lock) -> String {
    let state = match &lock.failure {
        Some(failure) => format!("{} ({failure})", lock_state(&lock.state)),
        None => lock_state(&lock.state),
    };
    format!(
        "{}  lock {}  {}  until block {}  via {}  {}",
        say::when(lock.created_at),
        state,
        say::plus(lock.amount, lock.fee),
        lock.expiry,
        lock.hub,
        lock.id
    )
}

fn invoice_state(state: &InvoiceState) -> String {
    match state {
        InvoiceState::Open => "open".into(),
        InvoiceState::Received => "received".into(),
        InvoiceState::Canceled(reason) => format!("canceled ({reason})"),
        _ => "unknown".into(),
    }
}

fn invoice_json(invoice: &Invoice) -> serde_json::Value {
    json!({
        "hash": invoice.hash, "hub": invoice.hub, "amount": say::json_sat(invoice.amount),
        "request": invoice.request, "state": invoice_state(&invoice.state),
        "created_at": invoice.created_at, "memo": invoice.memo,
    })
}

fn invoice_line(invoice: &Invoice) -> String {
    format!(
        "{}  invoice {}  {}  via {}  {}{}",
        say::when(invoice.created_at),
        invoice_state(&invoice.state),
        say::sat(invoice.amount),
        invoice.hub,
        invoice.hash,
        invoice
            .memo
            .as_ref()
            .map_or_else(String::new, |memo| format!("  \"{memo}\"")),
    )
}

fn deposit_state(state: &DepositState) -> String {
    match state {
        DepositState::Open => "open".into(),
        DepositState::Received => "received".into(),
        DepositState::Canceled(reason) => format!("canceled ({reason})"),
        DepositState::Refunded(txid) => format!("refunded ({txid})"),
        _ => "unknown".into(),
    }
}

fn deposit_json(deposit: &Deposit) -> serde_json::Value {
    let terms = deposit.terms.as_ref().map(|t| {
        json!({
            "address": t.address, "pays": t.pays, "fund_by": t.fund_by, "timeout": t.timeout,
            "uri": bip21(&t.address, t.pays),
        })
    });
    let funding = deposit
        .funding
        .map(|(outpoint, height)| json!({ "outpoint": outpoint.to_string(), "height": height }));
    json!({
        "hash": deposit.hash, "hub": deposit.hub, "amount": deposit.amount, "terms": terms,
        "funding": funding, "state": deposit_state(&deposit.state),
        "created_at": deposit.created_at, "provider": deposit.provider,
    })
}

fn deposit_line(deposit: &Deposit) -> String {
    let terms = match &deposit.terms {
        Some(t) => format!(
            "  pay {} to {} by block {}",
            say::plus(deposit.amount, t.pays.saturating_sub(deposit.amount)),
            t.address,
            t.fund_by
        ),
        None => String::new(),
    };
    let via = (deposit.provider.as_ref()).map_or_else(String::new, |p| format!(" via {p}"));
    format!(
        "{}  deposit {}  {}  at {}{via}  {}{terms}",
        say::when(deposit.created_at),
        deposit_state(&deposit.state),
        say::sat(deposit.amount),
        deposit.hub,
        deposit.hash
    )
}

/// A BIP21 URI paying `sat` to `address`.
fn bip21(address: &str, sat: u64) -> String {
    let btc = bitcoin::Amount::from_sat(sat).to_string_in(bitcoin::Denomination::Bitcoin);
    format!("bitcoin:{address}?amount={btc}")
}

/// Refund deposit `hash` to `to` from what `chain` shows paid to it, once
/// its timeout passed: the refund's id, broadcast.
async fn refund(
    wallet: &Wallet<Http>,
    hash: &str,
    to: &str,
    chain: &str,
    fee_rate: Option<u64>,
) -> anyhow::Result<bitcoin::Txid> {
    let network = licash_chain_client::network(wallet.network());
    let to = to
        .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
        .context("--to")?
        .require_network(network)
        .with_context(|| format!("--to: not an address on {}", wallet.network()))?;
    let source: licash_chain_client::Source = chain.parse().context("--chain")?;
    let deposit = wallet.deposit_of(hash)?;
    if deposit.state == DepositState::Received {
        bail!("its notes were received: the coins are its hub's");
    }
    let terms = deposit
        .terms
        .as_ref()
        .context("its hub named no address: nothing was paid to it")?;
    let address = terms
        .address
        .parse::<bitcoin::Address<_>>()?
        .assume_checked();
    let tip = source.tip().await?.height;
    // A deposit that returns a contract's reserve is refundable a wait after
    // its payment, which its hub may never have seen: the network judges it.
    if let Some(due) = deposit.refund_height() {
        if tip < due {
            bail!("refundable after block {due}, the tip is {tip}");
        }
    }
    let found = source.unspent(&address).await?;
    let earlier = wallet.deposit_refund(hash)?;
    let earlier_coin = (earlier.as_ref())
        .and_then(|tx| tx.input.first())
        .map(|input| input.previous_output);
    // The refund made before takes the coin found: made again in its place.
    let again = match (earlier_coin, found.first()) {
        (Some(coin), Some(paid)) if paid.outpoint == coin => Some(paid.value),
        _ => None,
    };
    let rate = onchain::rate(&source, fee_rate).await?;
    if let (Some(value), Some(earlier)) = (again, &earlier) {
        let paid = earlier.output.first().map(|o| &o.script_pubkey);
        if paid != Some(&to.script_pubkey()) {
            eprintln!("--to is not used: the refund keeps paying where its first one paid");
        }
        let tx = wallet.speed_up_refund(hash, value, rate)?;
        return source.broadcast(&tx).await;
    }
    let Some(paid) = found.first() else {
        let hidden = match earlier_coin {
            Some(_) => {
                "; or the refund made before spends it in the source's mempool, which an \
                 Esplora does not list: refund again through Bitcoin Core"
            }
            None => "",
        };
        bail!("nothing unspent pays {address}: claimed or refunded already, or never paid{hidden}");
    };
    if found.len() > 1 {
        tracing::warn!(
            count = found.len(),
            "several payments to the deposit: refunding the oldest, again for the others"
        );
    }
    let tx = wallet.refund_deposit(hash, paid.outpoint, paid.value, to.script_pubkey(), rate)?;
    source.broadcast(&tx).await
}

fn swap_state(state: &SwapState) -> String {
    match state {
        SwapState::Open => "open".into(),
        SwapState::Done => "done".into(),
        SwapState::Failed(reason) => format!("failed ({reason})"),
        _ => "unknown".into(),
    }
}

fn swap_json(swap: &Swap) -> serde_json::Value {
    json!({
        "hash": swap.hash, "provider": swap.provider, "from": swap.from, "to": swap.to,
        "amount": say::json_sat(swap.amount), "fee": say::json_sat(swap.fee), "lock": swap.lock, "theirs": swap.theirs,
        "state": swap_state(&swap.state), "created_at": swap.created_at,
    })
}

fn swap_line(swap: &Swap) -> String {
    format!(
        "{}  swap {}  {}  {} → {}  {}",
        say::when(swap.created_at),
        swap_state(&swap.state),
        say::plus(swap.amount, swap.fee),
        swap.from,
        swap.to,
        swap.hash
    )
}

/// 32 bytes, in hex.
fn bytes(hex: &str) -> anyhow::Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(hex.trim(), &mut bytes).context("not 32 bytes in hex")?;
    Ok(bytes)
}

fn state(state: &State) -> String {
    match state {
        State::Offered => "offered".into(),
        State::Signed => "signed".into(),
        State::Done => "done".into(),
        State::Abandoned(reason) => format!("abandoned ({reason})"),
        _ => "unknown".into(),
    }
}

fn show(json: bool, value: serde_json::Value, text: String) {
    if json {
        println!("{value}");
    } else if !text.is_empty() {
        println!("{}", licash_api::text::terminal(&text));
    }
}

/// Draw `text` as a QR code above it, if `wanted` and stdout is a terminal:
/// scripts reading stdout get the text alone, as without `--qr`.
fn show_qr(wanted: bool, text: &str) {
    if !wanted || !std::io::stdout().is_terminal() {
        return;
    }
    match qr::draw(text) {
        Ok(drawing) => print!("{drawing}"),
        Err(e) => eprintln!("warning: {e}"),
    }
}

fn write_payment(payment: &Payment, out: Option<&Path>) -> anyhow::Result<()> {
    let text = serde_json::to_string(payment)?;
    match out {
        Some(out) => std::fs::write(out, text + "\n")
            .with_context(|| format!("writing {}", out.display()))?,
        None => writeln!(std::io::stdout(), "{text}")?,
    }
    Ok(())
}

/// The most text an import reads from a file or stdin, before its trailing
/// line ending: no format of it has a limit of its own, and the largest a
/// wallet holds is far under this.
const MAX_INPUT_BYTES: u64 = 128 * 1024 * 1024;

/// All of `source` as text, refused (not cut short) if more than `limit`
/// bytes long, one trailing line ending (`\n` or `\r\n`) apart. It reads no
/// more than `limit` and that ending, and one byte over to know.
fn read_limited(source: impl Read, limit: u64) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    source.take(limit + 3).read_to_end(&mut bytes)?;
    let ending = if bytes.ends_with(b"\r\n") {
        2
    } else {
        usize::from(bytes.ends_with(b"\n"))
    };
    if bytes.len() - ending > limit as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("more than {limit} bytes"),
        ));
    }
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// The text of the file at `path`, at most [`MAX_INPUT_BYTES`] long.
fn read_file(path: &Path) -> std::io::Result<String> {
    read_limited(std::fs::File::open(path)?, MAX_INPUT_BYTES)
}

fn read(path: &Path) -> anyhow::Result<String> {
    if path == Path::new("-") {
        Ok(read_limited(std::io::stdin(), MAX_INPUT_BYTES)?)
    } else {
        read_file(path).with_context(|| format!("reading {}", path.display()))
    }
}

fn encode(address: &Address) -> String {
    hex::encode(address.to_bytes())
}

fn decode(address: &str) -> anyhow::Result<Address> {
    let bytes = hex::decode(address.trim()).context("an address is hex")?;
    Address::from_bytes(&bytes).context("not an address")
}

fn default_path() -> anyhow::Result<PathBuf> {
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".local/share")))
        .context("no wallet file: give --wallet")?;
    Ok(data.join("licash").join("wallet.sqlite"))
}

#[cfg(test)]
mod recommended_hubs_tests {
    use super::*;

    const TEXT: &str = r#"{
        "mutinynet": [{"url": "https://a.example", "name": " A "}],
        "regtest": [{"url": "http://127.0.0.1:1", "name": "b"}, {"url": "https://c.example", "name": "c"}]
    }"#;

    fn urls(text: Option<&str>, network: ChainProfile) -> anyhow::Result<Vec<String>> {
        Ok(recommended_hubs(text, network)?
            .into_iter()
            .map(|hub| hub.url)
            .collect())
    }

    #[test]
    fn none_is_given_where_nothing_is_set_or_the_network_has_none() {
        for text in [None, Some(""), Some(" \n"), Some("{}")] {
            assert!(urls(text, ChainProfile::Mutinynet).unwrap().is_empty());
        }
        assert!(urls(Some(TEXT), ChainProfile::Core30Mainnet)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn only_the_hubs_of_the_network_are_recommended_in_order() {
        let mutinynet = recommended_hubs(Some(TEXT), ChainProfile::Mutinynet).unwrap();
        assert_eq!(
            mutinynet,
            [Recommended {
                url: "https://a.example".into(),
                name: "A".into()
            }]
        );
        assert_eq!(
            urls(Some(TEXT), ChainProfile::Core30DefaultRegtest).unwrap(),
            ["http://127.0.0.1:1", "https://c.example"]
        );
    }

    #[test]
    fn a_malformed_value_fails_whatever_the_network() {
        let wrong = [
            ("nope", "not JSON"),
            ("[]", "object"),
            (r#"{"testnet":[]}"#, "no network \"testnet\""),
            (r#"{"regtest":{}}"#, "list of hubs"),
            (
                r#"{"regtest":[{"name":"x"}]}"#,
                "\"regtest\"[0] needs a \"url\"",
            ),
            (
                r#"{"regtest":[{"url":"ftp://x","name":"x"}]}"#,
                "needs a \"url\"",
            ),
            (
                r#"{"regtest":[{"url":"https:///x","name":"x"}]}"#,
                "needs a \"url\"",
            ),
            (
                r#"{"regtest":[{"url":"https://x","name":" "}]}"#,
                "needs a \"name\"",
            ),
            (
                r#"{"bitcoin":[{"url":"https://x"}]}"#,
                "\"bitcoin\"[0] needs a \"name\"",
            ),
        ];
        for (text, says) in wrong {
            let e = urls(Some(text), ChainProfile::Core30DefaultRegtest).unwrap_err();
            assert!(e.to_string().contains(says), "{text}: {e}");
            assert!(e.to_string().contains(RECOMMENDED_HUBS), "{text}: {e}");
        }
    }
}

#[cfg(test)]
mod presentation_tests {
    use super::*;

    #[test]
    fn the_help_lists_every_command_once_in_its_section() {
        let cli = Cli::command();
        let visible: Vec<&str> = cli
            .get_subcommands()
            .filter(|c| !c.is_hide_set())
            .map(|c| c.get_name())
            .collect();
        let listed: Vec<&str> = SECTIONS
            .iter()
            .flat_map(|(_, n)| n.iter().copied())
            .collect();
        for name in &visible {
            let times = listed.iter().filter(|l| *l == name).count();
            assert_eq!(times, 1, "{name} listed {times} times");
        }
        for name in &listed {
            assert!(visible.contains(name), "{name} listed but no command");
        }
        cli.debug_assert();
        let help = command().render_help().to_string();
        assert!(
            help.contains("Everyday:") && help.contains("  balance "),
            "{help}"
        );
        assert!(!help.contains("Commands:"), "{help}");
    }

    #[test]
    fn diagnostics_are_opt_in_and_keep_explicit_filters() {
        let quiet = log_filter(None, None).to_string();
        assert!(
            quiet.contains("off") && quiet.contains("licash_wallet=warn"),
            "{quiet}"
        );
        assert_eq!(log_filter(Some(Log::Text), None).to_string(), "warn");
        assert_eq!(log_filter(Some(Log::Json), None).to_string(), "warn");
        assert_eq!(
            log_filter(None, Some("nostr_sdk=debug")).to_string(),
            "nostr_sdk=debug"
        );
    }

    #[test]
    fn relay_noise_is_hidden_but_wallet_warnings_are_not() {
        use std::sync::{Arc, Mutex};
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let capture = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(log_filter(None, None))
            .with_ansi(false)
            .without_time()
            .with_target(false)
            .with_writer(move || Capture(capture.clone()))
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(target: "nostr_sdk::relay::inner", "Connection reset");
            tracing::warn!(target: "licash_wallet::payout", "claim not broadcast: retry required");
        });
        let bytes = buffer.lock().unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            text.contains("claim not broadcast: retry required"),
            "{text}"
        );
        assert!(!text.contains("Connection reset"), "{text}");
    }
}

#[cfg(test)]
mod read_limited_tests {
    use super::*;

    fn read(bytes: &[u8], limit: u64) -> std::io::Result<String> {
        read_limited(bytes, limit)
    }

    #[test]
    fn what_fits_is_read_whole_with_or_without_its_line_ending() {
        for ending in ["", "\n", "\r\n"] {
            let text = format!("abcd{ending}");
            assert_eq!(read(text.as_bytes(), 4).unwrap(), text);
        }
        assert_eq!(read(b"", 4).unwrap(), "");
        assert_eq!(read(b"\n", 0).unwrap(), "\n");
    }

    #[test]
    fn what_is_one_byte_over_is_refused_not_cut_short() {
        for text in [
            "abcde",
            "abcde\n",
            "abcde\r\n",
            "abcdef\n",
            "abcd\n\n",
            "abcd\r\n\n",
        ] {
            let e = read(text.as_bytes(), 4).unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "{text:?}");
            assert!(e.to_string().contains("more than 4 bytes"), "{e}");
        }
    }

    #[test]
    fn an_endless_source_is_read_no_further_than_the_limit_and_its_ending() {
        struct Counting(u64);
        impl Read for Counting {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.0 += buf.len() as u64;
                buf.fill(b'a');
                Ok(buf.len())
            }
        }
        let mut counting = Counting(0);
        assert!(read_limited(&mut counting, 10).is_err());
        assert!(counting.0 <= 13, "{}", counting.0);
    }

    #[test]
    fn text_that_is_not_utf8_is_refused() {
        let e = read(&[0xff, b'a'], 4).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
    }
}
