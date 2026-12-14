//! The Licash wallet of the mobile apps: [`Wallet`], over the SDK's wallet,
//! with blocking methods for the apps to call off their main thread, and
//! Bitcoin read through the app's light client ([`ChainSource`]).
//!
//! What a user sees is notes at hubs, and coins paid on Bitcoin to the
//! wallet's silent payment address, which [`Wallet::move_to_licash`] turns
//! into notes. One payment code ([`Wallet::payment_code`]) takes both.
//!
//! The `native` feature (on by default) is the wallet object, the Tor and
//! relay networking and the UniFFI bindings. Without it the crate is the
//! records, the [`history`] and the rules of [`contacts`], [`samples`]
//! and [`stats`], over the SDK's wallet on any transport, to build for a
//! browser (wasm32).

pub mod bearers;
pub mod block_times;
pub mod donations;
pub mod history;
pub mod holdings;
pub mod moves;
pub mod payouts;
pub mod sendall;
pub mod sending;
pub mod snapshot;

// The modules the browser's wallet shares keep the paths they have in the
// native wallet's: UniFFI's checksums hash a type's path, and the apps'
// bindings are not to change with the features the crate is built with.
#[cfg(not(feature = "native"))]
mod wallet {
    pub mod bridges;
    pub mod cold;
    pub mod contacts;
    #[cfg(feature = "vaults")]
    pub mod contracts;
    pub mod devices;
    pub mod dust;
    #[cfg(feature = "vaults")]
    pub mod exits;
    #[cfg(feature = "vaults")]
    pub mod recoveries;
    #[cfg(feature = "vaults")]
    pub mod safety;
    pub mod samples;
    pub mod stats;
}
#[cfg(not(feature = "native"))]
pub use wallet::devices;
pub use wallet::{bridges, cold, contacts, dust, samples, stats};
#[cfg(all(feature = "vaults", not(feature = "native")))]
pub use wallet::{contracts, exits, recoveries, safety};

#[cfg(feature = "native")]
mod chain;
#[cfg(feature = "native")]
mod log;
#[cfg(feature = "native")]
mod tor;
#[cfg(feature = "native")]
mod wallet;

#[cfg(feature = "native")]
pub use chain::{ChainError, ChainSource};
#[cfg(feature = "native")]
pub use log::{set_logger, set_progress, Logger, ProgressListener};
#[cfg(feature = "native")]
pub use tor::TorClient;
#[cfg(feature = "native")]
pub use wallet::{
    backup_file_most, find_backup, give_up_notes, state_bundle_most, upgrade_summary,
    wallet_exists, AppTerms, BalancePoint, BalanceSample, Bridge, BridgeAccount, BridgeApp,
    BridgeLine, BridgeTopUp, BudgetPeriod, ConnectedApp, Contact, DisputeTrial, Dust, DustPlace,
    ExportedNotes, Flow, FoundBridge, FrozenHub, HubAmount, HubBackupRound, HubBackupStatus,
    HubExport, HubRestore, ImportSource, ImportedNotes, StatEvent, Stats, TopUpRules, UpgradeCount,
    UpgradeHub, UpgradeSummary, Wallet, Way,
};

pub use bearers::{BearerDropCode, BearerItem, BearerQuote, BearerScan, BearerStatus, ScanRead};

#[cfg(feature = "native")]
uniffi::setup_scaffolding!();

/// The networks a wallet can be of. Every one but Bitcoin is for testing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum Network {
    Bitcoin,
    Signet,
    Mutinynet,
    Regtest,
}

impl Network {
    fn profile(self) -> licash::spend::ChainProfile {
        use licash::spend::ChainProfile::*;
        match self {
            Self::Bitcoin => Core30Mainnet,
            Self::Signet => Core30Signet,
            Self::Mutinynet => Mutinynet,
            Self::Regtest => Core30DefaultRegtest,
        }
    }

    #[cfg(feature = "native")]
    fn of(profile: licash::spend::ChainProfile) -> Self {
        use licash::spend::ChainProfile::*;
        match profile {
            Core30Mainnet => Self::Bitcoin,
            Core30Signet => Self::Signet,
            Mutinynet => Self::Mutinynet,
            Core30DefaultRegtest => Self::Regtest,
        }
    }
}

/// The name the light client knows `network` by.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn chain_name(network: Network) -> String {
    match network {
        Network::Bitcoin => "bitcoin",
        Network::Signet => "signet",
        Network::Mutinynet => "mutinynet",
        Network::Regtest => "regtest",
    }
    .into()
}

/// The seconds a block of `network` takes: what the app says a count of
/// blocks lasts in. 600 on Bitcoin's networks, 30 on Mutinynet. Protocol
/// windows and margins are counted in blocks, the same on each.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn block_seconds(network: Network) -> u32 {
    network.profile().block_seconds()
}

/// What went wrong, as the app tells its user.
#[derive(Debug, thiserror::Error, serde::Serialize)]
#[cfg_attr(feature = "native", derive(uniffi::Error))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LicashError {
    /// Not something the wallet can do: as the user asked it, never.
    #[error("{reason}")]
    Invalid { reason: String },
    /// A hub, relay or the chain could not be reached: later, perhaps.
    #[error("{reason}")]
    Unavailable { reason: String },
    /// Under way, and finished by [`Wallet::resume`].
    #[error("{reason}")]
    Pending { reason: String },
    #[error(
        "{} needed, {} available",
        licash_wallet::Msat::from_msat(*needed_msat),
        licash_wallet::Msat::from_msat(*available_msat)
    )]
    Insufficient {
        needed_msat: u64,
        available_msat: u64,
    },
    /// A hub at an onion address, and the wallet opened without Tor.
    #[error("an onion hub is reached through Tor: turn it on")]
    NeedsTor,
    /// A payment of notes at the hub at `url`, which the wallet does not
    /// trust: [`Wallet::receive`] it trusting the hub to take it.
    #[error("a payment at hub {url}, not trusted yet")]
    UnknownHub { url: String },
    /// The hub at `hub` charges more than the wallet agreed to pay it, as
    /// its contracts there opened: nothing is paid there until the user
    /// approves its fees ([`Wallet::fees_raised`],
    /// [`Wallet::approve_fees`]).
    #[error("hub {hub} charges more than agreed: approve its fees to pay there")]
    FeesRaised { hub: String },
    /// A swap provider at `who` asks `asked_msat`
    /// in fees where the quote said `agreed_msat`: nothing was paid. Quote
    /// again, and pay at the new fee only once the user accepts it.
    #[error("{reason}")]
    FeeRose {
        who: String,
        agreed_msat: u64,
        asked_msat: u64,
        reason: String,
    },
    /// No swap provider pays the amount out on Bitcoin: they pay out `least`
    /// to `most` sat now. Nothing was paid.
    #[error("no swap provider pays out less than {least} sat or more than {most} sat now")]
    OutsideRange { least: u64, most: u64 },
    /// The wallet's contracts at the hub at `hub` end too soon for a lock
    /// a payout on Bitcoin needs: renew them first. Nothing was paid.
    #[error("a contract at hub {hub} ends too soon for this: renew it first")]
    ContractEndsSoon { hub: String },
    /// The wallet's own storage failed.
    #[error("{reason}")]
    Failed { reason: String },
    /// The hub at `hub` would not keep a payment's note with it: nothing
    /// was paid. Pay without the note ([`Wallet::pay`]), if the user
    /// chooses.
    #[error("hub {hub} keeps no note with a payment")]
    NoteUnkept { hub: String },
    /// Somebody took the bearer note already (or this wallet did): nothing
    /// is left to take.
    #[error("someone already took this bearer note")]
    BearerClaimed,
    /// No open bridge to keep among those found: one is added by its
    /// address.
    #[error("No bridge found. Add one by its address below.")]
    NoBridge,
    /// A move of a coin to notes at the hub at `hub` was not started: its
    /// coin could time out after the wallet's contracts there are closed,
    /// so claiming the notes would be unprotected, and the coin is still
    /// the wallet's. Open a contract with it instead.
    #[error("your contracts would not protect this move right now")]
    Unprotected { hub: String },
}

impl From<licash_wallet::Error> for LicashError {
    fn from(e: licash_wallet::Error) -> Self {
        use licash_wallet::Error as E;
        let reason = e.to_string();
        match e {
            E::Unavailable { .. } => Self::Unavailable { reason },
            E::Pending { .. } | E::NoteTaken => Self::Pending { reason },
            E::Insufficient { needed, available } => Self::Insufficient {
                needed_msat: needed.msat(),
                available_msat: available.msat(),
            },
            E::UnknownHub(url) => Self::UnknownHub { url },
            E::FeesRaised { hub } => Self::FeesRaised { hub },
            E::NoteUnkept { hub } => Self::NoteUnkept { hub },
            E::BearerClaimed => Self::BearerClaimed,
            E::OutsideRange { least, most, .. } => Self::OutsideRange { least, most },
            E::ContractEndsSoon { hub } => Self::ContractEndsSoon { hub },
            E::NoBridge { .. } => Self::NoBridge,
            E::Unprotected { hub, .. } => Self::Unprotected { hub },
            E::FeeRose {
                who, agreed, asked, ..
            } => Self::FeeRose {
                who,
                agreed_msat: agreed.msat(),
                asked_msat: asked.msat(),
                reason,
            },
            E::Setup(_) | E::Storage(_) => Self::Failed { reason },
            _ => Self::Invalid { reason },
        }
    }
}

impl LicashError {
    /// `e`, a wallet's error if it is one, else as `other`.
    #[cfg(any(feature = "native", feature = "vaults"))]
    fn from_any(e: anyhow::Error, other: fn(String) -> Self) -> Self {
        match e.downcast::<licash_wallet::Error>() {
            Ok(e) => e.into(),
            Err(e) => other(format!("{e:#}")),
        }
    }

    fn invalid(reason: impl ToString) -> Self {
        Self::Invalid {
            reason: reason.to_string(),
        }
    }

    #[cfg(feature = "native")]
    fn failed(reason: impl ToString) -> Self {
        Self::Failed {
            reason: reason.to_string(),
        }
    }
}

/// A hub the wallet trusts.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Hub {
    pub url: String,
    /// Its flat fee on a payment.
    pub fee_base_msat: u64,
    /// And, on a payment or a lock, for each note it makes for others
    /// than the hub, in thousandths of a sat.
    pub fee_output_msat: u64,
    /// Whether it serves what finds silent payments.
    pub silent: bool,
    /// Whether it names relays for mailboxes.
    pub mailbox: bool,
    /// Its fees on a lock, which holds notes until a condition is met (as
    /// paying a Lightning invoice does), and on refunding one.
    pub lock_fee: Rate,
    pub refund_fee: Rate,
    /// The recovery contracts it opens now, if it does.
    pub contracts: Option<ContractTerms>,
    /// Bitcoin Rune collateral denomination, if this is a Runes-backed hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rune: Option<RuneAsset>,
}

/// Public Bitcoin Runes denomination advertised by a Runes-backed hub.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct RuneAsset {
    pub id: String,
    pub spaced_rune: String,
    pub divisibility: u8,
    pub symbol: Option<String>,
    pub unit_subunits: String,
}

/// The recovery contracts a hub opens, as its info says. A contract locks
/// the hub's collateral on Bitcoin behind the wallet's notes there, up to
/// `cap`: if the hub fails them, the wallet recovers them from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ContractTerms {
    /// The least of the notes at the hub one protects, in sat: its
    /// range's least cap.
    pub cap: u64,
    /// What opening the least one costs, in sat, paid from a coin on
    /// Bitcoin, all of it hers: its reserve and the hub's fee.
    pub price: u64,
    /// Blocks from opening the least one to its close: its range's fewest.
    pub blocks: u32,
    /// Under the mock authority, for regtest only: such a contract
    /// protects nothing.
    pub mock: bool,
    /// The caps and durations the wallet chooses among: always said.
    pub range: Option<ContractRange>,
    /// The most of a contract's cap the hub lends now, in sat, as it last
    /// said: none if it did not, as hubs before any did.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub funds: Option<u64>,
    /// Whether it refuses new contracts now, as it last said.
    #[cfg_attr(feature = "native", uniffi(default = false))]
    pub full: bool,
    /// The most blocks a recovery without the hub takes, its windows as
    /// the hub chose them ([`licash_api::ContractWindows::exit_blocks`]):
    /// none if it did not say, as hubs before any chose them.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub exit_blocks: Option<u32>,
}

/// Whether a hub has room for a new contract, as it last said
/// ([`contract_room`]): a hint to choose a hub by, not a promise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum HubRoom {
    /// It opens them, as far as it says, or says nothing of it.
    Open,
    /// It refuses new contracts now: as many as it takes.
    Full,
    /// It funds none of even the smallest now: only one its holder funds
    /// whole opens there.
    Unfunded,
}

/// Whether the hub offering `terms` has room for a new contract now, as
/// it last said: what a wallet goes by before a deposit is paid for one.
/// Open unless it says otherwise.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn contract_room(terms: ContractTerms) -> HubRoom {
    let sat = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    match licash_api::Room::of(terms.full, terms.funds.map(sat)) {
        licash_api::Room::Open => HubRoom::Open,
        licash_api::Room::Full => HubRoom::Full,
        licash_api::Room::Unfunded => HubRoom::Unfunded,
    }
}

/// The caps and durations a hub lets a wallet choose for a contract, and
/// what each costs ([`contract_price`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ContractRange {
    /// The most of the notes at the hub one protects, in sat: at least,
    /// at most.
    pub min_cap: u64,
    pub max_cap: u64,
    /// Blocks from opening one to its close: at least, at most.
    pub min_blocks: u32,
    pub max_blocks: u32,
    /// Its cap at most this many times the coin paying for it: of hubs
    /// before none was, which enforce it; `u32::MAX`, none, of those since.
    pub per_coin: u32,
    /// Its holder's reserve, in sat, paid back as it closes.
    pub reserve: u64,
    /// The hub's fixed fee for one, in sat.
    pub fee: u64,
    /// Millionths of the part of its cap the hub funds it charges for
    /// each year it lasts, and of the part its holder funds.
    pub ppm_year: u32,
    pub ppm_year_funded: u32,
    /// The blocks in the year of its interest: its network's, 144 a day on
    /// Bitcoin ([`block_seconds`] says the time they take).
    pub year_blocks: u32,
}

impl From<licash_api::ContractRange> for ContractRange {
    fn from(r: licash_api::ContractRange) -> Self {
        Self {
            min_cap: u64::from(r.min_cap),
            max_cap: u64::from(r.max_cap),
            min_blocks: r.min_blocks,
            max_blocks: r.max_blocks,
            per_coin: r.per_coin,
            reserve: r.reserve,
            fee: r.fee,
            ppm_year: r.ppm_year,
            ppm_year_funded: r.ppm_year_funded,
            year_blocks: r.year_blocks,
        }
    }
}

impl ContractRange {
    /// As the hub's info says it: a cap past a `u32` none a hub offers.
    pub(crate) fn api(&self) -> licash_api::ContractRange {
        let sat = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        licash_api::ContractRange {
            min_cap: sat(self.min_cap),
            max_cap: sat(self.max_cap),
            min_blocks: self.min_blocks,
            max_blocks: self.max_blocks,
            per_coin: self.per_coin,
            reserve: self.reserve,
            fee: self.fee,
            ppm_year: self.ppm_year,
            ppm_year_funded: self.ppm_year_funded,
            year_blocks: self.year_blocks,
            own_setup_fee: None,
        }
    }
}

/// The fee a swap of `amount_msat` usually costs at most, in msat: 1%
/// and 100 sat ([`licash_wallet::SwapLimits::usual`]). Payments asked by
/// the owner may cost more, once she sees it said so; those the wallet
/// makes by itself never do.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn usual_fee_msat(amount_msat: u64) -> u64 {
    licash_wallet::SwapLimits::usual(msat(amount_msat))
        .fee
        .msat()
}

/// `msat` as the wallet counts notes.
pub(crate) const fn msat(msat: u64) -> licash_wallet::Msat {
    licash_wallet::Msat::from_msat(msat)
}

/// `sat` on Bitcoin in msat, as the app is told amounts that mix notes
/// and coins.
pub(crate) const fn onchain_msat(sat: u64) -> u64 {
    sat.saturating_mul(1_000)
}

/// `sat` on Bitcoin as an amount of notes.
pub(crate) const fn onchain(sat: u64) -> licash_wallet::Msat {
    msat(onchain_msat(sat))
}

/// No viable amount after fees. Only a real quote can establish a shortfall.
pub(crate) fn insufficient(held: licash_wallet::Msat) -> LicashError {
    LicashError::invalid(format!(
        "Can't send from the {held} at this hub after fees."
    ))
}

/// What opening a contract within `range` protecting up to `cap` sat over
/// `blocks` costs, in sat, `funded` of it hers: as its hub prices it (her
/// part, paid beside it, is not in it).
#[cfg_attr(feature = "native", uniffi::export)]
pub fn contract_price(range: ContractRange, cap: u64, blocks: u32, funded: u64) -> u64 {
    range.api().price(sat32(cap), blocks, sat32(funded))
}

/// What opening a contract costs besides its holder's reserve, itemized.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ContractFee {
    /// The hub's fixed fee.
    pub opening: u64,
    /// Its interest on the part it funds: the range's `ppm_year` of it by
    /// the year.
    pub interest: u64,
    /// Its interest on the part she funds herself: `ppm_year_funded`.
    pub interest_funded: u64,
}

/// What opening a contract within `range` of `cap` sat over `blocks`,
/// `funded` of it hers, costs besides her reserve, itemized.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn contract_fee(range: ContractRange, cap: u64, blocks: u32, funded: u64) -> ContractFee {
    let fee = range.api().fee(sat32(cap), blocks, sat32(funded));
    ContractFee {
        opening: fee.opening,
        interest: fee.interest,
        interest_funded: fee.interest_funded,
    }
}

/// The smallest cap a contract within `range` may have of `sat` at least,
/// in sat: `sat` itself, or the least, or under 512 sat more (a cap whose
/// payout pays exactly what the hub locks). None past the most.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn contract_cap_at_least(range: ContractRange, sat: u64) -> Option<u64> {
    range.api().cap_at_least(sat).map(u64::from)
}

/// The most a contract within `range` protects, paid from a coin of
/// `coin` sat: the largest cap it covers, none if less than the least.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn contract_max_cap(range: ContractRange, coin: u64) -> Option<u64> {
    range.api().max_cap_for(coin).map(u64::from)
}

/// The contract a coin pays for whole: its cap, and her part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ContractFit {
    pub cap: u64,
    pub funded: u64,
}

/// The contract within `range` over `blocks` that a coin of `coin` sat
/// pays for whole: her part the most the coin pays beside the price, one
/// funded note of any amount, and leaving less than `dust`; its cap the smallest of
/// her part and `inbound` sat more (liquidity asked of the hub, at its
/// interest), `least_cap` sat at least. With no inbound, the hub funds
/// nothing of it but what makes a cap. No change comes back from a coin,
/// so what its contract does not take, it does not take. None if no
/// contract does.
#[cfg(feature = "vaults")]
#[allow(clippy::too_many_arguments)]
#[cfg_attr(feature = "native", uniffi::export)]
pub fn contract_fit(
    range: ContractRange,
    blocks: u32,
    coin: u64,
    least_cap: u64,
    inbound: u64,
    dust: u64,
) -> Option<ContractFit> {
    let range = range.api();
    let fitted = licash_contracts::holder::fit(
        &licash_contracts::holder::Pricing {
            range: &range,
            lends: None,
        },
        blocks,
        coin,
        dust,
        sat32(least_cap),
        sat32(inbound),
    )?;
    Some(ContractFit {
        cap: u64::from(fitted.cap),
        funded: u64::from(fitted.funded),
    })
}

/// `sat` as a contract's terms count it: none past a `u32` is offered.
fn sat32(sat: u64) -> u32 {
    u32::try_from(sat).unwrap_or(u32::MAX)
}

/// A fee: `base_msat` plus `ppm` millionths of what it is on. A hub's own
/// fees on notes are flat (`ppm` is 0 there); those of swaps, Lightning and
/// deposits are not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Rate {
    pub base_msat: u64,
    pub ppm: u64,
}

/// All a hub charges on notes: on a payment and in each branch of a lock,
/// and for each note it makes for others than the hub, in thousandths of
/// a sat.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Fees {
    pub spend: Rate,
    pub lock: Rate,
    pub refund: Rate,
    pub output_msat: u64,
}

/// A hub charging more than the wallet agreed to pay it
/// ([`Wallet::fees_raised`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct FeesRaised {
    pub hub: String,
    /// What it charges now, as the wallet last heard.
    pub charged: Fees,
    /// The most the wallet agreed to: its fees as the wallet's contracts
    /// there opened, or approved since.
    pub agreed: Fees,
}

/// A hub announced on Nostr, not used yet.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct FoundHub {
    /// The name it announced itself under, if any.
    pub name: Option<String>,
    /// What it says of itself, at the URL it answered at.
    pub hub: Hub,
    /// The ways in and out of it as the swap providers announced advertise
    /// them: none if they could not be asked.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ways: Option<HubWays>,
}

/// One way of moving value into or out of a hub, as the swap providers
/// advertise it ([`licash_wallet::Way`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct HubWay {
    /// The providers offering it that take the amount asked.
    pub providers: u32,
    /// The most any provider listing the hub moves this way now: none if
    /// none offers it.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub most_msat: Option<u64>,
    /// The least a provider taking the amount charges for it: none if none
    /// takes it.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_msat: Option<u64>,
}

/// The ways of one direction, by the rail the value moves on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct HubRails {
    /// Between the hub and another hub, as a swap.
    pub licash: HubWay,
    /// Between the hub and Bitcoin.
    pub onchain: HubWay,
    /// Between the hub and Lightning.
    pub lightning: HubWay,
}

/// The ways in and out of a hub for `amount_msat`
/// ([`licash_wallet::HubWays`]): a hint from the providers' own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct HubWays {
    pub amount_msat: u64,
    /// All the ways in, of any rail.
    pub into: HubWay,
    /// All the ways out, of any rail.
    pub out: HubWay,
    pub into_by: HubRails,
    pub out_by: HubRails,
}

impl From<licash_wallet::Way> for HubWay {
    fn from(way: licash_wallet::Way) -> Self {
        HubWay {
            providers: way.providers,
            most_msat: way.most.map(|m| m.msat()),
            fee_msat: way.fee.map(|m| m.msat()),
        }
    }
}

impl From<licash_wallet::Rails> for HubRails {
    fn from(rails: licash_wallet::Rails) -> Self {
        HubRails {
            licash: rails.licash.into(),
            onchain: rails.onchain.into(),
            lightning: rails.lightning.into(),
        }
    }
}

impl From<licash_wallet::HubWays> for HubWays {
    fn from(ways: licash_wallet::HubWays) -> Self {
        HubWays {
            amount_msat: ways.amount.msat(),
            into: ways.into.into(),
            out: ways.out.into(),
            into_by: ways.into_by.into(),
            out_by: ways.out_by.into(),
        }
    }
}

/// What looking for hubs on Nostr found ([`Wallet::find_hubs`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct HubsFound {
    /// Those answering, not used yet.
    pub hubs: Vec<FoundHub>,
    /// How many others were announced that answered at none of their URLs:
    /// down, refusing the route, or reached only through Tor.
    pub silent: u32,
    /// How many of those are onion services only, reached through Tor only.
    pub silent_onion: u32,
}

/// The relays to look for hubs and swap providers on besides those the
/// hubs used name: relays that serve readers over Tor, the onion services
/// among them only if `tor`. None on regtest, whose services are local.
#[cfg(feature = "native")]
#[cfg_attr(feature = "native", uniffi::export)]
pub fn default_relays(network: Network, tor: bool) -> Vec<String> {
    licash_nostr::default_relays(network.profile().name(), tor)
}

/// What the wallet holds: in notes in msat, on Bitcoin in sat.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Balance {
    /// In notes, to pay with.
    pub notes_msat: u64,
    /// In notes under way: change of a payment not finished, what it pays
    /// others out of the balance from the start; and what moves between
    /// hubs or pays out on Bitcoin, until done.
    pub notes_pending_msat: u64,
    /// Paid on Bitcoin, confirmed, to move to notes but `kept`.
    pub onchain: u64,
    /// Paid on Bitcoin and being moved to notes.
    pub moving: u64,
    /// Of `onchain`, what the wallet's own payouts paid it, and the change
    /// of its contracts' funding: cashed out to the wallet, and not moved
    /// back to notes unless asked.
    pub kept: u64,
    /// On Bitcoin, in the funding of contracts being opened: what comes
    /// back to the wallet once it confirms, their price paid.
    pub opening: u64,
    /// Of `notes_msat`, what contracts protect: what their recoveries
    /// would claim now, each up to its cap. The rest, and
    /// `notes_pending_msat`, is on credit.
    pub covered_msat: u64,
    /// Her reserves in contracts, in sat: hers, on Bitcoin in each, not to
    /// spend until it ends. Counted from when its price is paid until it
    /// is over or a forced close of it spends the reserve on its fees.
    /// Not in balance samples, which predate it.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    pub reserved: u64,
    /// Of `kept`, the coin held back for the fees of a forced close while
    /// a contract runs, best effort: not offered for a contract nor moved
    /// to notes on its own. Not in balance samples, which predate it.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    pub fees: u64,
    /// Of `onchain`, the coins contracts being opened will deposit: counted
    /// there but not to send nor move to notes until they are funded. Not in
    /// balance samples, which predate it.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    #[serde(default)]
    pub opening_coins: u64,
    /// On Bitcoin, coming back to the wallet from contracts it closed early:
    /// their fold is signed, and no coin of it is found yet. Counted, apart
    /// from the rest, until a scan finds it, then as `onchain`.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    #[serde(default)]
    pub returning: u64,
}

/// A recovery contract with a hub, as the wallet keeps it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Contract {
    /// Its id, in hex.
    pub id: String,
    pub hub: String,
    pub state: ContractState,
    /// Under the mock authority, for regtest only: it protects nothing.
    pub mock: bool,
    /// The most of the notes at its hub it protects, in sat.
    pub cap: u64,
    /// Of the notes at its hub now, what it protects, in msat of whole sat
    /// (claims on Bitcoin pay whole sat): what its
    /// recovery would claim, up to its cap, sharing them with the live
    /// contracts there (those whose deadlines come first served first on
    /// a tie); none of one under recovery, or of a holder program this
    /// app does not trust. Together, [`Balance::covered_msat`] at its hub.
    pub covers_msat: u64,
    /// What opening it cost, in sat, from the coin it was paid from: its
    /// `reserve` and the hub's fee.
    pub price: u64,
    /// Her reserve in it, of its price, in sat, as its terms quote it:
    /// hers, not a fee. None if its stored terms cannot be read here.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub reserve: Option<u64>,
    /// What she funded of it herself, in sat, paid from that coin beside
    /// the price: issued her as notes at its hub once its funding is
    /// buried, or claimed by its recovery.
    pub funded: u64,
    /// Whether her wallet holds the notes of what she funded.
    pub funded_received: bool,
    /// That coin's value, in sat: the rest came back as change.
    pub paid_from: u64,
    /// The block from which it protects nothing: the last a recovery
    /// can start by.
    pub protects_until: u32,
    /// The last block a payment at its hub is as long as usual, as its
    /// exit plans it: the lock guard holds locks to the block her exit
    /// forces it closed, so from after this one a lock of the hub's full
    /// length can be refused or cut short, and the contract is to be
    /// renewed by it. 0 unless it protects, and where its terms are not
    /// read here.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    #[serde(default)]
    pub renew_by: u32,
    /// The block from which its collateral returns to the hub: closed.
    pub closes_at: u32,
    /// The transaction funding it, once known, its id in hex.
    pub funding: Option<String>,
    /// When it was asked for, in seconds since the Unix epoch.
    pub created_at: i64,
    /// While [`ContractState::Opening`] or [`ContractState::Confirming`]:
    /// what it waits on now.
    pub step: Option<OpeningStep>,
    /// While [`ContractState::Opening`], what it sent to and got from its
    /// hub so far, if this run of the app drove it.
    pub transfer: Option<Transfer>,
    /// While [`ContractState::Opening`] or [`ContractState::Confirming`]:
    /// about how many seconds it takes still, at least 1, from 15 minutes
    /// down and then from the upload's speed and the wait for a block; 0
    /// otherwise.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    #[serde(default)]
    pub seconds_left: u64,
    /// While it is opening or confirming: how far it is, in thousandths,
    /// by the same estimate; never back. 0 otherwise.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    #[serde(default)]
    pub progress: u32,
    /// While it is confirming: its funding has waited on a block longer
    /// than a block takes, so its time left is "any minute", not a figure.
    #[cfg_attr(feature = "native", uniffi(default = false))]
    #[serde(default)]
    pub overdue: bool,
}

/// What an opening sent to and got from its hub so far: `bytes` in
/// `seconds`, of about `expected` in all. `expected_known` is whether the hub
/// said how much: if not, `expected` is the core's guess, no knowledge, and no
/// size nor time is told from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Transfer {
    pub bytes: u64,
    pub seconds: u64,
    pub expected: u64,
    pub expected_known: bool,
}

/// What a contract being opened waits on now, in order: each step done
/// as the wallet last saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OpeningStep {
    /// The hub's terms, for the wallet's open.
    Terms,
    /// The wallet preparing the contract on those terms, garbling the
    /// instances it commits to: minutes on a phone, `seconds` so far. `done`
    /// of `total` instances are garbled, where that is counted: only the web's
    /// workers count them, and the apps' own garbling is not (`total` stays
    /// 0, the same as before the terms say how many). Counted, `done` only
    /// grows, to `total`, and work follows (checking one instance, building
    /// the contract) before the step ends; counted again from 0 if the
    /// preparation starts again.
    Preparing {
        seconds: u64,
        #[serde(default)]
        #[cfg_attr(feature = "native", uniffi(default = 0))]
        done: u32,
        #[serde(default)]
        #[cfg_attr(feature = "native", uniffi(default = 0))]
        total: u32,
    },
    /// The hub's choice of the instances the wallet garbled it keeps.
    Choosing,
    /// Those instances, sent to the hub, then the contract's transactions
    /// built.
    Uploading,
    /// The hub's signatures of those transactions.
    Signatures,
    /// The wallet's signature of the funding.
    Signing,
    /// The funding, broadcast, buried deep enough: `confirmations` so
    /// far, 0 while in no block the wallet has seen.
    Confirming { confirmations: u32 },
}

/// How far a payout has come, step by step, as the wallet last saw it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct PayoutSteps {
    /// The wallet's notes locked for the provider at the hub: none before.
    pub lock: Option<LockStep>,
    /// The block from which the hub gives the locked notes back unpaid.
    pub lock_expiry: Option<u32>,
    /// The block from which the provider may take its coin back.
    pub timeout: Option<u32>,
    /// The last block the wallet claims the provider's coin at: past it,
    /// the payout fails and the notes come back once the lock expires.
    pub claim_by: Option<u32>,
    /// The provider's coin on Bitcoin, as found or as the provider told
    /// of it, maybe not confirmed yet; its block once in one.
    pub coin: Option<String>,
    pub coin_height: Option<u32>,
    /// The wallet's claim of the coin, paying the address, once made; its
    /// block once in one.
    pub claim: Option<String>,
    pub claim_height: Option<u32>,
    /// The confirmations awaited: of the coin before it is claimed, of the
    /// claim before the payout is done.
    pub depth: u32,
    /// The chain's height as the wallet last saw it: 0 if never.
    pub tip: u32,
}

/// Where the notes a payout locked stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum LockStep {
    /// Asked of the hub, not certified yet.
    Requested,
    /// Certified: the provider is paid once the wallet claims its coin.
    Locked,
    /// Paid to the provider.
    Paid,
    /// Given back to the wallet, unpaid.
    Refunded,
    /// Never made: the notes stayed the wallet's.
    Abandoned,
}

/// Where a contract stands.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContractState {
    /// Being opened with its hub.
    Opening,
    /// Signed and broadcast, its funding not confirmed yet.
    Confirming,
    /// Protecting the notes at its hub, up to its cap.
    Protecting,
    /// Past [`Contract::protects_until`]: protecting nothing, its
    /// collateral back to its hub at its close.
    Ending,
    /// Closed: its collateral back to its hub.
    Closed,
    /// Never opened, so nothing paid: `reason`.
    Failed { reason: String },
}

/// Signed financial layout and technical details, fetched on request.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ContractInspection {
    pub address: String,
    pub locked: u64,
    pub payout_pool: u64,
    pub holder_reserve: u64,
    pub hub_reserve: u64,
    pub claim_limit: u32,
    pub note_limit: u32,
    pub keyset: String,
    pub graph_version: u32,
    /// The image id of the program the hub proves its answers with.
    pub program: String,
    /// What a claim through a dispute is paid in, in sat: the payout's
    /// unit, its smallest output (a claim is paid in outputs of it times
    /// powers of two, less is rounded down), and its output beyond the
    /// binary ones. 0 where an older host sends none.
    #[serde(default)]
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    pub payout_unit: u64,
    #[serde(default)]
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    pub smallest_output: u64,
    #[serde(default)]
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    pub extra_output: u64,
}

/// What opening a contract at a hub costs now, and what pays it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ContractQuote {
    pub hub: String,
    /// In sat, from one coin of the wallet's on Bitcoin.
    pub price: u64,
    /// The most of the notes at the hub it protects, in sat.
    pub cap: u64,
    /// Blocks from now to its close.
    pub blocks: u32,
    /// Blocks from now it protects for: until its last block to recover in.
    pub protects_for: u32,
    /// Under the mock authority, for regtest only: it protects nothing.
    pub mock: bool,
    /// The value of the coin that would pay it, if one does: the rest
    /// comes back as change.
    pub coin: Option<u64>,
    /// What opening it uploads to the hub, in bytes, about: the instances
    /// the hub keeps. Nothing of it is kept on the phone.
    pub download: u64,
    /// The caps and durations the wallet may choose instead, if the hub
    /// lets it ([`Wallet::open_chosen_contract`]).
    pub range: Option<ContractRange>,
    /// Blocks before its close that a contract stops protecting: it
    /// protects for its blocks less these.
    pub after_assert: u32,
    /// Blocks of a contract's length, `blocks` less these, that are of use
    /// for payments: until the block it is renewed by
    /// ([`Contract::renew_by`]), a request to recover in, its windows and
    /// the exit's plan before the end of its protection. A contract
    /// protects for those few blocks before it is renewed, over the rest.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    #[serde(default)]
    pub lost_blocks: u32,
    /// The coins on Bitcoin free to pay for one, the largest first.
    pub coins: Vec<DepositCoin>,
    /// What a contract chosen is at first, within the range: half again
    /// the largest coin, for its value moved into Licash and as much
    /// again to receive, over half a year. The fixed terms without one.
    pub suggested_cap: u64,
    pub suggested_blocks: u32,
    /// The least an output of its funding holds: change less than this
    /// goes to its fee.
    pub dust: u64,
    /// The most blocks a recovery without the hub takes, if it fails her
    /// notes: its windows to respond, to be contested, to prove, to be
    /// challenged and to answer in, as the hub chose them. What she weighs
    /// before opening one: hers are back on Bitcoin this long after she
    /// asks at most.
    pub exit_blocks: u32,
    /// Those of `coins` a contract at the suggested blocks costs more than
    /// half of (`holder::fees::costly`), as Home weighs it
    /// ([`NoOffer::Costly`]): none is recommended to open with.
    #[serde(default)]
    #[cfg_attr(feature = "native", uniffi(default = []))]
    pub costly: Vec<String>,
}

/// The contract offered for the wallet's bitcoin, or why none is
/// ([`Wallet::contract_offer`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum ContractOffer {
    Quoted { quote: ContractQuote },
    NotOffered { why: NoOffer },
}

/// Why no contract is offered for the wallet's largest free coin on
/// Bitcoin, as far as the wallet knows: what the app may say of it, and
/// nothing it did not find.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NoOffer {
    /// No free coin: the only one is held back for a forced close's fees.
    NoCoin,
    /// None of the wallet's trusted hubs opens contracts.
    NoHub,
    /// Every hub opening them has one of hers already: running or being
    /// opened, or, if `closing`, forced closed and its recovery not over.
    Busy { hub: String, closing: bool },
    /// The coin pays for no contract at any hub: below the least one costs.
    TooLittle,
    /// A contract of the coin would cost, its fee and interest, more than
    /// half of it.
    Costly,
    /// No contract takes the coin whole: too large for the most a hub
    /// lends, or leaving change no contract absorbs.
    NoFit,
    /// The hub it would be at, the best of them, and any after it, did not
    /// answer or refused one now.
    Unanswered { hub: String },
    /// Even the longest contract the hubs offer leaves under a week of
    /// Bitcoin's blocks to pay in ([`licash_contracts::holder::least_useful`]).
    TooShort,
}

/// A coin of the wallet's on Bitcoin.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct DepositCoin {
    /// As `txid:vout`.
    pub outpoint: String,
    pub value: u64,
}

/// What the wallet holds at one hub it trusts, in msat.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Holding {
    pub hub: String,
    /// To pay with.
    pub available_msat: u64,
    /// Held by payments under way.
    pub pending_msat: u64,
}

/// A note the wallet can pay with at a hub.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Notes {
    pub hub: String,
    pub amount_msat: u64,
    /// Whether the hub knows its amount: the wallet pays it to itself
    /// (refreshes it) next time.
    pub known_to_hub: bool,
}

/// A Lightning invoice to pay from notes at `hub`: `amount` it asks, and
/// `fee`, all paying it costs on top, with the notes held now. Paid by
/// `provider` for a lock of notes at `hub`: hubs pay no invoices.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct InvoiceQuote {
    pub hub: String,
    pub amount_msat: u64,
    pub fee_msat: u64,
    pub description: Option<String>,
    pub provider: ViaProvider,
}

/// The wallet's static address of donations ([`crate::Wallet::
/// donation_address`]): an LNURL any Lightning wallet pays, through a swap
/// provider that pays each donation in notes, less its fee.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct DonationAddress {
    /// The LNURL, upper case, as a QR code holds it best.
    pub lnurl: String,
    /// The same address as a Lightning Address, `name@domain`, to write
    /// or copy: once registered at the provider and resolved there
    /// ([`crate::Wallet::keep_donation_address`]), else none.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub address: Option<String>,
    /// The provider's URL, and the name it announced, if any.
    pub provider: String,
    pub name: Option<String>,
    /// Its fee on each donation: `base` plus `ppm` millionths of it.
    pub fee_base_msat: u64,
    pub fee_ppm: u64,
    /// The least and the most donated at once.
    pub min_msat: u64,
    pub max_msat: u64,
    /// Whether it holds enough to take a donation now: if not, payers are
    /// refused until it does.
    pub stocked: bool,
    /// Whether it answered now: if not, it is shown as last kept, and
    /// payers may be refused until it answers again.
    pub reachable: bool,
    /// What a new Lightning Address costs at the provider, paid only when
    /// asked ([`crate::Wallet::buy_donation_address`]): 0 if free.
    #[cfg_attr(feature = "native", uniffi(default = 0))]
    pub name_fee_msat: u64,
}

/// A swap provider paying a Lightning invoice from its own node for a lock
/// of notes ([`InvoiceQuote`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ViaProvider {
    /// Its URL, and the name it announced, if any.
    pub url: String,
    pub name: Option<String>,
    /// The parts of the quote's fee: the provider's, routing included,
    /// and the hub's on the lock, which [`crate::Wallet::pay_invoice_via`]
    /// pays at most, the first alone and both together.
    pub fee_msat: u64,
    pub lock_fee_msat: u64,
    /// Blocks until a failed payment's notes return, as its lock expires.
    pub refund_blocks: u32,
}

/// Notes paid out to `address`, on Bitcoin, through a swap provider: what
/// the address gets, `amount` sat, from notes at `hub`, and `fee_msat`, all
/// it costs on top: the miners of the claim of the provider's coin, the
/// provider's fee, its coin's miners in it, and the hub's
/// ([`Wallet::payout_quote`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct PayoutQuote {
    pub address: String,
    pub amount: u64,
    pub fee_msat: u64,
    /// The parts of `fee_msat`, as quoted: the provider's (its coin's
    /// miners in it), the claim's miners, in sat as Bitcoin pays them, and
    /// the hub's on the wallet's lock.
    pub provider_fee_msat: u64,
    pub claim_fee: u64,
    pub lock_fee_msat: u64,
    /// The least the address gets, in sat: should the claim be in no
    /// block as the provider's coin times out, it is made again at a
    /// higher fee, up to many times `claim_fee`, the address paid less.
    pub least_amount: u64,
    pub hub: String,
    /// The provider, by its URL, and the name it announced, if any.
    pub provider: String,
    pub provider_name: Option<String>,
    /// The blocks confirming the provider's coin before the wallet claims
    /// it: the claim reaches the address after.
    pub depth: u32,
}

/// What a payout to an address may be right now, in sat reaching it, by
/// the swap providers' own terms ([`Wallet::payout_range`]): from `least`
/// to `most`, both paid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct PayoutRange {
    pub least: u64,
    pub most: u64,
}

/// What moving notes from one of the wallet's hubs to another costs
/// through `provider` ([`Wallet::move_offers`]): `amount` reaching `to`,
/// and `fee` on top, the provider's and `lock_fee`, the hub's at `from`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct MoveQuote {
    pub from: String,
    pub to: String,
    pub amount_msat: u64,
    pub fee_msat: u64,
    pub lock_fee_msat: u64,
    /// Blocks past the usual the notes stay locked at `from` should the
    /// provider never lock to the wallet at `to`.
    pub margin: u32,
    /// The provider, by its URL, and the name it announced, if any.
    pub provider: String,
    pub provider_name: Option<String>,
}

/// How a payment code is paid in notes ([`Wallet::pay_quote`]): `amount`
/// at `hub`, with `fee`, all it costs on top: the hub's, and on a swap
/// bringing notes there first, `swapped` from `swap_from`, the provider's
/// and the lock's.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct PayQuote {
    pub hub: String,
    pub amount_msat: u64,
    pub fee_msat: u64,
    pub swap_from: Option<String>,
    pub swapped_msat: u64,
    /// The swap provider's fee in `fee_msat`, if a swap brings
    /// `swapped_msat` first: one above the usual ([`usual_fee_msat`]) is
    /// said so.
    pub swap_fee_msat: u64,
    /// Whether the wallet trusts `hub`, else only visited it, the payee's
    /// hub proving it is the one their code names: what the swap brings
    /// past the payment stays there, apart ([`Wallet::visited`]).
    pub trusted: bool,
    /// The code's reference, sent as the payment's note: a note of the
    /// payer's saying otherwise is refused.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// The code's memo, what the payment is for: shown, never sent.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo: Option<String>,
}

/// A way of paying a payment code ([`Wallet::pay_offers`]): through the
/// swap provider at `provider`, if a swap brings what the wallet lacks at
/// the payee's hub first.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct PayOffer {
    pub provider: Option<String>,
    /// The name it announced itself under, if any.
    pub provider_name: Option<String>,
    pub quote: PayQuote,
}

/// A payment code to show: `text` to share, `qr` to draw, `address`, the
/// plain address on Bitcoin in it, for payers that take no codes, and
/// `silent`, its silent payment address, if a hub trusted finds payments
/// to it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Code {
    pub text: String,
    pub qr: String,
    pub address: Option<String>,
    pub silent: Option<String>,
}

/// What a text scanned or pasted is.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Scanned {
    /// A payment code: to pay, `amount` if it says, and its `reference`
    /// and `memo` if it has them ([`PayQuote`]).
    Code {
        amount_msat: Option<u64>,
        /// Whether it names a hub the wallet trusts, to pay in notes.
        notes: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memo: Option<String>,
    },
    /// A payment code naming no hub the wallet trusts that says where to
    /// reach its hubs: to pay in notes at one, visited, proving it is the
    /// one named, if the owner agrees ([`Wallet::pay_quote`]); `amount`,
    /// `reference` and `memo` if it says.
    Visit {
        amount_msat: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        memo: Option<String>,
    },
    /// An address on Bitcoin, a silent payment address, or a `bitcoin:`
    /// code naming either (the silent payment address first, as
    /// `address`): to pay out to from notes, through a swap provider
    /// ([`Wallet::payout_quote`]), `amount` sat if it says.
    Bitcoin {
        address: String,
        amount: Option<u64>,
    },
    /// A payment handed over, to [`Wallet::receive`].
    Payment,
    /// A Lightning invoice, to pay through a swap provider: what it asks.
    Invoice {
        amount_msat: u64,
        description: Option<String>,
    },
    /// An LNURL-pay code or a Lightning Address, naming `payee`: what it
    /// takes asked of its service ([`Wallet::lnurl_pay`]), then an invoice
    /// of the amount chosen ([`Wallet::lnurl_invoice`]), paid as any.
    Lnurl { payee: String },
    /// A bearer note: money in text, to take ([`Wallet::take_bearer`]) if
    /// the wallet trusts its `hub` (or the owner agrees to trust it).
    /// `amount_msat` is the note's face value, the amount whoever takes it
    /// sees; taking it costs `fee_msat` if the wallet trusts the hub (none
    /// if not: shown once the hub is added), exactly what the sweep works
    /// out of the note's notes and the hub's terms the wallet holds, so
    /// the balance rises by `amount_msat` less `fee_msat`; a hub that
    /// changes its terms before the taking charges what they say then. The
    /// line the taking returns carries the same amount and the fee it
    /// charged. `made_here` if this wallet made it, taking it then
    /// recovering it; `state` as it stands if the wallet knows it. `text`
    /// is the note, as to take it.
    Bearer {
        id: String,
        amount_msat: u64,
        hub: String,
        trusted: bool,
        fee_msat: Option<u64>,
        made_here: bool,
        state: Option<BearerStatus>,
        text: String,
    },
    /// A bearer drop code: a bearer note left encrypted on Nostr `relays`,
    /// fetched only on the owner's word ([`Wallet::open_bearer_drop`]),
    /// which tells those relays this device's address. `text` is the code,
    /// as to fetch it.
    BearerDrop { relays: Vec<String>, text: String },
}

/// What the payee of an LNURL-pay code or a Lightning Address takes, as its
/// service answered ([`Wallet::lnurl_pay`]): handed back as is to ask it for
/// an invoice ([`Wallet::lnurl_invoice`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct LnurlPay {
    /// The Lightning Address, or the service's host.
    pub payee: String,
    /// The least and the most it takes.
    pub min_msat: u64,
    pub max_msat: u64,
    /// What it says is paid for, if it says.
    pub description: Option<String>,
    /// Where its invoices are asked for, and the metadata they commit to.
    pub callback: String,
    pub metadata: String,
}

impl LnurlPay {
    #[cfg(feature = "native")]
    fn of(pay: licash_wallet::LnurlPayRequest) -> Self {
        LnurlPay {
            min_msat: pay.min_msat,
            max_msat: pay.max_msat,
            payee: pay.payee,
            description: pay.description,
            callback: pay.callback,
            metadata: pay.metadata,
        }
    }

    #[cfg(feature = "native")]
    fn request(&self) -> licash_wallet::LnurlPayRequest {
        licash_wallet::LnurlPayRequest {
            callback: self.callback.clone(),
            min_msat: self.min_msat,
            max_msat: self.max_msat,
            metadata: self.metadata.clone(),
            description: self.description.clone(),
            payee: self.payee.clone(),
        }
    }
}

/// A Lightning invoice the wallet asked a swap provider for, to be paid with
/// ([`Wallet::ask_invoice`]), and where it stands.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct LightningInvoice {
    /// Its payment hash, in hex: to follow it by.
    pub hash: String,
    pub hub: String,
    /// What it pays the wallet, in notes.
    pub amount_msat: u64,
    /// The BOLT11 invoice to hand the payer, once its provider made it,
    /// and what it asks of them: `amount_msat` and the provider's fee.
    pub request: Option<String>,
    pub asks_msat: Option<u64>,
    /// Done once its notes are taken.
    pub state: State,
    /// Why it was canceled, or why it waits on its hub, if it does.
    pub reason: Option<String>,
}

/// The notes one line of the history spent, and those it made the
/// wallet's ([`Wallet::notes_of`]), the largest first, and whom those spent
/// paid.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct NotesOf {
    pub spent: Vec<NoteLine>,
    pub made: Vec<NoteLine>,
    /// What those spent pay, part by part: its payee, its hub's fee, and
    /// what the wallet keeps, the notes kept among `made` once made.
    pub paid: Vec<NotesPaid>,
}

/// Part of what the notes a line of the history spent pay.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct NotesPaid {
    pub to: PaidTo,
    pub hub: String,
    pub amount_msat: u64,
}

/// Whom a part of a payment pays.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum PaidTo {
    /// Its payee: a person, a provider, or the hub paying an invoice.
    Payee,
    /// The wallet itself, as payee: notes of the amounts it needs.
    Itself,
    /// Its hub, as its fee.
    Hub,
    /// The wallet, as its change or what a refund returned.
    Kept,
}

/// A note the wallet holds or held.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct NoteLine {
    /// Its identifier at its hub, in hex.
    pub id: String,
    pub hub: String,
    pub amount_msat: u64,
    /// The payment, lock or receipt that made it, in hex.
    pub made_by: String,
    /// Made by a payment of the wallet to itself, a refresh: not a line of
    /// the history.
    pub made_by_itself: bool,
    /// The payment or lock that spends it, in hex, if any.
    pub spent_by: Option<String>,
    /// Whether its hub knows its amount: it was issued in public.
    pub known_to_hub: bool,
    /// Spent by a copy of the wallet, as its hub showed: never here.
    pub gone: bool,
    /// When the wallet got it, in seconds since the Unix epoch.
    pub added_at: i64,
}

/// A payment made.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Paid {
    pub id: String,
    pub amount_msat: u64,
    pub hub: String,
    /// Kept at its hub for the payee to collect there: not yet collected.
    pub kept: bool,
    /// Sent to the payee's mailbox.
    pub delivered: bool,
    /// Else the payment, for the payee to receive by hand.
    pub handover: Option<String>,
    /// Why it was not delivered.
    pub undelivered: Option<String>,
}

/// One line of the wallet's history.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Activity {
    pub id: String,
    pub kind: Kind,
    pub state: State,
    /// Fees aside, in msat whether in notes or on Bitcoin.
    pub amount_msat: u64,
    pub fee_msat: u64,
    /// The hub, or why it failed.
    pub detail: String,
    /// When, in seconds since 1970, if known.
    pub at: Option<i64>,
    /// What it says it was for: the memo of an invoice paid or asked for,
    /// or the note of a payment made or taken.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub memo: Option<String>,
    /// Who paid it, as they proved to this wallet alone: their payment
    /// code, of a payment taken whose note shared it. A contact's if
    /// [`Wallet::contact_of`] finds one.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub from: Option<String>,
    /// The label of the extra code it was paid at ([`Wallet::codes`]),
    /// whence it was paid on to the wallet, its hub's fee taken.
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub code: Option<String>,
    /// The Lightning Address an outgoing Lightning payment was sent to,
    /// as kept by this wallet when it paid: none if not known.
    #[serde(default)]
    #[cfg_attr(feature = "native", uniffi(default = None))]
    pub to: Option<String>,
}

/// An extra code of the wallet ([`Wallet::add_code`]): a code of keys of
/// its own, that no one can tell is the wallet's or another code's.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct ExtraCode {
    /// Its number, from 1: the same code again, from the same seed.
    pub index: u32,
    pub label: String,
    /// When made, in seconds since 1970.
    pub created_at: i64,
    /// The code to show: none while the wallet trusts no hub.
    pub code: Option<Code>,
    /// What it was paid, in how many payments, and the fees of paying it
    /// on to the wallet.
    pub received_msat: u64,
    pub payments: u32,
    pub fees_msat: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Sent,
    Received,
    /// Bitcoin moved to notes.
    Moved,
    /// A coin paid on Bitcoin, not moved yet.
    Onchain,
    /// A Lightning invoice paid through a swap provider.
    Lightning,
    /// Paid over Lightning: an invoice the wallet asked a swap provider for.
    Invoice,
    /// Notes paid out to an address on Bitcoin, through a swap provider.
    Payout,
    /// A recovery contract opened at a hub: what it cost, paid on Bitcoin
    /// from a coin of the wallet's, its price less her reserve, which stays
    /// hers (the whole price if the reserve cannot be told); the rest of
    /// the coin comes back to her.
    Contract,
    /// Notes moved from one of the wallet's hubs to another, through a
    /// swap provider: `amount` reaching the other hub, `fee` on top.
    Swap,
    /// Notes paid to the wallet itself, as their hub knew their amounts
    /// (refreshed), or reshaped: no amount paid away, only a fee. (An amount
    /// paid to the wallet itself when asked is [`Kind::SentToSelf`].)
    Refreshed,
    /// Her part of the coin a recovery contract took, issued to her as
    /// notes at its hub once its funding confirmed: a receipt, by its id.
    /// No longer a line of the history, which tells it in its contract's
    /// (see [`Contract::funded`]): kept for apps that read older answers.
    Funded,
    /// What a recovery contract gave back on Bitcoin as it closed (its
    /// reserve, and any notes it recovered): a coin of the wallet's, by
    /// its outpoint as [`Kind::Onchain`], its `detail` the contract's hub.
    Closed,
    /// A coin sent whole to an address on Bitcoin ([`Wallet::send_coin`]):
    /// by its transaction's id, `amount` what the payee got, `fee` what the
    /// miners did, `detail` the address; pending until the spend is in a
    /// block. The coin it spent stays a line of its own, [`Kind::Onchain`],
    /// done.
    SentOnchain,
    /// A bearer note this wallet made, in the place of the payment that made
    /// it (so no [`Kind::Sent`] line): its `id` that payment's, its `amount`
    /// and `fee` that payment's. Pending while it is made, waits, or is
    /// taken back; done once somebody took it, or it was taken back, which
    /// its `detail` says: `taken back`, else the note's id (see
    /// [`BEARER_TAKEN_BACK`]); failed, `detail` why, if making it failed.
    /// The sweep that brings one back, or that takes another's, is a
    /// [`Kind::Received`] line whose `memo` is [`BEARER_MEMO`] (or
    /// [`BEARER_TAKEN_BACK_MEMO`] for one made here): its `amount` the
    /// note's, its `fee` what taking it cost (the hub's, and what its notes
    /// left unswept), so the balance rose by `amount` less `fee`.
    Bearer,
    /// A payment of an amount to the wallet's own address: nothing left the
    /// wallet but its `fee`, which is what it cost. Told apart from
    /// [`Kind::Refreshed`], which the wallet did for itself (a refresh or a
    /// reshaping).
    SentToSelf,
    /// A balance too small to pay out, given whole to the hub or bridge
    /// that held it ([`Wallet::donate_dust`]): its `amount` what was
    /// given, its `fee` 0, its `detail` the URL of the hub or bridge.
    /// Pending until made; failed if the bridge refused it. One to a hub
    /// is a line per spend, by the payment's id, and has notes; one to a
    /// bridge has none, and its `id` is the donation's.
    DustDonation,
}

/// The `detail` of the line of a bearer note made here and taken back.
pub const BEARER_TAKEN_BACK: &str = "taken back";
/// The `memo` of the line received by taking a bearer note from someone.
pub const BEARER_MEMO: &str = "Bearer note";
/// The `memo` of the line of a coin that came back from a move, taken
/// back by the wallet once its payment was never claimed.
pub const MOVE_REFUND_MEMO: &str = "Came back from a move";
/// The `memo` of the line of a top-up of a bridge account, in place of the
/// note the payment carries, which names the account's key.
pub const BRIDGE_TOP_UP_MEMO: &str = "Bridge top-up";
/// The `memo` of the line received by recovering a bearer note made here.
pub const BEARER_TAKEN_BACK_MEMO: &str = "Bearer note, taken back";

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(rename_all = "snake_case")]
pub enum State {
    Done,
    Pending,
    Failed,
}

/// More of one line of the history ([`Wallet::details`]).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Enum))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Details {
    /// A payment in notes, at `hub`.
    Notes { hub: String },
    /// A coin sent on Bitcoin, whole, to the address `to`: its transaction.
    SentOnchain { to: String, tx: Onchain },
    /// Bitcoin moved to notes: a deposit for notes at `hub`, by its
    /// `hash`, taken by the swap `provider`, at its URL, or by the hub
    /// itself (as before hubs left that to providers).
    Moved {
        hub: String,
        hash: String,
        provider: Option<String>,
        /// What to pay on Bitcoin, the fee of whoever took it in it, and
        /// where, once answered.
        pays: Option<u64>,
        address: Option<String>,
        /// The payment, once made or seen.
        payment: Option<Onchain>,
        /// The confirmations the hub waits for, as it says now: unknown of
        /// a provider's.
        depth: Option<u32>,
        /// The block its payment must confirm by, and the one after which
        /// a payment whose notes were never claimed is the wallet's again.
        fund_by: Option<u32>,
        timeout: Option<u32>,
        /// The transaction taking it back, if one did.
        refund: Option<String>,
        /// What that transaction paid the wallet, once it is seen.
        came_back: Option<u64>,
        /// While a failed move's payment waits to be taken back, the
        /// blocks left until it is.
        refund_blocks: Option<u32>,
        /// Its hub or provider last did not answer, or refused to claim
        /// its coin, as far as the wallet has asked since it opened.
        waiting: bool,
    },
    /// A Lightning invoice paid through `hub`: the `preimage` its payment
    /// bought once paid, or why it was not. Paid by the swap
    /// `provider`, at its URL, for a lock of notes at `hub` that
    /// expires at block `expiry`: a payment it failed returns its notes
    /// only then, `refund_blocks` from the hub's tip while under way.
    Lightning {
        hub: String,
        invoice: String,
        preimage: Option<String>,
        failure: Option<String>,
        provider: String,
        expiry: Option<u32>,
        refund_blocks: Option<u32>,
    },
    /// Paid over Lightning, through `hub`: its `invoice`, once the hub
    /// made it, and what it `asks` of the payer, the hub's fee on top; why
    /// it was canceled, if it was.
    Invoice {
        hub: String,
        invoice: Option<String>,
        asks_msat: Option<u64>,
        failure: Option<String>,
    },
    /// Notes moved from hub `from` to hub `to` through `provider`: the
    /// wallet's lock at `from` once made, the provider's at `to` once made;
    /// why it failed, if it did, the notes locked back once the lock
    /// expires.
    /// Its fee's parts as recorded: the provider's, and the hub's on the
    /// lock, 0 until the lock is made. The block the wallet's lock expires
    /// at, once made: should the move fail, its notes come back then.
    Swap {
        from: String,
        to: String,
        provider: String,
        lock: Option<String>,
        theirs: Option<String>,
        failure: Option<String>,
        provider_fee_msat: u64,
        lock_fee_msat: u64,
        expiry: Option<u32>,
    },
    /// Notes at `hub` paid out to `address`, on Bitcoin, through
    /// `provider`: the transaction of its coin, once the wallet found it,
    /// and of the wallet's claim paying the address, once made; why it
    /// failed, if it did, its notes back once the lock expires. `progress`
    /// tells each step. Its fee's parts as recorded: the provider's (its
    /// coin's miners in it), the claim's miners, and the hub's on the lock,
    /// 0 until the lock is made.
    Payout {
        hub: String,
        provider: String,
        address: String,
        coin: Option<String>,
        claim: Option<String>,
        failure: Option<String>,
        progress: PayoutSteps,
        provider_fee_msat: u64,
        claim_fee: u64,
        lock_fee_msat: u64,
        quoted_amount: u64,
        quoted_claim_fee: u64,
        settlement_known: bool,
    },
    /// A recovery contract opened at `hub`, by its `funding`'s id once
    /// signed: none while it is being opened, or if given up before.
    Contract {
        hub: String,
        funding: Option<String>,
    },
    /// A coin on Bitcoin, output `vout` of `tx`: `change` of the wallet's
    /// own, and `moving`, the transaction spending it, if one is; or
    /// `sent_by`, the id of the send ([`Kind::SentOnchain`]) that spent it,
    /// whole, to an address: then it is no longer the wallet's, and not
    /// moving. Or `contract`: a coin the wallet lists no more, no send
    /// spent, whose block its journal kept: a contract's funding paid with
    /// it. Left out of the JSON where there is none, as before it was.
    Coin {
        tx: Onchain,
        vout: u32,
        change: bool,
        moving: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[cfg_attr(feature = "native", uniffi(default = None))]
        sent_by: Option<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[cfg_attr(feature = "native", uniffi(default = false))]
        contract: bool,
    },
}

/// A transaction on Bitcoin, as far as the wallet looked.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Onchain {
    pub txid: String,
    /// Paid to its miners, if the wallet knows.
    pub fee: Option<u64>,
    /// The block it is in, if in one.
    pub height: Option<u32>,
    /// How many blocks confirm it: 0 while in none.
    pub confirmations: u32,
}

/// One line of the history as JSON, to share for debugging: the line, its
/// [`Details`] and its [`NotesOf`], `null` where not known. It holds its
/// ids, hubs, invoice, address and payer, and its notes' ids: whoever
/// reads it can tell it is this wallet's.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn activity_json(
    activity: Activity,
    details: Option<Details>,
    notes: Option<NotesOf>,
) -> String {
    #[derive(serde::Serialize)]
    struct Export {
        activity: Activity,
        details: Option<Details>,
        notes: Option<NotesOf>,
    }
    let export = Export {
        activity,
        details,
        notes,
    };
    // Of plain data: it cannot fail.
    serde_json::to_string_pretty(&export).unwrap_or_default()
}

/// The block explorer of `network`, to show a transaction at
/// `{explorer}/tx/{txid}`: none for regtest.
#[cfg_attr(feature = "native", uniffi::export)]
pub fn explorer(network: Network) -> Option<String> {
    match network {
        Network::Bitcoin => Some("https://mempool.space".into()),
        Network::Signet => Some("https://mempool.space/signet".into()),
        Network::Mutinynet => Some("https://mutinynet.com".into()),
        Network::Regtest => None,
    }
}

/// How far the app's Tor client is in connecting to the Tor network.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct TorStatus {
    /// Of the way, 0 to 100.
    pub percent: u8,
    /// Whether it can carry what the wallet sends.
    pub ready: bool,
    /// What it is doing.
    pub summary: String,
    /// Why it seems stuck, if it does.
    pub blocked: Option<String>,
}

/// How far looking for payments on Bitcoin got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "native", derive(uniffi::Record))]
pub struct Scan {
    /// The wallet's first block, where looking started: 0 if unknown.
    pub from: u32,
    /// The next block to look in.
    pub next: u32,
    /// The chain's height, as far as it could look: behind the light
    /// client's while the hubs' tweaks are.
    pub height: u32,
    /// Whether a hub's tweaks were used: without, only the fallback
    /// addresses and the coins held are looked for.
    pub tweaks: bool,
    /// The coins found, and their worth.
    pub found: u32,
    pub found_value: u64,
}
