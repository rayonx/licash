//! The hub's side of openings: its [`Offer`], each opening kept in
//! the hub's database, F funded and signed by its node's wallet, and the
//! routes a holder reaches it at ([`router`]).
//!
//! Each opening is one machine, stepped by one task at a time. A step is
//! stored before its effects run, and an effect's result (F funded, F
//! signed) is stored as the step it feeds: the holder sending a message
//! again gets the answer the stored machine gives ([`Hub::pending`]), and
//! effects cut short by a restart run again then.

mod chain;
mod dispute;
mod fold;
#[cfg(feature = "forced-disputes")]
mod forced;
mod funded;
mod node;
mod outputs;
mod prover;
mod remote;
mod renting;
mod responses;
mod run;
mod setups;
mod standby;
mod store;
pub mod terms;
mod vigil;
mod witness;

pub use standby::{ACTED as STANDBY_ACTED, RESTORED as STANDBY_RESTORED};
pub use witness::{superseded, Leadership, Witnesses, INSTANCE_FILE, SUPERSEDED_FILE};

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{bail, ensure, Context as _, Result};
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path as UrlPath, Query, Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::Router;
pub use dispute::{Claims, Evidencer, Found, LockCheckpoints, Played};
pub use fold::FoldLedger;
pub use funded::{Declined, FundedIssue, Issuer, FUNDED_DEPTH};
pub use outputs::Reads;
pub use renting::{rent_test, Config as RentConfig, GPUS as RENT_GPUS, MARKETS as RENT_MARKETS};
/// How the hub tells its operator what needs them ([`Openings::alert_with`]).
pub type Alert = dyn Fn(&str) + Send + Sync;

/// Binds the deposit paid to a script to a contract, whose default pays it
/// the reserve, the hub keeping a fee of it, timing out at a height:
/// `(script, contract, reserve, fee, timeout)`. Refused, with why, unless
/// it is the hub's, asked for just so.
pub type Closer = dyn Fn(&[u8], [u8; 32], u64, u64, u32) -> Result<(), String> + Send + Sync;

/// Gives up the deposit bound to a contract whose opening was given up,
/// unless a payment was seen for it.
pub type Releaser = dyn Fn(&[u8; 32]) + Send + Sync;
use futures_util::StreamExt;
use licash::chain::Checkpoint;
use licash::note::Keyset;
use licash::spend::ChainProfile;
use licash_chain_client::Source;
pub use licash_contract::opening::HubPhase;
use licash_contract::opening::{Context, Hub, Trust};

use crate::{
    setup::{SETUP, SETUP_PAID, SETUP_PART},
    Frame, Offer, EVIDENCE, FOLD, FOLD_CLAIM, FOLD_SIGN, FUNDED, INSTANCE, MAX_BODY, OPEN, PROOF,
    QUOTE, STEP,
};
use store::Store;
use terms::{Range, Timing};

/// The most openings short of the hub's signatures at once.
pub const MAX_UNDER_WAY: usize = 16;

/// The most contracts live at once by default: signed and not ended, or
/// under way. Past half of them, the hub's fee doubles at each eighth more
/// ([`terms::step`]), so that the half it can prove the exits of at once
/// with room to spare pays for the hardware the rest need. Sized for a
/// prover with a GPU; [`Openings::limit_live`] sets another.
pub const MAX_LIVE: usize = 32;

/// The most openings signed whose F is in no block, as the responder last
/// saw, before new ones are refused: each holds coins of the hub's locked
/// until it confirms or is made never to (a day after the hub first saw
/// it unconfirmed).
pub const MAX_UNFUNDED: usize = 16;

/// The most steps of openings and instances built at once. Each takes
/// hundreds of MB, and anyone may start an opening (a confirmed coin is all
/// it asks): one at a time bounds the hub's memory, the others waiting
/// their turn (answered 202 meanwhile).
pub const HEAVY: usize = 1;

/// How long an opening short of the hub's signatures may wait for the
/// holder's next message before it is given up, its coins freed.
pub const IDLE: Duration = Duration::from_secs(3_600);

/// How long after an opening was given up ([`IDLE`]) the hub refuses a new
/// one on the same deposit: an opening under way holds one of the
/// [`MAX_UNDER_WAY`] places, so a coin's owner opening and leaving her
/// openings idle holds one only an hour in seven with each coin.
pub const COOLDOWN: Duration = Duration::from_secs(6 * 3_600);

/// How deep a block is buried before the hub's header chain takes it: a
/// batch proven is of the chain as it was, and one that a reorg takes back
/// is a chain cut back, its receipts with it (`chain::HubChain`).
const CHAIN_BURY: u32 = 6;

/// How many blocks below the checkpoint of the first contract the hub's header
/// chain starts.
const CHAIN_START_BELOW: u32 = 144;

/// How long a request waits for its step before answering 202.
const WAIT: Duration = Duration::from_secs(20);

/// How long a request to the openings' routes may take, its body read.
const REQUEST_TIME: Duration = Duration::from_secs(300);

/// How long an instance's upload may take, its body read and stepped: 25
/// MB over Tor from a phone, at 15 KB/s at worst.
const INSTANCE_TIME: Duration = Duration::from_secs(30 * 60);

/// How long an instance's upload may go without a byte arriving: a stalled
/// one is cut and frees its places. Slow progress (15 KB/s) is no stall.
const INSTANCE_IDLE: Duration = Duration::from_secs(60);

/// How many instance uploads are taken at once, for all openings: two
/// holders of [`INSTANCE_PER_OPENING`] each.
const INSTANCE_SLOTS: usize = 6;

/// How many instance uploads of one opening are taken at once: a holder
/// uploads three at a time, so a fourth is a duplicate or an abuse.
const INSTANCE_PER_OPENING: usize = 3;

/// How long a part of a holder's setup may take to upload: 3.2 GB at 40
/// kB/s at worst (over Tor).
const SETUP_TIME: Duration = Duration::from_secs(24 * 3600);

/// The most bytes of a request about a contract opened (a fold, her
/// evidence, a proof): a nonce, a signature, a claim's filing, whose
/// publication a contract bounds (64 kB of the hub's terms), with room to
/// spare. One larger is refused unread past it.
const SMALL_BODY: usize = 256 << 10;

/// The most bytes of an opening's first request: her Open (some hundred
/// bytes) and the quote it takes (some tens of thousands).
const OPEN_BODY: usize = 1 << 20;

/// The most bytes of an opening's next message: her commitment and her
/// openings grow with its instances, each about 2.3 MB at the 78 of the
/// hub's terms and some 4 MB at [`licash_contract::MAX_INSTANCES`].
/// Her instances, larger, are uploaded apart ([`INSTANCE`]).
const STEP_BODY: usize = 16 << 20;

/// How long a small request's body ([`SMALL_BODY`]) may take to arrive.
const SMALL_BODY_TIME: Duration = Duration::from_secs(30);

/// How many small requests' bodies a route reads at once: before one of
/// its few places to be answered is taken, so that clients stalling their
/// bodies keep none of those.
const SMALL_READING: usize = 32;

/// How long a small request whose body arrived waits for a place to be
/// answered in.
const SMALL_WAIT: Duration = Duration::from_secs(5);

/// How many openings' first requests ([`OPEN_BODY`] each) are read at
/// once, and their next messages ([`STEP_BODY`], 192 MB at most): more
/// than a source has contract requests in flight (the hub's 8), so that
/// one stalling its bodies takes neither all of these nor any place to be
/// answered in.
const OPEN_READING: usize = 16;
const STEP_READING: usize = 12;

/// A hub's openings, with its node, whose wallet funds and signs F.
pub struct Openings {
    data: PathBuf,
    store: Mutex<Store>,
    /// The chain followed: its tip, checkpoints and fee rates, and
    /// broadcasting.
    source: Source,
    /// The node whose wallet funds and signs F, and locks its coins.
    wallet: Source,
    /// The wallet new contracts pay the hub's share to, if another than
    /// `wallet` ([`Openings::pay_out_to`]).
    payout: std::sync::OnceLock<Source>,
    /// Optional external `ord` indexer for Runes UTXO selection and verification.
    ord: std::sync::OnceLock<crate::ord::OrdClient>,
    /// Public Rune denomination advertised in `/info` when Runes mode is enabled.
    rune_asset: std::sync::OnceLock<licash_api::RuneAsset>,
    keyset: Keyset,
    trust: Trust,
    /// Its terms: set once, with the work they ask
    /// ([`Openings::ask_work`]).
    timing: std::sync::RwLock<Timing>,
    /// The openings a task is stepping.
    busy: Mutex<HashSet<[u8; 32]>>,
    /// The deposits new openings are started on, each with its opening's
    /// id: at most [`MAX_UNDER_WAY`], from the check of a deposit to the
    /// end of its task ([`Openings::reserve`]).
    reserved: Mutex<HashMap<bitcoin::OutPoint, [u8; 32]>>,
    /// A permit for each step or instance built at once: [`HEAVY`].
    heavy: Arc<tokio::sync::Semaphore>,
    /// Held from funding an F to locking its coins: no two take the same.
    funding: tokio::sync::Mutex<()>,
    /// The responder's caches.
    watch: dispute::Watch,
    /// Where the responder finds its evidence against a filing.
    evidencer: std::sync::OnceLock<Arc<Evidencer>>,
    /// Where the responder retires the notes a filing names.
    claims: std::sync::OnceLock<Arc<Claims>>,
    /// Where a fold finds whether the notes of her claim are open to it,
    /// and retires them.
    fold_ledger: std::sync::OnceLock<Arc<FoldLedger>>,
    /// Where her funded notes are issued ([`Openings::issue_with`]).
    issuer: std::sync::OnceLock<Arc<Issuer>>,
    /// Where the deposit her default pays her reserve to is bound to the
    /// contract ([`Openings::close_with`]).
    closer: std::sync::OnceLock<(Arc<Closer>, Arc<Releaser>)>,
    /// The ledger's lock checkpoints, which new contracts open on.
    checkpoints: std::sync::OnceLock<LockCheckpoints>,
    /// The prover of the hub's statement: none where proofs are the mock
    /// authority's.
    prover: Option<prover::Prover>,
    /// What the operator is told of the hub's header chain, once there is a
    /// way to tell them, and again only when it changes.
    chain_told: Mutex<Option<String>>,
    /// The live contracts under a holder's own setup not ready here, found
    /// at startup ([`Openings::check_own_setups`]): told the operator once
    /// there is a way to.
    setups_told: Mutex<Vec<String>>,
    /// The machines it rents to prove, if its operator configured markets
    /// ([`Openings::rent_provers`]).
    renting: std::sync::OnceLock<Arc<renting::Renting>>,
    /// Why renting did not start: told the operator once there is a way.
    rent_told: Mutex<Option<String>>,
    /// The hub's header chain, which contracts of a graph that reads their
    /// exit on it are quoted on and proven with: none where the program
    /// trusted reads every header.
    chain: Option<Arc<chain::HubChain>>,
    /// How the operator is told what needs them.
    alert: std::sync::OnceLock<Arc<Alert>>,
    /// The claims given no response this round, for want of the prover.
    withheld: Mutex<Vec<String>>,
    /// Whether more contracts are open than its prover can contest the
    /// exits of at once, as last told.
    over_capacity: std::sync::atomic::AtomicBool,
    /// The error each contract last failed to play with, told once.
    failing: Mutex<HashMap<[u8; 32], String>>,
    /// Whether [`MAX_UNFUNDED`] was told reached, not since left.
    unfunded_full: std::sync::atomic::AtomicBool,
    /// The most contracts live at once: [`MAX_LIVE`] unless set.
    max_live: std::sync::atomic::AtomicUsize,
    /// The step of the surcharge last told, one past [`terms::MAX_STEP`]
    /// once full: told again only as it rises.
    load_told: std::sync::atomic::AtomicU32,
    /// Each contract's fold offered, until its holder signs or asks again.
    folds: Mutex<HashMap<[u8; 32], dispute::PendingFold>>,
    /// The responder's health, told the operator as it changes.
    vigil: Mutex<vigil::Vigil>,
    /// Its round under way, watched for one not returning.
    rounds: vigil::Rounds,
    /// What the node's wallet last said it holds, in sat: what it lends
    /// from ([`Timing::lendable`]). None until it says.
    funds: Mutex<Option<u64>>,
    /// Whom the hub writes each one-time answer to before it signs it
    /// ([`Openings::witnessed_by`]): until told, it signs no contract.
    witnesses: std::sync::OnceLock<Witnesses>,
    /// A standby's, its steps deferred ([`Openings::defer_as_standby`]).
    deferral: standby::Deferral,
    /// The holders' own setups it keeps, if it opens contracts under them
    /// ([`Openings::open_own_setups`]).
    setups: std::sync::OnceLock<Arc<setups::Setups>>,
    /// Releases the spends that pay for them ([`Openings::pay_setups_with`]).
    setup_payer: std::sync::OnceLock<Arc<SetupPayer>>,
}

/// How full the hub's contracts are ([`Openings::load`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Load {
    /// Contracts live: signed and not ended, or under way.
    pub live: usize,
    /// The most it opens ([`Openings::limit_live`]).
    pub max: usize,
    /// The step its fee is surcharged at ([`terms::step`]): none once
    /// full.
    pub step: Option<u32>,
}

/// One responder poll. A bad opening never hides the others; errors are
/// also logged with the opening id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResponseRound {
    /// Openings whose exit the hub contested or settled: a response, an
    /// assertion, an answer to a challenge, a reclaimed slot.
    pub answered: usize,
    /// Openings whose payout outputs of the hub's it swept to its wallet.
    pub swept: usize,
    /// Contracts it ended by default at their close.
    pub closed: usize,
    pub failed: usize,
}

/// Why a request was not answered with frames.
#[derive(Debug)]
pub struct Refused {
    pub status: StatusCode,
    pub reason: String,
}

impl Refused {
    pub(crate) fn bad(reason: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            reason: format!("{reason:#}"),
        }
    }

    /// A quote the hub no longer makes: 409, for her to ask again.
    pub(crate) fn stale(reason: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            reason: format!("{reason:#}"),
        }
    }

    pub(crate) fn unavailable(reason: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            reason: format!("{reason:#}"),
        }
    }
}

/// Releases the spend of a holder's payment for her setup (the first
/// argument), told the fee due for it in sat (the second): the spend's
/// proposal, if it pays the hub that much beyond its own fee.
pub type SetupPayer = dyn Fn(&licash_api::Release, u64) -> Result<[u8; 32], Refused> + Send + Sync;

/// A hub that opens no contract under a holder's own setup: 404.
fn no_setups() -> Refused {
    Refused {
        status: StatusCode::NOT_FOUND,
        reason: "this hub opens no contract under a setup of hers".into(),
    }
}

/// What a message is answered with.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    Frames(Vec<Frame>),
    /// Still working on it: send it again later.
    Working,
}

/// How many openings in `data` the hub signed: a hub run without its
/// contracts warns of them. Nothing is made in `data`.
pub fn signed(data: &Path) -> Result<u64> {
    Store::signed(data)
}

/// How many openings in `data` the hub signed started while it charged
/// less, in some fee, than `fees`, what it charges now: their holders
/// agreed to no more, and pay it nothing until they agree to these
/// ([`Openings::charging`]). Those started before what it charged was
/// kept are not counted. Nothing is made in `data`.
pub fn opened_for_less(data: &Path, fees: &licash_api::Fees) -> Result<u64> {
    let charged = Store::charged(data)?;
    Ok(charged.iter().filter(|was| fees.above(was)).count() as u64)
}

/// An opening as the hub's operator sees it ([`openings`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    pub id: [u8; 32],
    /// How far it went.
    pub phase: Option<HubPhase>,
    /// Opened under mock proofs: it protects nothing.
    pub mock: bool,
    /// The hub signed F: the contract may stand, and is never given up.
    pub signed: bool,
    /// Given up short of the hub's signatures, its coins freed.
    pub abandoned: bool,
    /// Seconds since 1970.
    pub created_at: u64,
    pub updated_at: u64,
    /// Its terms, unchecked: none if its stored state does not read.
    pub terms: Option<Terms>,
}

/// What an opening's stored state says of it ([`Hub::peek`]), unchecked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    /// The most of the holder's notes it protects, in sat.
    pub cap: u64,
    /// The height its graph closes at, which ends the contract.
    pub close: u32,
    /// The hub's fee for it, in sat.
    pub fee: u64,
    /// Her reserve, from her deposit, in sat.
    pub reserve: u64,
    /// The value its graph holds, in sat: its collateral, and her reserve.
    pub graph: u64,
    /// F's id, from the hub's commitment to F on.
    pub funding: Option<bitcoin::Txid>,
}

/// The openings in `data`, oldest first, read only: none if no opening
/// was ever stored there. Their secrets stay in their states.
pub fn openings(data: &Path) -> Result<Vec<Summary>> {
    let rows = Store::listed(data)?;
    Ok(rows
        .into_iter()
        .map(|row| Summary {
            id: row.id,
            phase: HubPhase::ALL.get(usize::from(row.phase)).copied(),
            mock: row.mock,
            signed: row.irrevocable,
            abandoned: row.abandoned,
            created_at: row.created_at.max(0) as u64,
            updated_at: row.updated_at.max(0) as u64,
            terms: [store::FORMAT, store::OWN_KEY]
                .contains(&row.format)
                .then(|| peek(&row.state))
                .flatten(),
        })
        .collect())
}

fn peek(state: &[u8]) -> Option<Terms> {
    let peek = Hub::peek(state).ok()?;
    let p = peek.base.parts();
    Some(Terms {
        cap: u64::from(p.cap),
        close: p.graph.close_height,
        fee: p.fees.opening_fee_quote,
        reserve: p.graph.reserve_alice,
        graph: p.graph_value().ok()?,
        funding: peek.funding.map(|tx| tx.compute_txid()),
    })
}

impl Openings {
    /// The openings in `data`, opened under `keyset` and funded by the
    /// wallet of the node `source` names (its JSON-RPC), as
    /// [`Openings::with_wallet`].
    pub async fn new(data: &Path, source: Source, keyset: Keyset) -> Result<Arc<Self>> {
        Self::with_wallet(data, source.clone(), source, keyset, terms::RANGE).await
    }

    /// The openings in `data` on the chain `source` follows, opened under
    /// `keyset` and funded by the node's wallet `wallet` names (its
    /// JSON-RPC, as `http://host:port/wallet/NAME`), which may be another
    /// node's on the same network. Holders choose their terms within
    /// `range`. Refused on a network
    /// the hub has no terms or programs for: [`Timing::of`],
    /// [`crate::trust`].
    pub async fn with_wallet(
        data: &Path,
        source: Source,
        wallet: Source,
        keyset: Keyset,
        range: Range,
    ) -> Result<Arc<Self>> {
        let profile: ChainProfile = source.profile().await?;
        let trust = crate::trust(profile)?;
        let timing = Timing::of(profile, range)?;
        // Not fatal: a node may load its wallet after the hub starts. F
        // goes unfunded, and its openings given up, until it does. Fatal
        // on another network: no F it funds could be the chain's.
        match wallet.profile().await {
            Ok(theirs) => ensure!(
                theirs == profile,
                "the contracts' wallet, {wallet}, is on {theirs}, the chain on {profile}"
            ),
            Err(e) => tracing::warn!("the contracts' wallet, {wallet}: {e:#}"),
        }
        let store = Store::open(data)?;
        refuse_unreadable(&store, data)?;
        // The chain program's headers are the hub's, kept from the first
        // contract's checkpoint.
        let mut chain_told = None;
        let chain = match trust.chained {
            Some(program) => {
                let (chain, told) = chain::HubChain::open(data, program, profile)?;
                chain_told = told
                    .map(|why| format!("a receipt of the hub's header chain is not kept: {why}"));
                Some(Arc::new(chain))
            }
            None => None,
        };
        let openings = Arc::new(Self {
            data: data.to_owned(),
            store: Mutex::new(store),
            source,
            wallet,
            payout: std::sync::OnceLock::new(),
            ord: std::sync::OnceLock::new(),
            rune_asset: std::sync::OnceLock::new(),
            keyset,
            trust,
            timing: std::sync::RwLock::new(timing),
            busy: Mutex::new(HashSet::new()),
            reserved: Mutex::default(),
            heavy: Arc::new(tokio::sync::Semaphore::new(HEAVY)),
            funding: tokio::sync::Mutex::new(()),
            watch: dispute::Watch::default(),
            evidencer: std::sync::OnceLock::new(),
            claims: std::sync::OnceLock::new(),
            fold_ledger: std::sync::OnceLock::new(),
            issuer: std::sync::OnceLock::new(),
            closer: std::sync::OnceLock::new(),
            checkpoints: std::sync::OnceLock::new(),
            prover: (!trust.mock).then(|| {
                let before = crate::programs_before(profile);
                let spacing = prover::spacing(profile);
                let chain = chain.clone().zip(trust.chained);
                prover::Prover::start(data, trust.program, before, spacing, chain)
            }),
            chain,
            chain_told: Mutex::new(chain_told),
            setups_told: Mutex::default(),
            renting: std::sync::OnceLock::new(),
            rent_told: Mutex::default(),
            alert: std::sync::OnceLock::new(),
            withheld: Mutex::default(),
            over_capacity: Default::default(),
            failing: Mutex::default(),
            unfunded_full: Default::default(),
            max_live: std::sync::atomic::AtomicUsize::new(MAX_LIVE),
            load_told: Default::default(),
            folds: Mutex::default(),
            vigil: Mutex::new(vigil::Vigil::new(profile)),
            rounds: vigil::Rounds::new(),
            funds: Mutex::new(None),
            witnesses: std::sync::OnceLock::new(),
            deferral: Default::default(),
            setups: std::sync::OnceLock::new(),
            setup_payer: std::sync::OnceLock::new(),
        });
        if let Err(e) = openings.learn_funds().await {
            tracing::warn!("contracts need the node's wallet, to fund F: {e:#}");
        }
        // A node restarted forgets the coins it locked without persisting.
        let locked = openings.store().locked()?;
        openings.relock_coins(&locked).await;
        Ok(openings)
    }

    /// Write each one-time answer to `witnesses` before signing it, and
    /// enroll each contract in them before signing its funding: until
    /// told, the hub signs neither. Refused where [`Witnesses::admit`]
    /// refuses them. Set once.
    pub async fn witnessed_by(&self, witnesses: Witnesses) -> Result<()> {
        let profile: ChainProfile = self.source.profile().await?;
        witnesses.admit(profile, &self.data)?;
        self.witnesses
            .set(witnesses)
            .map_err(|_| anyhow::anyhow!("the hub's witnesses are set already"))
    }

    /// Which copy of the hub leads, as its witnesses say now
    /// ([`Witnesses::leadership`]).
    pub async fn leadership(&self) -> Result<Leadership> {
        self.witnesses()?.leadership(&self.data).await
    }

    /// Take the contracts over for this copy of the hub
    /// ([`Witnesses::take_over`]): the epoch taken.
    pub async fn take_over(&self) -> Result<u64> {
        self.witnesses()?.take_over(&self.data).await
    }

    /// Until another copy of the hub takes the contracts over, as its
    /// witnesses say, asked every `every`: then the epoch it took. Not
    /// known (a witness unreachable), it goes on as it led, as signing
    /// stops anyway.
    pub async fn lead_until_superseded(self: Arc<Self>, every: Duration) -> u64 {
        loop {
            match self.leadership().await {
                Ok(Leadership::Superseded(epoch)) => return epoch,
                Ok(_) => {}
                Err(e) => tracing::warn!("which copy of the hub leads: {e:#}"),
            }
            tokio::time::sleep(every).await;
        }
    }

    fn witnesses(&self) -> Result<&Witnesses> {
        self.witnesses.get().context(
            "the hub has no contract witnesses configured (--contracts-witness, or \
             --contracts-witnesses none): it signs no contract",
        )
    }

    /// Whether the hub never signed a funding nor a one-time answer, as its
    /// database tells: on which a witness set is sealed as its first.
    fn never_signed(&self) -> Result<bool> {
        Ok(self.store().never_signed()? && responses::Responses::open(&self.data)?.is_empty()?)
    }

    /// Pay the hub's share of each contract opened from now on to a new
    /// script of the wallet `wallet` names (its JSON-RPC, as
    /// [`Openings::with_wallet`] takes one), rather than of the wallet that
    /// funds F: one that watches a descriptor whose keys are kept offline,
    /// so that what contracts return at their close, their fold or a
    /// default is out of reach of this host. Contracts opened before pay
    /// the script they were signed with; fee coins' change, the outputs a
    /// dispute leaves the hub and coins spent back stay with the funding
    /// wallet, which signs for them. Set once.
    ///
    /// Refused on another network than the chain's. A wallet that does not
    /// answer is not fatal, as the funding wallet's: no contract opens
    /// until it gives a script, and none is ever paid to the funding
    /// wallet instead.
    pub async fn pay_out_to(&self, wallet: Source) -> Result<()> {
        let profile: ChainProfile = self.source.profile().await?;
        match wallet.profile().await {
            Ok(theirs) => ensure!(
                theirs == profile,
                "the contracts' payout wallet, {wallet}, is on {theirs}, the chain on {profile}"
            ),
            Err(e) => tracing::warn!("the contracts' payout wallet, {wallet}: {e:#}"),
        }
        let info: Result<serde_json::Value> =
            wallet.rpc("getwalletinfo", serde_json::json!([])).await;
        match info {
            Ok(info) if info["private_keys_enabled"].as_bool() != Some(false) => tracing::warn!(
                "the contracts' payout wallet, {wallet}, holds private keys: what contracts \
                 return is only out of this host's reach in a wallet that watches a \
                 descriptor (createwallet with disable_private_keys)"
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!("the contracts' payout wallet, {wallet}: {e:#}"),
        }
        tracing::info!(%wallet, "new contracts pay the hub's share to another wallet");
        let _ = self.payout.set(wallet);
        Ok(())
    }

    /// Rent machines on GPU marketplaces to prove when the hub's own prover
    /// is not enough or not there (docs/hub.md, "Rented provers"), as
    /// `config` says: after [`Openings::scale_proofs`], before
    /// [`Openings::alert_with`]. A configuration refused is an error; a
    /// renting that does not start otherwise is told the operator, the
    /// hub proving on its own.
    pub async fn rent_provers(&self, config: RentConfig) -> Result<()> {
        config.check()?;
        let Some(prover) = &self.prover else {
            tracing::warn!("proofs are the mock authority's: no machine is rented to prove");
            return Ok(());
        };
        prover.check_renting()?;
        match renting::Renting::start(&self.data, &config, prover.clone()).await {
            Ok(renting) => {
                let _ = self.renting.set(renting);
            }
            Err(e) => {
                let message = format!(
                    "renting machines to prove did not start, the hub proves on its own: {e:#}"
                );
                tracing::error!("{message}");
                *self
                    .rent_told
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(message);
            }
        }
        Ok(())
    }

    /// Scale the prover's estimate of each proof by `by`, as openings are admitted
    /// ([`Openings::open`]) and as claims are responded to: above 1 for a
    /// prover slower than its benchmark says, below 1 for one that proves
    /// with machines its operator rents when it needs them, or to admit
    /// more contracts than it can be sure to defend at once. 1 unless
    /// told; set once.
    pub fn scale_proofs(&self, by: f64) -> Result<()> {
        ensure!(by.is_finite() && by > 0.0, "a proof scale of {by}: above 0");
        if let Some(prover) = &self.prover {
            prover.scale(by);
        }
        Ok(())
    }

    /// Charge `fee` sat for an opening, before its surcharge, in the
    /// contracts quoted from now on ([`Timing::with_opening_fee`]),
    /// [`terms::OPENING_FEE`] unless told.
    pub fn charge_opening(&self, fee: u64) {
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        *timing = timing.with_opening_fee(fee);
    }

    /// Open contracts under their holders' own Groth16 setups, for `fee`
    /// sat more than its fee ([`Timing::with_own_setup_fee`]): it takes
    /// their uploads ([`crate::setup`]), checks them and tests them with
    /// its prover, in `setups/` of its data, which a standby is to have
    /// too. Refused under the mock authority, which proves nothing. Set
    /// once.
    pub fn open_own_setups(&self, fee: u64) -> Result<()> {
        let Some(prover) = &self.prover else {
            bail!("a hub under the mock authority opens no contract under a setup of hers");
        };
        let setups = setups::Setups::start(&self.data)?;
        prover.test_setups(setups.clone());
        ensure!(
            self.setups.set(setups).is_ok(),
            "the holders' setups opened twice"
        );
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        *timing = timing.with_own_setup_fee(Some(fee));
        Ok(())
    }

    /// That the hub defends each live contract under its holder's own
    /// setup: refused to start on one with no setups taken (without
    /// `--contracts-own-setup-fee`), whose every claim would go unanswered,
    /// found only as one is made; a setup not ready said of each.
    pub fn check_own_setups(&self) -> Result<()> {
        let live = self.store().live_own_key()?;
        if live.is_empty() {
            return Ok(());
        }
        let ids: Vec<_> = live.iter().map(|(id, _)| crate::hex_id(id)).collect();
        let Some(setups) = self.setups.get() else {
            bail!(
                "{} signed contracts live under their holders' own setups ({}), which this \
                 hub proves only under them: give --contracts-own-setup-fee (its setups/ \
                 with them, at a standby too)",
                ids.len(),
                ids.join(", ")
            );
        };
        let mut told = Vec::new();
        for (id, state) in live {
            let message = match Hub::peek(&state) {
                Ok(peek) => {
                    let digest = peek.base.parts().recipe.setup;
                    if setups.ready(&digest).is_some() {
                        continue;
                    }
                    format!(
                        "contract {} is live under its holder's own setup {}, not ready here \
                         ({:?}): none of its claims is answered until it is (setups/ of the \
                         hub it was opened at)",
                        crate::hex_id(&id),
                        hex::encode(digest),
                        setups.status(&digest)
                    )
                }
                Err(e) => format!(
                    "contract {} is live under its holder's own setup, its state unread: {e:#}",
                    crate::hex_id(&id)
                ),
            };
            tracing::error!("{message}");
            told.push(message);
        }
        *self
            .setups_told
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = told;
        Ok(())
    }

    /// The key of her setup `digest`, if the hub holds it ready.
    fn own_key(&self, digest: &[u8; 32]) -> Option<lichen_babe::sp1::Key> {
        self.setups.get()?.ready(digest)
    }

    /// Its terms now, of a contract under her own setup `setup` (its
    /// digest) if named: refused unless the hub holds it ready.
    fn terms_for(&self, setup: Option<[u8; 32]>) -> Result<Timing, Refused> {
        let Some(digest) = setup else {
            return Ok(self.timing());
        };
        let (Some(setups), Some(terms)) = (self.setups.get(), self.timing().own_setup()) else {
            return Err(Refused::bad(
                "this hub opens no contract under a setup of hers",
            ));
        };
        match setups.ready(&digest) {
            Some(_) => Ok(terms),
            None => Err(Refused::bad(format!(
                "her setup {} is not ready here: {:?}",
                hex::encode(digest),
                setups.status(&digest)
            ))),
        }
    }

    /// The [`crate::setup::Status`] of her setup `digest` here.
    pub fn setup_status(&self, digest: &[u8; 32]) -> Result<crate::setup::Status, Refused> {
        let setups = self.setups.get().ok_or_else(no_setups)?;
        Ok(setups.status(digest))
    }

    /// Take the spend `release` as the payment for her setup `digest`: the
    /// hub's fee for her own setup at least, beside the fee of the spend
    /// (`pay_setups_with`'s ledger), which the hub then releases. Refused
    /// without releasing it if it pays less. One spend pays one setup, for
    /// one check (`setups::Setups::pay`). A setup paid for already is told
    /// so, nothing released. Its status after.
    pub async fn pay_setup(
        &self,
        digest: [u8; 32],
        release: licash_api::Release,
    ) -> Result<crate::setup::Status, Refused> {
        let setups = self.setups.get().ok_or_else(no_setups)?.clone();
        let fee = self.timing().own_setup_fee().ok_or_else(no_setups)?;
        let payer = self.setup_payer.get().cloned();
        let payer = payer.ok_or_else(|| Refused::unavailable("the hub takes no payment"))?;
        if !setups.paid(&digest) {
            let spend = tokio::task::spawn_blocking(move || payer(&release, fee));
            let spend = spend.await.map_err(Refused::unavailable)??;
            setups.pay(&digest, &spend)?;
        }
        Ok(setups.status(&digest))
    }

    /// Release the spends that pay for her setups through `f` from now on:
    /// without, none is paid for. Told the spend and the fee due in sat,
    /// it answers the spend's proposal once released, if it pays the hub
    /// that fee beyond its own, else refused and not released.
    pub fn pay_setups_with(&self, f: Arc<SetupPayer>) {
        let _ = self.setup_payer.set(f);
    }

    /// Keep `body`, part `part` of her setup `digest`, its `length` bytes
    /// said (`Setups::admit`): its status after.
    pub async fn keep_setup(
        &self,
        digest: [u8; 32],
        part: crate::setup::Part,
        length: Option<u64>,
        body: axum::body::Body,
    ) -> Result<crate::setup::Status, Refused> {
        let setups = self.setups.get().ok_or_else(no_setups)?;
        // Its room promised until it is kept or refused.
        let _promised = setups.admit(&digest, part, length)?;
        let length = length.unwrap_or(0);
        setups.keep(digest, part, length, body).await
    }

    /// Ask `depth` blocks of work on top of a request's response in the
    /// contracts quoted from now on ([`Timing::with_work_depth`]), the
    /// network's floor unless told: those open already keep theirs.
    pub fn ask_work(&self, depth: u32) -> Result<()> {
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        *timing = timing.with_work_depth(depth)?;
        Ok(())
    }

    /// Quote the windows of a recovery without the hub `windows` chooses
    /// in the contracts quoted from now on ([`Timing::with_windows`]),
    /// each its network's unless chosen: those open already keep theirs.
    pub fn choose_windows(&self, windows: terms::Windows) -> Result<()> {
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        *timing = timing.with_windows(windows)?;
        Ok(())
    }

    /// Configure Bitcoin Runes collateral backed by an external `ord` server.
    ///
    /// Validates `rune` against the hub's maximum offered contract cap so no
    /// offered quote can overflow `u128` subunits for high-divisibility Runes.
    pub fn with_runes(
        &self,
        ord: crate::ord::OrdClient,
        rune: licash::rune::RuneTerms,
        asset: licash_api::RuneAsset,
    ) -> Result<()> {
        rune.validate()?;
        anyhow::ensure!(
            asset.divisibility <= licash::rune::MAX_DIVISIBILITY,
            "rune divisibility {} exceeds protocol max {}",
            asset.divisibility,
            licash::rune::MAX_DIVISIBILITY
        );
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        let max_cap = timing.range().max_cap;
        rune.subunits(max_cap).with_context(|| {
            format!(
                "rune {} unit_subunits={} overflows u128 at hub max_cap={max_cap}",
                asset.spaced_rune, rune.unit_subunits
            )
        })?;
        let _ = self.ord.set(ord);
        let _ = self.rune_asset.set(asset);
        *timing = timing.with_rune(rune);
        Ok(())
    }

    /// Configured `ord` client, if Runes mode is enabled.
    pub fn ord(&self) -> Option<&crate::ord::OrdClient> {
        self.ord.get()
    }

    /// Public Runes denomination advertised by this hub, if Runes mode is enabled.
    pub fn rune_asset(&self) -> Option<licash_api::RuneAsset> {
        self.rune_asset.get().cloned()
    }

    /// Lend holders as much as `lending` says, of the contracts opening
    /// from now on ([`Timing::with_lending`]): none but what rounds a
    /// holder's part up to a cap unless told.
    pub fn lend(&self, lending: terms::Lending) {
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        *timing = timing.with_lending(lending);
    }

    /// Quote the graph before the slim one from now on
    /// ([`Timing::with_before_slim`]): under the mock program alone, those
    /// open already keep theirs.
    pub fn quote_before_slim(&self) {
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        *timing = timing.with_before_slim();
    }

    /// Quote the slim graph again from now on ([`Timing::with_slim`]).
    pub fn quote_slim(&self) {
        let mut timing = self.timing.write().unwrap_or_else(|e| e.into_inner());
        *timing = timing.with_slim();
    }

    /// Whether the contracts it quotes now hold a reserve of their holder's,
    /// which their default close returns to a deposit of the hub's: before
    /// the slim graph alone. A wallet opens none of those where the hub
    /// takes no deposits.
    pub fn quotes_holder_reserve(&self) -> bool {
        self.timing().range().reserve > 0
    }

    /// That the hub's locks, living `window` blocks at most, outlive its
    /// contracts' response window ([`Timing::covers_locks`]).
    pub fn check_lock_window(&self, window: u32) -> Result<()> {
        self.timing().covers_locks(window)
    }

    /// Warn if the contracts it quotes, their least `min_blocks` long, leave
    /// holders fewer than [`crate::holder::least_useful`] blocks to make
    /// payments in once their locks, `window` blocks long at most with the
    /// hub's `reaction`, are held to their exit's plan: wallets offer no
    /// contract there that short.
    pub fn warn_if_short(&self, window: u32, reaction: u32) {
        let timing = self.timing();
        let lock = window.saturating_sub(reaction);
        let min_blocks = timing.range().min_blocks;
        match timing.least_useful_blocks(self.keyset.clone(), lock) {
            Ok(least) if min_blocks < least => tracing::warn!(
                min_blocks,
                least,
                "the contracts' least length leaves holders under {} blocks to pay in: \
                 wallets offer no contract shorter than {least} blocks here",
                crate::holder::LEAST_USEFUL
            ),
            Ok(_) => {}
            Err(e) => tracing::warn!("the contracts' useful length: {e:#}"),
        }
    }

    /// Its terms now.
    fn timing(&self) -> Timing {
        *self.timing.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep `fees`, what the hub charges, with each opening that starts
    /// from now on: what its holder agrees to pay at most
    /// ([`opened_for_less`]). Nothing is kept until told.
    pub fn charging(&self, fees: licash_api::Fees) {
        self.store().charging(fees);
    }

    /// Open at most `max` contracts at once, 1 at least, from now on
    /// ([`MAX_LIVE`]). Those live past it stay: new ones wait for them to
    /// end.
    pub fn limit_live(&self, max: usize) {
        (self.max_live).store(max.max(1), std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether the hub disputes contracts' claims on their holders' request
    /// ([`crate::DISPUTE`]), as only one built for tests of disputes can.
    pub fn disputes_on_request(&self) -> bool {
        #[cfg(feature = "forced-disputes")]
        return self.forced_budget() > 0;
        #[cfg(not(feature = "forced-disputes"))]
        false
    }

    /// How full the hub's contracts are: those live now, signed and not
    /// ended or under way, and the most it opens.
    pub fn load(&self) -> Result<Load> {
        let store = self.store();
        let live = store.signed_ids()?.len() + store.under_way()?;
        let max = self.max_live.load(std::sync::atomic::Ordering::Relaxed);
        Ok(Load {
            live,
            max,
            step: terms::step(live, max),
        })
    }

    /// The step the hub's fee is surcharged at now, as its contracts fill
    /// up: refused as unavailable once full.
    fn step_now(&self) -> Result<u32, Refused> {
        let load = self.load().map_err(Refused::unavailable)?;
        load.step.ok_or_else(|| {
            Refused::unavailable(format!(
                "the hub has {} contracts live, its most: later",
                load.live
            ))
        })
    }

    /// Of a contract that reads its exit on the hub's header chain: the chain
    /// started at `checkpoint` if it has not, followed through it, and the
    /// checkpoint a block of it in the state it binds, which the statement
    /// opens (else refused as unavailable). Nothing of another.
    pub(crate) async fn on_chain(&self, checkpoint: &Checkpoint) -> Result<(), Refused> {
        let Some(chain) = &self.chain else {
            return Ok(());
        };
        // Started well below the first checkpoint: a holder may name a block
        // near the tip, which a reorg could take back, and a chain whose start
        // is gone can't be followed. Nothing authenticates a start.
        if chain.tip().is_none() {
            let below = checkpoint.height().saturating_sub(CHAIN_START_BELOW);
            let start = self.source.checkpoint(below).await;
            chain
                .begin(&start.map_err(Refused::unavailable)?)
                .map_err(Refused::unavailable)?;
        }
        chain
            .follow(&self.source, checkpoint.height())
            .await
            .map_err(Refused::unavailable)?;
        chain.covers(checkpoint).map_err(Refused::unavailable)
    }

    /// Follow the node's chain with the hub's header chain, through the blocks
    /// buried [`CHAIN_BURY`] deep: what a reorg that deep alone could take
    /// back, which no batch proven is of.
    async fn follow_chain(&self) {
        let Some(chain) = &self.chain else { return };
        let followed = async {
            let tip = self.source.tip().await?;
            chain
                .follow(&self.source, tip.height.saturating_sub(CHAIN_BURY))
                .await
        };
        if let Err(e) = followed.await {
            let message = format!("the hub's header chain can't follow the node's: {e:#}");
            let told = self
                .chain_told
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .replace(message.clone());
            match told.as_deref() == Some(&message) {
                true => tracing::warn!("{message}"),
                false => self.alert(&message),
            }
        }
    }

    /// The hub's offer now, checkpointed at the block the ledger would
    /// take as its newest lock checkpoint ([`Openings::checkpoints_with`]),
    /// kept as one once a contract opens on it, else at its tip: its
    /// quote of `cap` sat over `blocks` she chose, within its terms,
    /// `funded` sat of it hers, the rest lent by the hub. Unavailable
    /// while it admits no new opening, or lends less now.
    pub async fn offer(&self, cap: u32, blocks: u32, funded: u32) -> Result<Offer, Refused> {
        self.offer_of(cap, blocks, funded, None).await
    }

    /// [`Openings::offer`], under her own setup `setup` (its digest) if
    /// named: one the hub holds ready, its fee more.
    pub async fn offer_of(
        &self,
        cap: u32,
        blocks: u32,
        funded: u32,
        setup: Option<[u8; 32]>,
    ) -> Result<Offer, Refused> {
        let terms = self.terms_for(setup)?;
        terms.allows(cap, blocks).map_err(Refused::bad)?;
        if funded > cap {
            return Err(Refused::bad(format!(
                "{funded} sat funded, more than the {cap} sat contract"
            )));
        }
        self.lends(&[0; 32], cap - funded)?;
        // Unavailable now if an opening on it would be (503).
        run::admits(&self.store())?;
        let tip = self.source.tip().await.map_err(Refused::unavailable)?;
        let height = self.opening_height(tip.height)?;
        let checkpoint = self.source.checkpoint(height).await;
        let checkpoint = checkpoint.map_err(Refused::unavailable)?;
        self.on_chain(&checkpoint).await?;
        let timing = terms.at_step(self.step_now()?);
        let quote = timing.quote_for(self.keyset.clone(), checkpoint, cap, blocks, funded);
        let bounds = self.timing().bounds(&quote);
        Ok(Offer { quote, bounds })
    }

    /// What the hub's info says of its contracts: the terms holders
    /// choose among, its prices as surcharged now, at the highest step
    /// once full or if its load is unknown. And whether a wallet finds
    /// room there now, to choose a hub by before paying a deposit: what it
    /// lends of one contract (`funds`), of the caps it offers and no more
    /// of its balance than those tell, and whether a new opening is
    /// refused now (`full`), as `run::admits` and `Openings::step_now`
    /// refuse one, or its wallet holds too little for its reserve.
    pub fn advertise(&self) -> licash_api::Contracts {
        let step = match self.load() {
            Ok(load) => load.step,
            Err(e) => {
                tracing::warn!("the contracts' load: {e:#}");
                None
            }
        };
        let lends = self.lendable(&[0; 32]).unwrap_or_else(|e| {
            tracing::warn!("what the hub lends: {e:#}");
            None
        });
        let full = step.is_none() || lends.is_none() || run::admits(&self.store()).is_err();
        let timing = self.timing().at_step(step.unwrap_or(terms::MAX_STEP));
        let range = timing.range();
        licash_api::Contracts {
            mock: self.trust.mock,
            range,
            funds: Some(lends.unwrap_or(0).min(range.max_cap)),
            full,
            windows: Some(timing.windows()),
        }
    }

    /// What the node's wallet held when last asked, in sat: none before.
    fn funds(&self) -> Option<u64> {
        *self.funds.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Give up the openings short of the hub's signatures idle for
    /// [`IDLE`], freeing their coins: how many.
    pub async fn sweep(&self) -> Result<usize> {
        let before = crate::now() - IDLE.as_secs() as i64;
        let stale = self.store().stale(before)?;
        let mut abandoned = 0;
        for id in &stale {
            let coins = self.abandon_idle(id, before)?;
            let Some(coins) = coins else { continue };
            self.unlock_coins(&coins).await;
            abandoned += 1;
            tracing::info!(id = %crate::hex_id(id), "an opening given up, idle");
        }
        Ok(abandoned)
    }

    fn abandon_idle(&self, id: &[u8; 32], before: i64) -> Result<Option<Vec<bitcoin::OutPoint>>> {
        // A step takes this same mark before loading its row. Hold the
        // mutex through the conditional write, never through node I/O.
        let busy = self.busy();
        if busy.contains(id) {
            return Ok(None);
        }
        let coins = self.store().abandon(id, before)?;
        if let (Some(_), Some((_, release))) = (&coins, self.closer.get()) {
            release(id);
        }
        Ok(coins)
    }

    /// The most the hub lends of one more contract's cap now, besides
    /// opening `except`'s ([`Timing::lendable`]): what it lent its other
    /// live contracts counted, and its wallet's balance as it last said.
    /// None if that is too little for its reserve.
    fn lendable(&self, except: &[u8; 32]) -> Result<Option<u32>> {
        let mut lent = 0u64;
        for state in self.store().lent_to(except)? {
            let peek = Hub::peek(&state).context("a contract the hub lent to is unread")?;
            let p = peek.base.parts();
            let funded = u64::from(p.graph.deposit_units) * p.graph.unit_sats;
            lent = lent.saturating_add(u64::from(p.cap).saturating_sub(funded));
        }
        Ok(self.timing().lendable(self.funds(), lent))
    }

    /// Refused 503 unless the hub lends `asked` sat of one more contract's
    /// cap now, besides opening `except`'s ([`Openings::lendable`]).
    fn lends(&self, except: &[u8; 32], asked: u32) -> Result<(), Refused> {
        match self.lendable(except).map_err(Refused::unavailable)? {
            Some(most) if asked <= most => Ok(()),
            Some(most) => Err(Refused::unavailable(format!(
                "the hub lends {most} sat of a contract at most now, not {asked}: fund more of it"
            ))),
            None => Err(Refused::unavailable(
                "the hub's wallet holds too little for its reserve in another contract: later",
            )),
        }
    }

    /// Ask the node's wallet what it holds, confirmed or its own
    /// (`getbalances`, its `mine.trusted`): logged when the largest cap
    /// it funds changes. Its balance, in sat.
    pub async fn learn_funds(&self) -> Result<u64> {
        let balances: serde_json::Value = self
            .wallet
            .rpc("getbalances", serde_json::json!([]))
            .await?;
        let btc = balances["mine"]["trusted"]
            .as_f64()
            .context("a wallet's balances, none trusted")?;
        let balance = bitcoin::Amount::from_btc(btc)?.to_sat();
        let before = self
            .funds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(balance);
        let timing = self.timing();
        let lends = timing.lendable(Some(balance), 0);
        if before.map(|b| timing.lendable(Some(b), 0)) != Some(lends) {
            match lends {
                Some(sat) => tracing::info!(balance, sat, "the contracts' wallet lends up to"),
                None => tracing::warn!(
                    balance,
                    "the contracts' wallet holds too little for a reserve"
                ),
            }
        }
        Ok(balance)
    }

    /// Sweep, and learn what the node's wallet holds, every minute, for
    /// as long as the hub runs: never returns.
    pub async fn sweep_every_minute(self: Arc<Self>) {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if let Err(e) = self.sweep().await {
                tracing::error!("giving up idle openings: {e:#}");
            }
            if let Err(e) = self.learn_funds().await {
                tracing::warn!("what the contracts' wallet holds: {e:#}");
            }
        }
    }

    /// Find the evidence against holders' claims with `f` from now on: the
    /// hub's ledger of the spends it retired notes for and the locks it
    /// settled. Without, a claim is owed what its notes are worth, and
    /// only claims that are none are answered.
    pub fn evidence_with(&self, f: Arc<Evidencer>) {
        let _ = self.evidencer.set(f);
    }

    /// Open contracts from now on on the newest block the ledger takes as
    /// a lock checkpoint, kept first as its newest. Every lock named after
    /// a contract opens then names its checkpoint or a later one, a block
    /// of the chain its statement reads, so the lock's activation can be
    /// judged in it. Without, contracts open at the tip.
    pub fn checkpoints_with(&self, checkpoints: LockCheckpoints) {
        let _ = self.checkpoints.set(checkpoints);
    }

    /// The height new contracts open at, the chain's tip at `tip`.
    pub(crate) fn opening_height(&self, tip: u32) -> Result<u32, Refused> {
        match self.checkpoints.get() {
            Some(c) => (c.height)(tip)
                .map_err(|e| Refused::unavailable(format!("the ledger's lock checkpoint: {e:#}"))),
            None => Ok(tip),
        }
    }

    /// Keep `checkpoint`, of a contract opening, as the ledger's lock
    /// checkpoint if it is newer than its newest.
    pub(crate) fn keep_checkpoint(&self, checkpoint: &Checkpoint) -> Result<(), Refused> {
        match self.checkpoints.get() {
            Some(c) => (c.keep)(checkpoint)
                .map_err(|e| Refused::unavailable(format!("the ledger's lock checkpoint: {e:#}"))),
            None => Ok(()),
        }
    }

    /// Retire the notes of each holder's published claim with `f` from
    /// now on: the hub's ledger, which then spends them for nobody.
    /// Without, the ledger may let her spend notes the hub pays her for on
    /// Bitcoin.
    pub fn claims_with(&self, f: Arc<Claims>) {
        let _ = self.claims.set(f);
    }

    /// Fold contracts on the claims of their holders from now on, their
    /// notes read and retired in `ledger`: the hub's. Without, it answers
    /// a fold that asks a claim paid with 503, and folds only as it
    /// always did, her reserve alone.
    pub fn folds_with(&self, ledger: Arc<FoldLedger>) {
        let _ = self.fold_ledger.set(ledger);
    }

    /// Bind the deposit that a contract's default pays her reserve to,
    /// through `f` from now on, when an opening names one: without, an
    /// opening that names one is refused, the hub taking no such deposit.
    /// `release` gives the deposit up again if the opening is.
    pub fn close_with(&self, bind: Arc<Closer>, release: Arc<Releaser>) {
        let _ = self.closer.set((bind, release));
    }

    /// Tell the operator through `f` from now on (the hub's notifications):
    /// its prover is not ready or fails, a claim is answered with no
    /// response for want of it, an assertion's deadline nears unproven.
    pub fn alert_with(&self, f: Arc<Alert>) {
        if let Some(prover) = &self.prover {
            prover.alert_with(f.clone());
        }
        if let Some(renting) = self.renting.get() {
            renting.alert_with(f.clone());
        }
        if let Some(message) = self
            .rent_told
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            f(&message);
        }
        // what was found at startup, as the prover's not-ready is
        if let Some(message) = self
            .chain_told
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        {
            f(&message);
        }
        for message in self
            .setups_told
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            f(message);
        }
        let _ = self.alert.set(f);
    }

    fn alert(&self, message: &str) {
        match self.alert.get() {
            Some(alert) => alert(message),
            None => tracing::error!("alert: {message}"),
        }
    }

    /// `id`'s claim of `b` units, owed `owed`, gets no response: `why`.
    /// Told the operator at the end of the round, with the others.
    fn withheld(&self, id: &[u8; 32], b: u32, owed: u32, why: &str) {
        let message = format!(
            "contract {} (claims {b} units, owed {owed}): {why}",
            crate::hex_id(id)
        );
        tracing::warn!("no response: {message}");
        self.withheld
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(message);
    }

    /// Whether contract `id` failing to play with `error` is news: not if
    /// it failed with it last, which was told.
    fn newly_failing(&self, id: &[u8; 32], error: &str) -> bool {
        let mut failing = self.failing.lock().unwrap_or_else(PoisonError::into_inner);
        failing.insert(*id, error.to_owned()).as_deref() != Some(error)
    }

    /// Contract `id` played a round: a failure after is news.
    fn played(&self, id: &[u8; 32]) {
        let mut failing = self.failing.lock().unwrap_or_else(PoisonError::into_inner);
        failing.remove(id);
    }

    /// Play each signed opening's exit, if any, one step
    /// (`dispute`). Each opening's error is reported independently.
    pub async fn answer_requests(&self) -> Result<ResponseRound> {
        self.follow_chain().await;
        if let Ok(tip) = self.source.tip().await {
            self.round_at(tip.height);
        }
        let ids = self.store().signed_ids()?;
        self.keep_loaded(&ids);
        let round_open = ids.len();
        // Of those no longer played, nothing more to tell.
        (self.failing.lock().unwrap_or_else(PoisonError::into_inner))
            .retain(|id, _| ids.contains(id));
        let mut round = ResponseRound::default();
        for id in ids {
            match self.play(&id).await {
                Ok(Played::Posted(what)) => {
                    self.played(&id);
                    match what {
                        "sweep" => round.swept += 1,
                        "default" => round.closed += 1,
                        _ => round.answered += 1,
                    }
                    tracing::info!(id = %crate::hex_id(&id), what, "contract exit played");
                }
                Ok(Played::Idle) => self.played(&id),
                Err(e) => {
                    round.failed += 1;
                    let e = format!("{e:#}");
                    match self.newly_failing(&id, &e) {
                        true => {
                            tracing::error!(id = %crate::hex_id(&id), "playing a contract exit: {e}")
                        }
                        false => {
                            tracing::debug!(id = %crate::hex_id(&id), "playing a contract exit: {e}")
                        }
                    }
                }
            }
        }
        if let Some(prover) = &self.prover {
            prover.polled();
            // The shortest window any of them is proven in: one opened
            // before the hub's terms changed keeps its own.
            let blocks = self
                .shortest_proof_blocks()
                .map_or(self.timing().proof_blocks(), |b| {
                    b.min(self.timing().proof_blocks())
                });
            if let Some(defendable) = prover.defendable(blocks) {
                let open = round_open as u64;
                let over = open > defendable;
                if over
                    && !self
                        .over_capacity
                        .swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    self.alert(&format!(
                        "{open} contracts are open, and the hub's prover makes about {defendable} \
                         proofs of the smallest in an assert window ({blocks} blocks): exits by \
                         more of their holders at once than it can prove for are paid what they \
                         claim"
                    ));
                }
                if !over {
                    self.over_capacity
                        .store(false, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let load = self.load()?;
        let level = load.step.unwrap_or(terms::MAX_STEP + 1);
        let told = self
            .load_told
            .swap(level, std::sync::atomic::Ordering::Relaxed);
        if level > told {
            self.alert(&match load.step {
                Some(step) => format!(
                    "{} of the hub's most {} contracts are live: its fee is {} times its own \
                     for new ones (--contracts-max-live)",
                    load.live,
                    load.max,
                    1u32 << step
                ),
                None => format!(
                    "{} contracts are live, the hub's most: it opens no more until some end \
                     (--contracts-max-live)",
                    load.live
                ),
            });
        }
        let unfunded = self.store().unfunded_count()?;
        let full = unfunded >= MAX_UNFUNDED;
        if self
            .unfunded_full
            .swap(full, std::sync::atomic::Ordering::Relaxed)
            != full
            && full
        {
            self.alert(&format!(
                "{unfunded} openings are signed and their F in no block: new openings are \
                 refused until they confirm or are made never to, {} blocks after",
                dispute::UNFUNDED_FOR
            ));
        }
        let withheld =
            std::mem::take(&mut *self.withheld.lock().unwrap_or_else(PoisonError::into_inner));
        if let Some(first) = withheld.first() {
            self.alert(&format!(
                "{} contested claims get no response, for want of the hub's prover (their \
                 timeouts pay what they claim): {first}{}",
                withheld.len(),
                match withheld.len() {
                    1 => String::new(),
                    n => format!(", and {} more", n - 1),
                }
            ));
        }
        Ok(round)
    }

    /// Play the exits every `every` while the hub runs: never returns but
    /// for a standby stopping, to be restored newer ([`Self::stale`]). The
    /// operator is told if the node's chain stalls, or rounds fail, for long
    /// (`vigil::Vigil`), or one does not return (`vigil::Stall`).
    pub async fn respond_every(self: Arc<Self>, every: Duration) {
        self.watch_rounds(vigil::LOOK, vigil::DOWN);
        loop {
            self.rounds.started();
            let answered = self.answer_requests().await;
            self.rounds.ended();
            let failed = match answered {
                Ok(_) => None,
                Err(e) => {
                    tracing::error!("automatic contract responder: {e:#}");
                    Some(format!("{e:#}"))
                }
            };
            let tip = self.source.tip().await.ok().map(|tip| tip.hash);
            let now = tokio::time::Instant::now();
            let told = (self.vigil.lock().unwrap_or_else(PoisonError::into_inner)).round(
                now,
                tip,
                failed.as_deref(),
            );
            for message in told {
                self.alert(&message);
            }
            // A standby stopping, to be restored newer and started again.
            if self.stale() {
                return;
            }
            tokio::time::sleep(every).await;
        }
    }

    /// Look at the responder's round under way every `look`, from a thread
    /// of its own, and tell the operator of one that does not return in
    /// `down` ([`vigil::Stall`]): such a round holds the task it runs in,
    /// and may hold the runtime's workers, which no task would see. Once;
    /// the thread ends with the openings.
    fn watch_rounds(self: &Arc<Self>, look: Duration, down: Duration) {
        if !self.rounds.watch() {
            return;
        }
        let openings = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("responder-watch".into())
            .spawn(move || {
                let mut stall = vigil::Stall::new(down);
                loop {
                    std::thread::sleep(look);
                    let Some(openings) = openings.upgrade() else {
                        return;
                    };
                    let now = std::time::Instant::now();
                    if let Some(message) = stall.look(now, openings.rounds.since()) {
                        openings.alert(&message);
                    }
                }
            });
        if let Err(e) = spawned {
            tracing::error!("no thread to watch the contract responder's rounds: {e}");
        }
    }

    async fn context(&self) -> Result<Context, Refused> {
        let tip = self.source.tip().await.map_err(Refused::unavailable)?;
        Ok(Context {
            tip: tip.height,
            trust: self.trust,
        })
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn busy(&self) -> MutexGuard<'_, HashSet<[u8; 32]>> {
        self.busy.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn reserved(&self) -> MutexGuard<'_, HashMap<bitcoin::OutPoint, [u8; 32]>> {
        self.reserved.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The routes of `openings`, at [`QUOTE`], [`OPEN`], [`STEP`],
/// [`INSTANCE`], [`FOLD`], [`FOLD_SIGN`] and [`FUNDED`].
pub fn router(openings: Arc<Openings>) -> Router {
    // Separate budgets let existing openings progress while new opens or
    // instance uploads are saturated. Body permits precede extraction and
    // last until the response body is dropped, not merely constructed.
    let budget = |count, time| {
        let limit = Arc::new(tokio::sync::Semaphore::new(count));
        middleware::from_fn_with_state((limit, time, time), admit)
    };
    // Each body bounded and read first, within its time, before one of
    // `count` places to be answered in is waited for.
    let read_first = |reading, count, body_time, wait, max| {
        let admitted = ReadFirst {
            reading: Arc::new(tokio::sync::Semaphore::new(reading)),
            limit: Arc::new(tokio::sync::Semaphore::new(count)),
            body_time,
            wait,
        };
        let admitted = middleware::from_fn_with_state(admitted, admit_read);
        (DefaultBodyLimit::max(max), admitted)
    };
    let small = |count| {
        read_first(
            SMALL_READING,
            count,
            SMALL_BODY_TIME,
            SMALL_WAIT,
            SMALL_BODY,
        )
    };
    let router = Router::new();
    #[cfg(feature = "forced-disputes")]
    let router = router.route(crate::DISPUTE, post(ask_dispute).layer(small(2)));
    router
        .route(QUOTE, get(quote).layer(budget(2, REQUEST_TIME)))
        .route(
            OPEN,
            post(open).layer(read_first(OPEN_READING, 2, REQUEST_TIME, WAIT, OPEN_BODY)),
        )
        .route(
            STEP,
            post(step).layer(read_first(STEP_READING, 2, REQUEST_TIME, WAIT, STEP_BODY)),
        )
        // A holder uploads three at a time: two holders at once.
        .route(
            INSTANCE,
            post(instance).layer(middleware::from_fn_with_state(
                InstanceUploads::new(
                    openings.clone(),
                    INSTANCE_SLOTS,
                    INSTANCE_PER_OPENING,
                    INSTANCE_IDLE,
                    INSTANCE_TIME,
                ),
                admit_instance,
            )),
        )
        .route(FOLD, post(offer_fold).layer(small(2)))
        .route(FOLD_CLAIM, post(offer_fold_claim).layer(small(2)))
        .route(FOLD_SIGN, post(sign_fold).layer(small(2)))
        .route(EVIDENCE, post(show_evidence).layer(small(2)))
        .route(PROOF, post(show_proof).layer(small(2)))
        // Its body unread.
        .route(FUNDED, post(funded).layer(budget(2, REQUEST_TIME)))
        .route(SETUP, get(setup_status).layer(small(4)))
        // Gigabytes each, streamed to disk: as many at once as the setups
        // take (two, each of two parts), the rest refused before a byte of
        // their body is read, some at once.
        // A release: the ledger's fsync, and a signature or two.
        .route(SETUP_PAID, post(setup_paid).layer(small(2)))
        .route(SETUP_PART, put(setup_part).layer(budget(8, SETUP_TIME)))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(openings)
}

/// The places of the instance upload route ([`admit_instance`]).
#[derive(Clone)]
struct InstanceUploads {
    openings: Arc<Openings>,
    /// A place for each upload taken at once, of any opening.
    limit: Arc<tokio::sync::Semaphore>,
    /// The uploads taken now of each opening.
    each: Arc<Mutex<HashMap<[u8; 32], usize>>>,
    per_opening: usize,
    /// How long an upload may go without a byte arriving.
    idle: Duration,
    /// How long an upload may take in all.
    time: Duration,
}

impl InstanceUploads {
    fn new(
        openings: Arc<Openings>,
        slots: usize,
        per_opening: usize,
        idle: Duration,
        time: Duration,
    ) -> Self {
        Self {
            openings,
            limit: Arc::new(tokio::sync::Semaphore::new(slots)),
            each: Arc::default(),
            per_opening,
            idle,
            time,
        }
    }

    /// A place among the uploads of opening `id`, if fewer than
    /// `per_opening` are taken.
    fn take_of(&self, id: [u8; 32]) -> Option<OpeningPlace> {
        let mut each = self.each.lock().unwrap_or_else(PoisonError::into_inner);
        let taken = each.entry(id).or_default();
        if *taken >= self.per_opening {
            return None;
        }
        *taken += 1;
        Some(OpeningPlace {
            each: self.each.clone(),
            id,
        })
    }
}

/// A place among the uploads of one opening, given back when dropped.
struct OpeningPlace {
    each: Arc<Mutex<HashMap<[u8; 32], usize>>>,
    id: [u8; 32],
}

impl Drop for OpeningPlace {
    fn drop(&mut self) {
        let mut each = self.each.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(taken) = each.get_mut(&self.id) {
            *taken -= 1;
            if *taken == 0 {
                each.remove(&self.id);
            }
        }
    }
}

/// An instance's upload, taken if its opening awaits instances (refused
/// as a step would refuse it, its body unread), has fewer than
/// `per_opening` uploads going and a place among all is free (503 at once
/// otherwise: none waits for one). Cut if no byte arrives within `idle`,
/// or if not done within `time`; its places are given back then.
async fn admit_instance(
    State(uploads): State<InstanceUploads>,
    UrlPath(id): UrlPath<String>,
    request: Request,
    next: Next,
) -> Response {
    let busy = |why: &'static str| (StatusCode::SERVICE_UNAVAILABLE, why).into_response();
    let id = match crate::parse_id(&id) {
        Ok(id) => id,
        Err(e) => return Refused::bad(e).into_response(),
    };
    if let Err(refused) = uploads.openings.awaits_instances(&id) {
        return refused.into_response();
    }
    let Some(_place) = uploads.take_of(id) else {
        return busy("too many uploads of this opening: retry later");
    };
    let Ok(permit) = uploads.limit.clone().try_acquire_owned() else {
        return busy("too many contract requests: retry later");
    };
    let until = tokio::time::Instant::now() + uploads.time;
    let request = idle_within(request, uploads.idle);
    let response = match tokio::time::timeout_at(until, next.run(request)).await {
        Ok(response) => response,
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    held_until_sent(response, permit, until)
}

/// A request admitted if `limit` has a place free, held until its answer
/// is sent or `time` passed, and answered within `time`, its body read
/// within `body_time`.
async fn admit(
    State((limit, time, body_time)): State<(Arc<tokio::sync::Semaphore>, Duration, Duration)>,
    request: Request,
    next: Next,
) -> Response {
    let Ok(permit) = limit.try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many contract requests: retry later",
        )
            .into_response();
    };
    let until = tokio::time::Instant::now() + time;
    let request = within(request, body_time);
    let response = match tokio::time::timeout_at(until, next.run(request)).await {
        Ok(response) => response,
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    held_until_sent(response, permit, until)
}

/// The places of a route whose bodies are read before it is answered
/// ([`admit_read`]).
#[derive(Clone)]
struct ReadFirst {
    /// A place for each body read at once.
    reading: Arc<tokio::sync::Semaphore>,
    /// A place for each request answered at once.
    limit: Arc<tokio::sync::Semaphore>,
    /// How long a body may take to arrive.
    body_time: Duration,
    /// How long a request whose body arrived waits for a place in `limit`.
    wait: Duration,
}

/// A request whose body is read whole (at most its route's
/// [`DefaultBodyLimit`], within `body_time`) if `reading` has a place
/// free, then answered once `limit` has one (within `wait`), held until
/// its answer is sent or [`REQUEST_TIME`] passed: a client stalling its
/// body never holds a place to be answered in.
async fn admit_read(
    State(ReadFirst {
        reading,
        limit,
        body_time,
        wait,
    }): State<ReadFirst>,
    request: Request,
    next: Next,
) -> Response {
    use axum::extract::FromRequest as _;
    let busy = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "too many contract requests: retry later",
        )
            .into_response()
    };
    let Ok(read) = reading.try_acquire_owned() else {
        return busy();
    };
    let (parts, body) = within(request, body_time).into_parts();
    let body = match Bytes::from_request(Request::from_parts(parts.clone(), body), &()).await {
        Ok(body) => body,
        Err(e) => return e.into_response(),
    };
    drop(read);
    let Ok(Ok(permit)) = tokio::time::timeout(wait, limit.acquire_owned()).await else {
        return busy();
    };
    let until = tokio::time::Instant::now() + REQUEST_TIME;
    let request = Request::from_parts(parts, Body::from(body));
    let response = match tokio::time::timeout_at(until, next.run(request)).await {
        Ok(response) => response,
        Err(_) => return StatusCode::REQUEST_TIMEOUT.into_response(),
    };
    held_until_sent(response, permit, until)
}

/// `response`, `permit` held until it is sent (its body dropped) or until
/// `until`, whichever is first: a client that never reads it holds its
/// place no longer than a request's time.
fn held_until_sent(
    response: Response,
    permit: tokio::sync::OwnedSemaphorePermit,
    until: tokio::time::Instant,
) -> Response {
    /// The permit, given back as soon as either its answer is dropped or
    /// its time is up.
    struct Held {
        permit: Arc<std::sync::Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>,
        _sent: tokio::sync::oneshot::Sender<()>,
    }
    impl Drop for Held {
        fn drop(&mut self) {
            self.permit
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
        }
    }
    let permit = Arc::new(std::sync::Mutex::new(Some(permit)));
    let (sent, dropped) = tokio::sync::oneshot::channel::<()>();
    let timed = permit.clone();
    tokio::spawn(async move {
        // Done once the answer is dropped (its sender with it), or late.
        let _ = tokio::time::timeout_at(until, dropped).await;
        timed.lock().unwrap_or_else(PoisonError::into_inner).take();
    });
    let held = Held {
        permit,
        _sent: sent,
    };
    response.map(|body| {
        Body::from_stream(body.into_data_stream().map(move |chunk| {
            let _held = &held;
            chunk
        }))
    })
}

/// `request`, its body failing if still arriving `time` from now.
fn within(request: Request, time: Duration) -> Request {
    let until = tokio::time::Instant::now() + time;
    request.map(|body| {
        let data = body.into_data_stream();
        Body::from_stream(futures_util::stream::unfold(
            Some(data),
            move |data| async move {
                let mut data = data?;
                match tokio::time::timeout_at(until, data.next()).await {
                    Ok(Some(chunk)) => Some((chunk, Some(data))),
                    Ok(None) => None,
                    Err(_) => {
                        let late = axum::Error::new("the request's body came too slowly");
                        Some((Err(late), None))
                    }
                }
            },
        ))
    })
}

/// `request`, its body failing if no chunk arrives within `idle`.
fn idle_within(request: Request, idle: Duration) -> Request {
    request.map(|body| {
        let data = body.into_data_stream();
        Body::from_stream(futures_util::stream::unfold(
            Some(data),
            move |data| async move {
                let mut data = data?;
                match tokio::time::timeout(idle, data.next()).await {
                    Ok(Some(chunk)) => Some((chunk, Some(data))),
                    Ok(None) => None,
                    Err(_) => {
                        let late = axum::Error::new("the request's body stalled");
                        Some((Err(late), None))
                    }
                }
            },
        ))
    })
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        (self.status, self.reason).into_response()
    }
}

impl IntoResponse for Answer {
    fn into_response(self) -> Response {
        match self {
            Answer::Frames(frames) => (StatusCode::OK, Frame::encode_all(&frames)).into_response(),
            Answer::Working => StatusCode::ACCEPTED.into_response(),
        }
    }
}

/// The hub's quote, of the terms she chose (`?cap=SAT&blocks=N`),
/// `funded=SAT` of it hers if asked.
async fn quote(
    State(openings): State<Arc<Openings>>,
    Query(asked): Query<HashMap<String, String>>,
) -> Result<Vec<u8>, Refused> {
    let number = |name: &str| {
        let value = asked.get(name).map(|v| v.parse::<u32>());
        value
            .transpose()
            .map_err(|e| Refused::bad(format!("{name}: {e}")))
    };
    let (Some(cap), Some(blocks)) = (number("cap")?, number("blocks")?) else {
        return Err(Refused::bad(
            "a cap and blocks: the hub quotes the terms chosen",
        ));
    };
    let funded = number("funded")?.unwrap_or(0);
    let setup = asked.get("setup").map(|d| crate::parse_id(d));
    let setup = setup
        .transpose()
        .map_err(|e| Refused::bad(format!("setup: {e:#}")))?;
    Ok(openings
        .offer_of(cap, blocks, funded, setup)
        .await?
        .encode())
}

async fn setup_status(
    State(openings): State<Arc<Openings>>,
    UrlPath(digest): UrlPath<String>,
) -> Result<axum::Json<crate::setup::Status>, Refused> {
    let digest = crate::parse_id(&digest).map_err(Refused::bad)?;
    Ok(axum::Json(openings.setup_status(&digest)?))
}

/// The spend that pays for her setup: released, and the setup taken once
/// it pays the hub enough.
async fn setup_paid(
    State(openings): State<Arc<Openings>>,
    UrlPath(digest): UrlPath<String>,
    axum::Json(release): axum::Json<licash_api::Release>,
) -> Result<axum::Json<crate::setup::Status>, Refused> {
    let digest = crate::parse_id(&digest).map_err(Refused::bad)?;
    Ok(axum::Json(openings.pay_setup(digest, release).await?))
}

/// A part of her setup's transcript, once it is paid for: read only once
/// the part's length is taken.
async fn setup_part(
    State(openings): State<Arc<Openings>>,
    UrlPath((digest, part)): UrlPath<(String, String)>,
    request: Request,
) -> Result<axum::Json<crate::setup::Status>, Refused> {
    use crate::setup::Part;
    let digest = crate::parse_id(&digest).map_err(Refused::bad)?;
    let part = Part::parse(&part).ok_or_else(|| Refused::bad(format!("no part {part}")))?;
    let (parts, body) = request.into_parts();
    let length = (parts.headers.get(axum::http::header::CONTENT_LENGTH))
        .and_then(|v| v.to_str().ok()?.parse().ok());
    let status = openings.keep_setup(digest, part, length, body).await?;
    Ok(axum::Json(status))
}

async fn funded(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Vec<u8>, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    let ask = crate::FundedAsk::decode(&body).map_err(Refused::bad)?;
    Ok(openings.funded(id, ask).await?.encode())
}

async fn open(State(openings): State<Arc<Openings>>, body: Bytes) -> Result<Answer, Refused> {
    openings.open(&body).await
}

async fn step(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Answer, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    openings.step(id, body.to_vec()).await
}

/// An instance's upload, its body read only once the opening is known to
/// await one ([`admit_instance`]).
async fn instance(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    request: Request,
) -> Result<Answer, Refused> {
    use axum::extract::FromRequest as _;
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    // Under the route's body limit, as an extracted body.
    let body = Bytes::from_request(request, &())
        .await
        .map_err(|e| Refused {
            status: e.status(),
            reason: e.body_text(),
        })?;
    if licash_contract::wire::Kind::peek(&body) != Some(licash_contract::wire::Kind::Instance) {
        return Err(Refused::bad(
            "an instance upload requires an Instance envelope",
        ));
    }
    openings.step(id, body.to_vec()).await
}

/// Her nonce for contract `id`'s fold: the hub's, and the fee.
async fn offer_fold(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Vec<u8>, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    Ok(openings.offer_fold(&id, &body).await?.encode())
}

/// Her nonce, the claim she asks paid and its notes, for contract `id`'s
/// fold: the hub's nonce, and the fee.
async fn offer_fold_claim(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Vec<u8>, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    Ok(openings.offer_fold_claim(&id, &body).await?.encode())
}

/// Her signature as the contract's claim key, for contract `id`'s evidence:
/// what the hub responded to her claim on.
async fn show_evidence(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Vec<u8>, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    openings.show_evidence(&id, &body).await
}

/// Her signature as the contract's claim key, for the hub to dispute
/// contract `id`'s claim though it is owed whole ([`crate::DISPUTE`]).
#[cfg(feature = "forced-disputes")]
async fn ask_dispute(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Vec<u8>, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    openings.ask_dispute(&id, &body).await?;
    Ok(Vec::new())
}

async fn show_proof(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Vec<u8>, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    openings.show_proof(&id, &body).await
}

/// Her partial signature on contract `id`'s fold, with her claim's filing
/// if she asked it paid: the fold, broadcast.
async fn sign_fold(
    State(openings): State<Arc<Openings>>,
    UrlPath(id): UrlPath<String>,
    body: Bytes,
) -> Result<Vec<u8>, Refused> {
    let id = crate::parse_id(&id).map_err(Refused::bad)?;
    let fold = openings.sign_fold(&id, &body).await?;
    Ok(bitcoin::consensus::serialize(&fold))
}

/// Refuse to run on `data` while `store` holds a live contract this build
/// can't play, whose every claim would be paid all it asks: the operator
/// runs the release that stored it until it ends, or gives it up by
/// starting from another directory.
fn refuse_unreadable(store: &Store, data: &Path) -> Result<()> {
    let unreadable = store.unreadable_signed()?;
    let Some((_, format)) = unreadable.first() else {
        return Ok(());
    };
    let ids: Vec<_> = unreadable.iter().map(|(id, _)| crate::hex_id(id)).collect();
    let (by, run) = match *format > store::OWN_KEY {
        true => ("a later release", "run that release"),
        false => (
            "an earlier release (up to 4, proven with RISC Zero)",
            "run the release before until they end",
        ),
    };
    bail!(
        "{} signed contracts live in {} are stored by {by} (format {format}), which this \
         release neither reads nor defends ({}): {run}, or start this one from a new data \
         directory, giving them up",
        ids.len(),
        data.display(),
        ids.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt;

    #[tokio::test]
    async fn admission_precedes_body_buffering_and_lasts_through_response_delivery() {
        use axum::http::Request as HttpRequest;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let limit = Arc::new(tokio::sync::Semaphore::new(1));
        let app = Router::new()
            .route("/", post(|_: Bytes| async { "ok" }))
            .layer(middleware::from_fn_with_state(
                (limit.clone(), REQUEST_TIME, REQUEST_TIME),
                admit,
            ));
        let response = app
            .clone()
            .oneshot(HttpRequest::post("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(limit.available_permits(), 0);
        let polled = Arc::new(AtomicUsize::new(0));
        let seen = polled.clone();
        let body = Body::from_stream(futures_util::stream::poll_fn(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            std::task::Poll::<Option<Result<Bytes, std::io::Error>>>::Pending
        }));
        let refused = app
            .clone()
            .oneshot(HttpRequest::post("/").body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(polled.load(Ordering::SeqCst), 0);
        drop(response);
        assert_eq!(limit.available_permits(), 1);
        let response = app
            .oneshot(HttpRequest::post("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// A fold, evidence or proof asked of a contract, not with its
    /// holder's signature or of no fold she was offered, is refused
    /// before the contract is loaded or the node asked: either takes
    /// seconds, for anyone to ask.
    #[tokio::test]
    async fn requests_not_her_own_are_refused_before_her_contract_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        let id = [7; 32];
        openings
            .store()
            .insert(&id, 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        let refused = [
            openings.offer_fold(&id, &[1; 130]).await.err(),
            openings.sign_fold(&id, &[1; 32]).await.err(),
            openings.show_evidence(&id, &[1; 64]).await.err(),
            openings.show_proof(&id, &[1; 64]).await.err(),
        ];
        for refused in refused {
            let refused = refused.expect("refused");
            assert_eq!(
                refused.status,
                StatusCode::BAD_REQUEST,
                "{}",
                refused.reason
            );
        }
    }

    /// Bodies are read before a place to be answered in is taken: clients
    /// stalling theirs (as many as a source may send) leave the places of
    /// an opening's routes to others, and one too long is refused unread.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_body_never_holds_a_place_to_be_answered_in() {
        use axum::http::Request as HttpRequest;

        let state = ReadFirst {
            reading: Arc::new(tokio::sync::Semaphore::new(STEP_READING)),
            limit: Arc::new(tokio::sync::Semaphore::new(2)),
            body_time: REQUEST_TIME,
            wait: WAIT,
        };
        let limit = state.limit.clone();
        let app = Router::new()
            .route(
                "/",
                post(|body: Bytes| async move { body.len().to_string() }),
            )
            .layer((
                DefaultBodyLimit::max(16),
                middleware::from_fn_with_state(state, admit_read),
            ));
        let stalled =
            || Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
        let mut stalling = Vec::new();
        for _ in 0..8 {
            let app = app.clone();
            let request = HttpRequest::post("/").body(stalled()).unwrap();
            stalling.push(tokio::spawn(app.oneshot(request)));
        }
        tokio::task::yield_now().await;
        assert_eq!(limit.available_permits(), 2);
        let request = HttpRequest::post("/").body(Body::from("hello")).unwrap();
        let answered = app.clone().oneshot(request).await.unwrap();
        assert_eq!(answered.status(), StatusCode::OK);
        let long = HttpRequest::post("/")
            .body(Body::from([0u8; 17].to_vec()))
            .unwrap();
        let refused = app.clone().oneshot(long).await.unwrap();
        assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // The stalled ones time out, never answered.
        tokio::time::sleep(REQUEST_TIME + Duration::from_secs(1)).await;
        for stalled in stalling {
            let response = stalled.await.unwrap().unwrap();
            assert_ne!(response.status(), StatusCode::OK);
        }
    }

    /// An answer never read holds its place only so long as a request's
    /// time, and one read gives it back at once.
    #[tokio::test(start_paused = true)]
    async fn an_answer_never_read_holds_its_place_only_for_its_time() {
        use axum::http::Request as HttpRequest;

        let limit = Arc::new(tokio::sync::Semaphore::new(1));
        let endless = || async {
            Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>())
        };
        let app = Router::new()
            .route("/", post(endless))
            .layer(middleware::from_fn_with_state(
                (limit.clone(), REQUEST_TIME, REQUEST_TIME),
                admit,
            ));
        let request = || HttpRequest::post("/").body(Body::empty()).unwrap();
        let unread = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(unread.status(), StatusCode::OK);
        tokio::time::sleep(REQUEST_TIME - Duration::from_secs(1)).await;
        assert_eq!(limit.available_permits(), 0);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(limit.available_permits(), 1);
        // Its place taken again, the late answer's drop gives back none.
        let next = app.clone().oneshot(request()).await.unwrap();
        drop(unread);
        assert_eq!(limit.available_permits(), 0);
        drop(next);
        assert_eq!(limit.available_permits(), 1);
    }

    pub(super) fn funded() -> &'static [u8] {
        &crate::testing::opened().hub
    }

    /// A body that never arrives, counting how often it was asked for.
    fn stalled(polled: Arc<std::sync::atomic::AtomicUsize>) -> Body {
        Body::from_stream(futures_util::stream::poll_fn(move |_| {
            polled.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::<Option<Result<Bytes, std::io::Error>>>::Pending
        }))
    }

    #[tokio::test]
    async fn an_instance_is_read_only_for_an_opening_awaiting_one() {
        use axum::http::Request as HttpRequest;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let funded_id = [3; 32];
        openings
            .store()
            .insert(&funded_id, 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        let app = router(openings);
        let url = |id: &[u8; 32]| INSTANCE.replace("{id}", &crate::hex_id(id));
        // Of an opening unknown, or one past its instances: refused as a
        // step would refuse it, before its body is read.
        for (id, status) in [
            ([4; 32], StatusCode::NOT_FOUND),
            (funded_id, StatusCode::BAD_REQUEST),
        ] {
            let polled = Arc::new(AtomicUsize::new(0));
            let request = HttpRequest::post(url(&id))
                .body(stalled(polled.clone()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(polled.load(Ordering::SeqCst), 0);
        }
    }

    /// A router of the instance route alone, with `uploads`' places.
    fn instance_app(openings: Arc<Openings>, uploads: InstanceUploads) -> Router {
        Router::new()
            .route(
                INSTANCE,
                post(instance).layer(middleware::from_fn_with_state(uploads, admit_instance)),
            )
            .with_state(openings)
    }

    /// An opening of `id` awaiting her instances, stored.
    fn awaiting(openings: &Openings, id: [u8; 32]) {
        let state = &crate::testing::opened().awaiting_instances;
        let stored = openings
            .store()
            .insert(
                &id,
                0,
                true,
                false,
                &deposit(u32::from(id[0])),
                &[0; 32],
                state,
            )
            .unwrap();
        assert!(stored);
    }

    fn upload(app: &Router, id: &[u8; 32], body: Body) -> tokio::task::JoinHandle<Response> {
        let url = INSTANCE.replace("{id}", &crate::hex_id(id));
        let request = axum::http::Request::post(url).body(body).unwrap();
        let app = app.clone();
        tokio::spawn(async move { app.oneshot(request).await.unwrap() })
    }

    /// Uploads of one opening are at most [`INSTANCE_PER_OPENING`] at once,
    /// the fourth refused at once, and those of all at most the global
    /// places: an opening's uploads never take them all, and one refused
    /// never takes one.
    #[tokio::test(start_paused = true)]
    async fn an_openings_uploads_are_bounded_and_leave_places_to_others() {
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let (x, y, z) = ([1; 32], [2; 32], [3; 32]);
        for id in [x, y, z] {
            awaiting(&openings, id);
        }
        let slots = INSTANCE_PER_OPENING + 1;
        let uploads = InstanceUploads::new(
            openings.clone(),
            slots,
            INSTANCE_PER_OPENING,
            INSTANCE_IDLE,
            INSTANCE_TIME,
        );
        let limit = uploads.limit.clone();
        let app = instance_app(openings, uploads);
        let stall = || stalled(Arc::new(AtomicUsize::new(0)));
        let mut held: Vec<_> = (0..INSTANCE_PER_OPENING)
            .map(|_| upload(&app, &x, stall()))
            .collect();
        tokio::task::yield_now().await;
        assert_eq!(limit.available_permits(), slots - INSTANCE_PER_OPENING);
        // A fourth of the opening: refused at once, taking no place.
        let started = tokio::time::Instant::now();
        let fourth = upload(&app, &x, stall()).await.unwrap();
        assert_eq!(fourth.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(limit.available_permits(), slots - INSTANCE_PER_OPENING);
        // Another opening's is admitted, the last place taken ...
        held.push(upload(&app, &y, stall()));
        tokio::task::yield_now().await;
        assert_eq!(limit.available_permits(), 0);
        // ... and a third's refused at once, none waited for.
        let last = upload(&app, &z, stall()).await.unwrap();
        assert_eq!(last.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(started.elapsed(), Duration::ZERO);
        // Cut once idle, every place given back.
        for held in held {
            drop(held.await.unwrap());
        }
        assert_eq!(started.elapsed(), INSTANCE_IDLE);
        assert_eq!(limit.available_permits(), slots);
        let again = upload(&app, &x, Body::empty()).await.unwrap();
        assert_eq!(again.status(), StatusCode::BAD_REQUEST);
    }

    /// An opening not awaiting instances is refused before any place is
    /// taken, unknown or past them.
    #[tokio::test(start_paused = true)]
    async fn a_refused_opening_takes_no_place() {
        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let past = [3; 32];
        openings
            .store()
            .insert(&past, 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        let uploads = InstanceUploads::new(
            openings.clone(),
            INSTANCE_SLOTS,
            INSTANCE_PER_OPENING,
            INSTANCE_IDLE,
            INSTANCE_TIME,
        );
        let (limit, each) = (uploads.limit.clone(), uploads.each.clone());
        let app = instance_app(openings, uploads);
        for (id, status) in [
            ([4; 32], StatusCode::NOT_FOUND),
            (past, StatusCode::BAD_REQUEST),
        ] {
            let response = upload(&app, &id, Body::empty()).await.unwrap();
            assert_eq!(response.status(), status);
            assert_eq!(limit.available_permits(), INSTANCE_SLOTS);
            assert!(each.lock().unwrap().is_empty());
        }
    }

    /// An upload with no byte for the idle time is cut, though its total
    /// time is far off, and one making progress is not.
    #[tokio::test(start_paused = true)]
    async fn an_idle_upload_is_cut_and_frees_its_places() {
        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let id = [1; 32];
        awaiting(&openings, id);
        let idle = Duration::from_secs(10);
        let uploads = InstanceUploads::new(
            openings.clone(),
            INSTANCE_SLOTS,
            INSTANCE_PER_OPENING,
            idle,
            INSTANCE_TIME,
        );
        let (limit, each) = (uploads.limit.clone(), uploads.each.clone());
        let app = instance_app(openings, uploads);
        // Three chunks, each within the idle time, then nothing.
        let chunks = futures_util::stream::unfold(0, move |sent| async move {
            if sent < 3 {
                tokio::time::sleep(idle * 6 / 10).await;
                return Some((Ok::<_, std::io::Error>(Bytes::from_static(b"x")), sent + 1));
            }
            std::future::pending().await
        });
        let started = tokio::time::Instant::now();
        let held = upload(&app, &id, Body::from_stream(chunks));
        tokio::task::yield_now().await;
        assert_eq!(limit.available_permits(), INSTANCE_SLOTS - 1);
        assert_eq!(each.lock().unwrap().get(&id), Some(&1));
        let response = held.await.unwrap();
        assert_eq!(started.elapsed(), idle * 6 / 10 * 3 + idle);
        assert!(started.elapsed() < INSTANCE_TIME);
        assert!(response.status().is_client_error());
        drop(response);
        assert_eq!(limit.available_permits(), INSTANCE_SLOTS);
        assert!(each.lock().unwrap().is_empty());
    }

    /// A round of the responder that does not return is told from a thread
    /// of its own, which no task holding the runtime stops, and told again
    /// once it returns; the thread ends with the openings.
    #[tokio::test]
    async fn a_responder_round_not_returning_is_told() {
        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let told = Arc::new(Mutex::new(Vec::<String>::new()));
        let into = told.clone();
        openings.alert_with(Arc::new(move |m: &str| into.lock().unwrap().push(m.into())));
        let until = |what: &str, n: usize| {
            let start = std::time::Instant::now();
            while told.lock().unwrap().len() < n {
                assert!(start.elapsed() < Duration::from_secs(10), "{what}");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let (look, down) = (Duration::from_millis(10), Duration::from_millis(200));
        openings.rounds.started();
        openings.watch_rounds(look, down);
        // Watched once: a second watch tells nothing more.
        openings.watch_rounds(look, down);
        until("told", 1);
        assert!(told.lock().unwrap()[0].contains("has not returned"));
        std::thread::sleep(down);
        assert_eq!(told.lock().unwrap().len(), 1);
        openings.rounds.ended();
        until("told it returned", 2);
        assert!(told.lock().unwrap()[1].contains("round returned"));
        let gone = Arc::downgrade(&openings);
        drop(openings);
        std::thread::sleep(look * 5);
        assert!(gone.upgrade().is_none());
        assert_eq!(told.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn an_openings_messages_are_bounded_by_what_they_can_hold() {
        use axum::http::Request as HttpRequest;

        let dir = tempfile::tempdir().unwrap();
        let app = router(Arc::new(test_openings(dir.path())));
        let id = crate::hex_id(&[3; 32]);
        for (route, most) in [(OPEN, OPEN_BODY), (STEP, STEP_BODY)] {
            let url = route.replace("{id}", &id);
            let request = HttpRequest::post(&url)
                .body(Body::from(vec![0; most + 1]))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{route}");
            let request = HttpRequest::post(&url)
                .body(Body::from(vec![0; most]))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_ne!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{route}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_small_request_is_bounded_and_its_body_read_in_time() {
        use axum::http::Request as HttpRequest;
        use std::sync::atomic::AtomicUsize;

        let dir = tempfile::tempdir().unwrap();
        let app = router(Arc::new(test_openings(dir.path())));
        let id = crate::hex_id(&[3; 32]);
        for route in [FOLD, FOLD_CLAIM, FOLD_SIGN, EVIDENCE, PROOF] {
            let url = route.replace("{id}", &id);
            // Larger than any: refused unread past its limit.
            let large = HttpRequest::post(&url)
                .body(Body::from(vec![0; SMALL_BODY + 1]))
                .unwrap();
            let response = app.clone().oneshot(large).await.unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{route}");
            drop(response);
            let busy = |app: Router| {
                let url = url.clone();
                async move {
                    let request = HttpRequest::post(&url).body(Body::empty()).unwrap();
                    let response = app.oneshot(request).await.unwrap();
                    let body = axum::body::to_bytes(response.into_body(), 1 << 16).await;
                    String::from_utf8_lossy(&body.unwrap()).contains("too many contract requests")
                }
            };
            // Stalled bodies keep no place to be answered in: another is
            // answered while all but one of the places to read are taken.
            let started = tokio::time::Instant::now();
            let stall = || {
                let request = HttpRequest::post(&url)
                    .body(stalled(Arc::new(AtomicUsize::new(0))))
                    .unwrap();
                tokio::spawn(app.clone().oneshot(request))
            };
            let mut stalls: Vec<_> = (1..SMALL_READING).map(|_| stall()).collect();
            tokio::task::yield_now().await;
            assert!(!busy(app.clone()).await, "{route}");
            // With every place to read taken, none is read...
            stalls.push(stall());
            tokio::task::yield_now().await;
            assert!(busy(app.clone()).await, "{route}");
            // ... until the stalled are refused once their time is up.
            for response in futures_util::future::join_all(stalls).await {
                let response = response.unwrap().unwrap();
                assert!(
                    response.status().is_client_error(),
                    "{route}: {}",
                    response.status()
                );
            }
            assert!(started.elapsed() >= SMALL_BODY_TIME);
            assert!(started.elapsed() < REQUEST_TIME);
            assert!(!busy(app.clone()).await, "{route}");
        }
    }

    pub(super) fn deposit(vout: u32) -> bitcoin::OutPoint {
        use bitcoin::hashes::Hash as _;
        bitcoin::OutPoint {
            txid: bitcoin::Txid::from_byte_array([9; 32]),
            vout,
        }
    }

    pub(super) fn test_openings(dir: &Path) -> Openings {
        let profile = ChainProfile::Core30DefaultRegtest;
        let keyset = Hub::peek(funded()).unwrap().base.parts().keyset.clone();
        let source: Source = "http://127.0.0.1:1".parse().unwrap();
        Openings {
            data: dir.to_owned(),
            store: Mutex::new(Store::open(&crate::testing::hub_data(dir)).unwrap()),
            source: source.clone(),
            wallet: source,
            payout: std::sync::OnceLock::new(),
            ord: std::sync::OnceLock::new(),
            rune_asset: std::sync::OnceLock::new(),
            keyset,
            trust: crate::trust(profile).unwrap(),
            timing: std::sync::RwLock::new(Timing::of(profile, terms::RANGE).unwrap()),
            busy: Mutex::new(HashSet::new()),
            reserved: Mutex::default(),
            heavy: Arc::new(tokio::sync::Semaphore::new(HEAVY)),
            funding: tokio::sync::Mutex::new(()),
            watch: dispute::Watch::default(),
            evidencer: std::sync::OnceLock::new(),
            claims: std::sync::OnceLock::new(),
            fold_ledger: std::sync::OnceLock::new(),
            issuer: std::sync::OnceLock::new(),
            closer: std::sync::OnceLock::new(),
            checkpoints: std::sync::OnceLock::new(),
            prover: None,
            chain: None,
            chain_told: Mutex::default(),
            setups_told: Mutex::default(),
            renting: std::sync::OnceLock::new(),
            rent_told: Mutex::default(),
            alert: std::sync::OnceLock::new(),
            withheld: Mutex::default(),
            over_capacity: Default::default(),
            failing: Mutex::default(),
            unfunded_full: Default::default(),
            max_live: std::sync::atomic::AtomicUsize::new(MAX_LIVE),
            load_told: Default::default(),
            folds: Mutex::default(),
            vigil: Mutex::new(vigil::Vigil::new(profile)),
            rounds: vigil::Rounds::new(),
            funds: Mutex::new(None),
            witnesses: std::sync::OnceLock::from(Witnesses::none()),
            deferral: Default::default(),
            setups: std::sync::OnceLock::new(),
            setup_payer: std::sync::OnceLock::new(),
        }
    }

    /// An opening's POST on a coin of `owner`'s depositing `deposit`, its
    /// quote and Open signed by `signer`, if any.
    fn opening_signed(
        owner: &bitcoin::key::Keypair,
        signer: Option<&bitcoin::key::Keypair>,
        deposit: bitcoin::OutPoint,
    ) -> Vec<u8> {
        use bitcoin::key::TapTweak as _;
        use licash_contract::wire::{CloseOffer, Envelope, FundedNotes, Kind, Open, Wanted};
        let keys = licash_contract::keys::HolderKeys::derive(&[1; 32], &[2; 32]);
        let point = |n: u64| {
            licash::crypto::Point::from_projective(&licash::crypto::generator_mul(&n.into()))
        };
        let (key, _) = owner.x_only_public_key();
        let open = Open {
            party: keys.party.public(),
            claim_key: keys.claim_key(),
            deposit,
            coin: bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(100_000),
                script_pubkey: bitcoin::ScriptBuf::new_p2tr_tweaked(key.dangerous_assume_tweaked()),
            },
            wanted: Wanted {
                request_height: 100,
                close_height: 1000,
                response_window: 24,
            },
            mock: false,
            request_keys: keys.public().request_keys().unwrap().digest(),
            funded: FundedNotes {
                ephemeral: point(3),
                outputs: vec![licash::spend::FundedOutput::new(
                    point(4),
                    licash::amount::Msat::sats(4),
                )
                .unwrap()],
            },
            close: CloseOffer {
                script: bitcoin::ScriptBuf::from_bytes(vec![0x51, 0x20, 7, 7]),
                fee: 700,
            },
            setup: None,
        };
        let open = Envelope {
            kind: Kind::Open,
            id: [9; 32],
            body: open.encode(),
        }
        .to_bytes();
        let quote = licash_contract::opening::Quote::from_base(
            &licash_contract::opening::testing::base(&[3; 32]),
        );
        let digest = crate::Opening::digest(&quote, &open);
        let signature = signer.map_or([0; 64], |signer| {
            let message = bitcoin::secp256k1::Message::from_digest(digest);
            let secp = bitcoin::secp256k1::Secp256k1::new();
            *secp.sign_schnorr(&message, signer).as_ref()
        });
        crate::Opening {
            quote,
            open,
            signature,
        }
        .encode()
    }

    /// Only the owner of the coin an Open deposits opens on it: an Open not
    /// signed by its key is refused before the hub asks its node of the
    /// coin, binds a deposit for her reserve or stores the opening.
    #[tokio::test]
    async fn an_open_is_refused_unless_signed_by_the_key_of_the_coin_it_deposits() {
        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let owner = bitcoin::key::Keypair::from_seckey_slice(&secp, &[5; 32]).unwrap();
        let other = bitcoin::key::Keypair::from_seckey_slice(&secp, &[6; 32]).unwrap();
        for signer in [None, Some(&other)] {
            let body = opening_signed(&owner, signer, deposit(0));
            let refused = openings.open(&body).await.unwrap_err();
            assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
            assert!(refused.reason.contains("not signed"), "{}", refused.reason);
        }
        // Signed by her coin, it is checked on: here, against the hub's terms.
        let body = opening_signed(&owner, Some(&owner), deposit(0));
        let refused = openings.open(&body).await.unwrap_err();
        assert!(!refused.reason.contains("not signed"), "{}", refused.reason);
        assert!(openings.store().row(&[9; 32]).unwrap().is_none());
    }

    /// A deposit whose last opening the hub gave up opens again only after
    /// [`COOLDOWN`]: its owner leaving openings idle holds a place among
    /// those under way but an hour in seven with each coin. A deposit of no
    /// opening given up, or of one given up before, opens at once.
    #[tokio::test]
    async fn a_deposit_whose_opening_was_given_up_opens_again_only_after_a_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let owner = bitcoin::key::Keypair::from_seckey_slice(&secp, &[5; 32]).unwrap();
        {
            let store = openings.store();
            assert!(store
                .insert(&[8; 32], 0, false, false, &deposit(1), &[0; 32], b"s")
                .unwrap());
            store.abandon(&[8; 32], i64::MAX).unwrap().unwrap();
            let now = crate::now();
            assert!(store.given_up_since(&deposit(1), now - 10).unwrap());
            assert!(!store.given_up_since(&deposit(1), now + 10).unwrap());
            assert!(!store.given_up_since(&deposit(2), now - 10).unwrap());
        }
        let body = opening_signed(&owner, Some(&owner), deposit(1));
        let refused = openings.open(&body).await.unwrap_err();
        assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
        assert!(refused.reason.contains("given up"), "{}", refused.reason);
        let body = opening_signed(&owner, Some(&owner), deposit(2));
        let refused = openings.open(&body).await.unwrap_err();
        assert!(!refused.reason.contains("given up"), "{}", refused.reason);
    }

    #[tokio::test]
    async fn an_instance_waits_for_its_opening_where_a_step_is_answered_202() {
        use licash_contract::wire::{Envelope, Kind};
        let dir = tempfile::tempdir().unwrap();
        let openings = Arc::new(test_openings(dir.path()));
        let id = [9; 32];
        let message = move |kind| {
            Envelope {
                id,
                kind,
                body: vec![],
            }
            .to_bytes()
        };
        openings.busy().insert(id);
        // Another task steps the opening: a step is told to ask again.
        let answer = openings.step(id, message(Kind::Consent)).await.unwrap();
        assert_eq!(answer, Answer::Working);
        // An instance, which she would send whole again, waits its turn.
        let waiting = openings.clone();
        let instance = tokio::spawn(async move { waiting.step(id, message(Kind::Instance)).await });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!instance.is_finished());
        openings.busy().remove(&id);
        // Stepped then, not 202: refused here, of no chain to ask.
        let answer = instance.await.unwrap();
        assert!(answer.is_err(), "{answer:?}");
    }

    /// A contract failing each round the same way is told of once, not
    /// each round: again once its error changes, or once it fails anew
    /// after a round played.
    #[test]
    fn a_contract_failing_alike_each_round_is_told_of_once() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        let (a, b) = ([1; 32], [2; 32]);
        assert!(openings.newly_failing(&a, "no node"));
        assert!(!openings.newly_failing(&a, "no node"));
        assert!(openings.newly_failing(&b, "no node"));
        assert!(openings.newly_failing(&a, "no proof"));
        assert!(!openings.newly_failing(&a, "no proof"));
        openings.played(&a);
        assert!(openings.newly_failing(&a, "no proof"));
        assert!(!openings.newly_failing(&b, "no node"));
    }

    /// What it lends of one contract now is said beside its range, for a
    /// wallet to fit its coin to before paying a deposit: none by default
    /// but what rounds a holder's part up to a cap; as much as its
    /// operator lets it, less what it lent its live contracts, and no more
    /// than its wallet holds past its reserve or than its largest cap. Its
    /// range is the operator's whatever its wallet holds: a holder funds
    /// her own part. Full once its wallet holds too little for its reserve.
    #[test]
    fn its_info_says_what_it_lends_now_and_no_more_than_it_offers() {
        use licash_api::Room;
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        let said = |o: &Openings| {
            let c = o.advertise();
            (c.funds, c.room(), c.range.max_cap)
        };
        let most = terms::RANGE.max_cap;
        assert_eq!(said(&openings), (Some(511), Room::Unfunded, most));
        assert!(openings.lends(&[0; 32], 511).is_ok());
        assert!(openings.lends(&[0; 32], 512).is_err());

        openings.lend(terms::Lending {
            per_contract: 1_000_000,
            total: 1_100_000,
        });
        assert_eq!(said(&openings), (Some(1_000_000), Room::Open, most));
        // All of its balance but its reserve and margin, 150 000 sat.
        *openings.funds.lock().unwrap() = Some(1_000_000);
        assert_eq!(said(&openings), (Some(850_000), Room::Open, most));
        // Short of its reserve: full, its range as offered.
        *openings.funds.lock().unwrap() = Some(149_999);
        assert_eq!(said(&openings), (Some(0), Room::Full, most));
        assert!(openings.lends(&[0; 32], 0).is_err());
        *openings.funds.lock().unwrap() = Some(1_000_000_000);
        assert_eq!(said(&openings).0, Some(1_000_000));

        // A contract it lent to counts, until it ends; given up, or
        // short of its F, it is lent nothing.
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let lent = parts.cap - parts.graph.deposit_units;
        let store = openings.store();
        let id = [1; 32];
        store
            .insert(&id, 0, true, false, &deposit(1), &[0; 32], funded())
            .unwrap();
        drop(store);
        assert_eq!(said(&openings).0, Some(1_000_000));
        openings
            .store()
            .save(&id, 0, true, &[0; 32], funded())
            .unwrap();
        assert_eq!(said(&openings).0, Some(1_100_000 - lent));
        assert!(openings.lends(&id, 1_000_000).is_ok());
        assert!(openings.lends(&[0; 32], 1_100_000 - lent + 1).is_err());
        openings.store().end(&id, 100).unwrap();
        assert_eq!(said(&openings).0, Some(1_000_000));

        // Ten bitcoin lent of one: the most it offers, not what it holds.
        openings.lend(terms::Lending {
            per_contract: u32::MAX,
            total: u64::MAX,
        });
        assert_eq!(said(&openings).0, Some(most));
        assert!(!openings.advertise().full);
    }

    /// Past half its most contracts live, the hub's info prices new ones
    /// higher at each eighth more; once all are, it opens none until one
    /// ends or is given up.
    #[test]
    fn contracts_cost_more_as_they_fill_up_and_none_open_once_full() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        assert_eq!(openings.load().unwrap().max, MAX_LIVE);
        openings.limit_live(8);
        let price = |o: &Openings| o.advertise().range.fee;
        let mut prices = vec![price(&openings)];
        for n in 0..8u8 {
            let store = openings.store();
            let id = [n; 32];
            store
                .insert(
                    &id,
                    0,
                    true,
                    false,
                    &deposit(u32::from(n)),
                    &[0; 32],
                    funded(),
                )
                .unwrap();
            // Signed or under way alike.
            if n % 2 == 0 {
                store.save(&id, 0, true, &[0; 32], funded()).unwrap();
            }
            drop(store);
            prices.push(price(&openings));
            // Full exactly when a new opening is refused.
            assert_eq!(
                openings.advertise().full,
                openings.step_now().is_err(),
                "{n}"
            );
        }
        let fee = terms::OPENING_FEE;
        let at = |m: u64| fee * m;
        assert_eq!(prices, [1, 1, 1, 1, 2, 4, 8, 16, 16].map(at), "{prices:?}");
        let load = openings.load().unwrap();
        assert_eq!((load.live, load.max, load.step), (8, 8, None));
        let refused = openings.step_now().unwrap_err();
        assert_eq!(refused.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(openings.advertise().full);
        assert_eq!(openings.advertise().room(), licash_api::Room::Full);
        // One ended, one under way given up: two free, at 8 times again.
        openings.store().end(&[0; 32], 100).unwrap();
        openings.store().abandon(&[1; 32], i64::MAX).unwrap();
        assert_eq!(openings.step_now().unwrap(), 3);
        assert!(!openings.advertise().full);
        assert_eq!(price(&openings), at(8));
        // More allowed: cheaper at once.
        openings.limit_live(64);
        assert_eq!(openings.step_now().unwrap(), 0);
    }

    #[test]
    fn sweeping_holds_the_busy_mutex_until_the_abandonment_write_completes() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        let id = [5; 32];
        let store = openings.store();
        store
            .insert(&id, 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        store.set_coins(&id, &[deposit(1)]).unwrap();
        std::thread::scope(|scope| {
            let sweeping = scope.spawn(|| openings.abandon_idle(&id, i64::MAX));
            let started = std::time::Instant::now();
            loop {
                match openings.busy.try_lock() {
                    Err(std::sync::TryLockError::WouldBlock) => break,
                    Ok(_) => {}
                    Err(e) => panic!("busy mutex: {e}"),
                }
                assert!(
                    started.elapsed() < Duration::from_secs(2),
                    "sweep released busy before its write"
                );
                std::thread::yield_now();
            }
            drop(store);
            assert_eq!(sweeping.join().unwrap().unwrap(), Some(vec![deposit(1)]));
        });
    }

    /// The slim graph, quoted by default, holds no reserve of hers to
    /// return through a deposit; the graph before it does.
    #[test]
    fn only_a_graph_before_the_slim_one_holds_a_reserve_of_hers() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        assert!(!openings.quotes_holder_reserve());
        openings.quote_before_slim();
        assert!(openings.quotes_holder_reserve());
        openings.quote_slim();
        assert!(!openings.quotes_holder_reserve());
    }

    /// A contract's largest proof takes 1,000 s; regtest's assert window
    /// leaves the prover 8 blocks, 4,800 s.
    #[test]
    fn an_opening_is_admitted_only_if_the_prover_can_defend_every_contract_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut openings = test_openings(dir.path());
        let base = Hub::peek(funded()).unwrap().base;
        let largest = run::base_cycles(&base);
        // Estimated from its quote before her Base is, no less.
        let p = base.parts();
        let timing = openings.timing();
        let r = timing.range();
        let (keyset, checkpoint) = (p.keyset.clone(), p.chain.checkpoint.clone());
        let mut quote = timing.quote_for(keyset, checkpoint, r.min_cap, r.min_blocks, 0);
        // The fixture's own limits, its header budget (the hub's quotes
        // reach past their lock, which the fixture's does not), and its
        // graph's id (the program it is proven with sets the cycles of a
        // header).
        quote.limits = p.limits.clone();
        quote.chain.max_headers = p.chain.max_headers;
        quote.graph.id = p.graph.id;
        assert!(run::quote_cycles(&quote) >= largest);
        let speed = prover::Speed {
            device: "cuda".into(),
            segment_cycles: largest,
            segment: 1_000.0 / prover::MARGIN,
            tail: 0.0,
        };
        // Without a prover, room for any.
        assert!(openings.room_for(&[0; 32], u64::MAX).is_ok());
        openings.prover = Some(prover::Prover::ready_at(dir.path(), speed));
        let commit = |n: u8| {
            let id = [n; 32];
            let store = openings.store();
            store
                .insert(
                    &id,
                    0,
                    false,
                    false,
                    &deposit(u32::from(n)),
                    &[0; 32],
                    funded(),
                )
                .unwrap();
            store
                .set_coins(&id, &[deposit(100 + u32::from(n))])
                .unwrap();
        };
        let room = |openings: &Openings| openings.room_for(&[0; 32], largest);
        for n in 1..=3 {
            commit(n);
        }
        assert!(room(&openings).is_ok());
        commit(4);
        let full = room(&openings).unwrap_err();
        assert_eq!(full.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(full.reason.contains("no room"), "{}", full.reason);
        // Not counted: an opening not funded, given up, ended, or the mock
        // authority's, nor the opening asking itself.
        assert!(openings.room_for(&[4; 32], largest).is_ok());
        openings
            .store()
            .insert(&[5; 32], 0, false, false, &deposit(5), &[0; 32], funded())
            .unwrap();
        openings
            .store()
            .insert(&[6; 32], 0, true, false, &deposit(6), &[0; 32], funded())
            .unwrap();
        openings
            .store()
            .set_coins(&[6; 32], &[deposit(106)])
            .unwrap();
        assert!(room(&openings).is_err());
        openings.store().end(&[4; 32], 100).unwrap();
        assert!(room(&openings).is_ok());
        commit(7);
        assert!(openings.abandon_idle(&[7; 32], i64::MAX).unwrap().is_some());
        assert!(room(&openings).is_ok());
        // The operator's scale: a slower prover than measured.
        commit(8);
        assert!(room(&openings).is_err());
        // Terms of a longer window since (Mutinynet's 2,880 blocks to
        // assert in) leave these contracts theirs: no more room than
        // before, where that window alone would hold them all.
        let longer = Timing::of(ChainProfile::Mutinynet, terms::RANGE).unwrap();
        let theirs = terms::proof_blocks_of(&base);
        assert!(longer.proof_blocks() > 100 * theirs);
        let before = std::mem::replace(&mut *openings.timing.write().unwrap(), longer);
        assert!(room(&openings).is_err());
        *openings.timing.write().unwrap() = before;
        let mut scaled = test_openings(dir.path());
        scaled.prover = openings.prover.take();
        scaled.scale_proofs(0.5).unwrap();
        assert!(room(&scaled).is_ok());
        assert!(scaled.scale_proofs(0.0).is_err());
        // Not ready: nothing admitted, and why.
        scaled.prover.as_ref().unwrap().not_ready("no GPU");
        let why = room(&scaled).unwrap_err().reason;
        assert!(why.contains("not ready (no GPU)"), "{why}");
    }

    #[test]
    fn sweeping_cannot_abandon_a_busy_opening_or_unlock_one_signed_since_selection() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        let id = [3; 32];
        openings
            .store()
            .insert(&id, 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        openings.store().set_coins(&id, &[deposit(1)]).unwrap();
        assert_eq!(openings.store().stale(i64::MAX).unwrap(), vec![id]);
        openings.busy().insert(id);
        assert!(openings.abandon_idle(&id, i64::MAX).unwrap().is_none());
        openings
            .store()
            .save(&id, HubPhase::Funded as u8, true, &[0; 32], funded())
            .unwrap();
        openings.busy().remove(&id);
        assert!(openings.abandon_idle(&id, i64::MAX).unwrap().is_none());
        assert_eq!(openings.store().locked().unwrap(), vec![deposit(1)]);
        drop(openings);
        assert_eq!(
            Store::open(&crate::testing::hub_data(dir.path()))
                .unwrap()
                .locked()
                .unwrap(),
            vec![deposit(1)]
        );
    }

    /// An opening refused before it was stored gives up the deposit bound
    /// to it; not one stored, nor one another task steps.
    #[test]
    fn a_refused_opening_unbinds_its_deposit_only_if_never_stored() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        let released = Arc::new(Mutex::new(Vec::new()));
        let told = released.clone();
        openings.close_with(
            Arc::new(|_: &[u8], _, _, _, _| Ok(())),
            Arc::new(move |id: &[u8; 32]| told.lock().unwrap().push(*id)),
        );
        let (stored, busy, refused) = ([1; 32], [2; 32], [3; 32]);
        openings
            .store()
            .insert(&stored, 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        openings.busy().insert(busy);
        for id in [stored, busy, refused] {
            openings.unbind(&id);
        }
        assert_eq!(*released.lock().unwrap(), vec![refused]);
    }

    /// The openings under way, or signed and not funded, are counted at
    /// the store: one started meanwhile counts against the next. Its quote
    /// refused alike, before any node RPC, so that she asks no deposit for
    /// an opening it would refuse.
    #[tokio::test]
    async fn openings_are_admitted_only_below_both_caps() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        for n in 0..MAX_UNDER_WAY as u8 {
            assert!(!openings.advertise().full);
            let store = openings.store();
            assert!(run::admits(&store).is_ok());
            store
                .insert(
                    &[n; 32],
                    0,
                    true,
                    false,
                    &deposit(n.into()),
                    &[0; 32],
                    funded(),
                )
                .unwrap();
        }
        let why = run::admits(&openings.store()).unwrap_err().reason;
        assert!(why.contains("under way"), "{why}");
        // Said in its info, for a wallet to choose another hub by.
        assert!(openings.advertise().full);
        let Err(quoted) = openings.offer(terms::CAP, 200, terms::CAP).await else {
            panic!("quoted with no room");
        };
        assert_eq!(quoted.status, axum::http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(quoted.reason.contains("under way"), "{}", quoted.reason);
    }

    /// A hub holding a live contract under her own setup starts only with
    /// the setups taken: else none of its claims is answered, found only
    /// as one is made.
    #[test]
    fn a_hub_with_a_live_contract_under_her_own_setup_starts_only_with_setups() {
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        assert!(openings.check_own_setups().is_ok());
        let store = openings.store();
        store
            .insert(&[1; 32], 0, true, false, &deposit(1), &[0; 32], funded())
            .unwrap();
        store.save(&[1; 32], 0, true, &[0; 32], funded()).unwrap();
        // Under way, never signed: nothing of the hub's in it.
        store
            .insert(&[2; 32], 0, true, true, &deposit(2), &[0; 32], funded())
            .unwrap();
        drop(store);
        assert!(openings.check_own_setups().is_ok());
        let store = openings.store();
        store.save(&[2; 32], 0, true, &[0; 32], funded()).unwrap();
        drop(store);
        let why = openings.check_own_setups().unwrap_err().to_string();
        assert!(why.contains(&crate::hex_id(&[2; 32])), "{why}");
        assert!(!why.contains(&crate::hex_id(&[1; 32])), "{why}");
        assert!(why.contains("--contracts-own-setup-fee"), "{why}");
        // With the setups taken, it starts (saying hers is not ready).
        let limits = setups::Limits {
            memory: 1 << 30,
            time: Duration::from_secs(60),
        };
        let setups = setups::Setups::with(
            dir.path(),
            "false".into(),
            "false".into(),
            dir.path().into(),
            limits,
        )
        .unwrap();
        assert!(openings.setups.set(setups).is_ok());
        assert!(openings.check_own_setups().is_ok());
        // Told the operator once there is a way to.
        let told = Arc::new(Mutex::new(Vec::<String>::new()));
        let into = told.clone();
        openings.alert_with(Arc::new(move |m: &str| into.lock().unwrap().push(m.into())));
        let told = told.lock().unwrap();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains(&crate::hex_id(&[2; 32])), "{told:?}");
    }

    /// Upgraded from a release whose contracts were proven with RISC Zero,
    /// the hub starts only once none of them is live: it plays none.
    #[test]
    fn a_hub_with_a_live_contract_of_an_earlier_format_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let data = crate::testing::hub_data(dir.path());
        let store = Store::open(&data).unwrap();
        // Under way, never signed: nothing of the hub's in it.
        store
            .insert(&[1; 32], 0, true, false, &deposit(1), &[0; 32], funded())
            .unwrap();
        store
            .insert(&[2; 32], 0, true, false, &deposit(2), &[0; 32], funded())
            .unwrap();
        store.save(&[2; 32], 0, true, &[0; 32], funded()).unwrap();
        let db = rusqlite::Connection::open(dir.path().join("hub.sqlite")).unwrap();
        db.execute("UPDATE openings SET format = 4", []).unwrap();
        let why = refuse_unreadable(&store, &data).unwrap_err().to_string();
        assert!(why.contains(&crate::hex_id(&[2; 32])), "{why}");
        assert!(!why.contains(&crate::hex_id(&[1; 32])), "{why}");
        // Given up, it no longer holds the hub back (nor ended: the store).
        db.execute("UPDATE openings SET abandoned = 1", []).unwrap();
        assert!(refuse_unreadable(&store, &data).is_ok());
    }

    #[test]
    fn abandonment_rechecks_activity_and_returns_only_the_coins_actually_abandoned() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&crate::testing::hub_data(dir.path())).unwrap();
        let id = [4; 32];
        store
            .insert(&id, 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        store.set_coins(&id, &[deposit(1)]).unwrap();
        let db = rusqlite::Connection::open(dir.path().join("hub.sqlite")).unwrap();
        db.execute("UPDATE openings SET updated_at = 0", [])
            .unwrap();
        let before = crate::now() - 1;
        assert_eq!(store.stale(before).unwrap(), vec![id]);
        store.save(&id, 0, false, &[1; 32], funded()).unwrap();
        assert!(store.abandon(&id, before).unwrap().is_none());
        assert!(!store.row(&id).unwrap().unwrap().abandoned);
        // A candidate's coin snapshot is not an authorization to unlock it.
        store.set_coins(&id, &[deposit(2)]).unwrap();
        assert_eq!(
            store.abandon(&id, i64::MAX).unwrap(),
            Some(vec![deposit(2)])
        );
        assert!(store.abandon(&id, i64::MAX).unwrap().is_none());
        assert!(store.locked().unwrap().is_empty());
    }

    /// A holder's setup is paid for by a spend released at the hub, paying
    /// it the fee beyond its own: one paying less is refused, nothing
    /// released; the same spend again takes nothing more; it pays no other
    /// setup. No part is taken before.
    #[tokio::test]
    async fn a_setup_is_taken_once_a_spend_pays_for_it() {
        use axum::http::Request as HttpRequest;
        use std::sync::atomic::{AtomicU64, Ordering};

        const FEE: u64 = 40_000;
        let dir = tempfile::tempdir().unwrap();
        let openings = test_openings(dir.path());
        let limits = setups::Limits {
            memory: 1 << 30,
            time: Duration::from_secs(60),
        };
        let mut setups = setups::Setups::with(
            dir.path(),
            "false".into(),
            "false".into(),
            dir.path().into(),
            limits,
        )
        .unwrap();
        Arc::get_mut(&mut setups).unwrap().free = |_| Ok(u64::MAX);
        assert!(openings.setups.set(setups).is_ok());
        {
            let mut timing = openings.timing.write().unwrap();
            *timing = timing.with_own_setup_fee(Some(FEE));
        }
        // What the spend of the next request pays the hub beyond its fee,
        // and the spends released.
        let pays = Arc::new(AtomicU64::new(0));
        let released = Arc::new(AtomicU64::new(0));
        let (pays_sat, releases) = (pays.clone(), released.clone());
        openings.pay_setups_with(Arc::new(move |release, due| {
            assert_eq!(due, FEE);
            if pays_sat.load(Ordering::SeqCst) < due {
                return Err(Refused {
                    status: StatusCode::PAYMENT_REQUIRED,
                    reason: "the spend pays the hub too little".into(),
                });
            }
            releases.fetch_add(1, Ordering::SeqCst);
            // The spend's proposal: the keyset's first byte, here.
            Ok([release.keyset.0[0]; 32])
        }));
        let app = router(Arc::new(openings));
        let ask = |request: HttpRequest<Body>| {
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), 1 << 16).await;
                (status, String::from_utf8_lossy(&body.unwrap()).into_owned())
            }
        };
        let url = |route: &str, digest: u8| route.replace("{digest}", &hex::encode([digest; 32]));
        let status = |digest| async move {
            let url = url(SETUP, digest);
            ask(HttpRequest::get(url).body(Body::empty()).unwrap()).await
        };
        let pay = |digest, spend: u8| async move {
            let body = format!(r#"{{"keyset":"{spend:02x}","signed":"00","witness":"00"}}"#);
            let request = HttpRequest::post(url(SETUP_PAID, digest))
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            ask(request).await
        };
        let upload = |digest| async move {
            let length = *crate::setup::Part::Phase1.sizes().start();
            let request = HttpRequest::put(url(SETUP_PART, digest).replace("{part}", "phase1"))
                .header("content-length", length)
                .body(Body::empty())
                .unwrap();
            ask(request).await
        };
        assert_eq!(status(7).await.1, r#"{"state":"unpaid"}"#);
        // Not paid for: no part is taken.
        let (code, why) = upload(7).await;
        assert_eq!(code, StatusCode::PAYMENT_REQUIRED, "{why}");
        // Paying less: refused, nothing released, still unpaid.
        pays.store(FEE - 1, Ordering::SeqCst);
        let (code, why) = pay(7, 1).await;
        assert_eq!(code, StatusCode::PAYMENT_REQUIRED, "{why}");
        assert_eq!(released.load(Ordering::SeqCst), 0);
        assert_eq!(status(7).await.1, r#"{"state":"unpaid"}"#);
        // Paying the fee: taken.
        pays.store(FEE, Ordering::SeqCst);
        let (code, said) = pay(7, 1).await;
        assert_eq!(
            (code, said.as_str()),
            (StatusCode::OK, r#"{"state":"absent"}"#)
        );
        assert_eq!(released.load(Ordering::SeqCst), 1);
        assert_eq!(status(7).await.1, r#"{"state":"absent"}"#);
        // Again, by the same spend or another: nothing more is taken.
        assert_eq!(pay(7, 1).await.0, StatusCode::OK);
        assert_eq!(pay(7, 2).await.0, StatusCode::OK);
        assert_eq!(released.load(Ordering::SeqCst), 1);
        // The spend pays no other setup, and the other stays unpaid.
        let (code, why) = pay(8, 1).await;
        assert_eq!(code, StatusCode::CONFLICT, "{why}");
        assert_eq!(status(8).await.1, r#"{"state":"unpaid"}"#);
        // Paid for: its part is read, short of what the request said.
        let (code, why) = upload(7).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{why}");
        assert!(why.contains("bytes of the"), "{why}");
        assert_eq!(upload(8).await.0, StatusCode::PAYMENT_REQUIRED);
    }

    #[test]
    fn what_the_hub_charged_is_kept_with_the_openings_started_once_told() {
        let fee = |base| licash_api::SpendFee {
            base: licash::amount::Msat::sats(base),
        };
        let fees = |base, output_msat| licash_api::Fees {
            spend: fee(base),
            lock: fee(base),
            refund: fee(base),
            output_msat: licash::amount::Msat::from_msat(output_msat),
        };
        let dir = tempfile::tempdir().unwrap();
        let now = fees(1, 100);
        assert_eq!(opened_for_less(dir.path(), &now).unwrap(), 0);
        assert!(!dir.path().join("hub.sqlite").exists());
        let openings = test_openings(dir.path());
        let sign = |id: u8| {
            let store = openings.store();
            assert!(store
                .insert(
                    &[id; 32],
                    0,
                    true,
                    false,
                    &deposit(u32::from(id)),
                    &[0; 32],
                    funded()
                )
                .unwrap());
            store
                .save(&[id; 32], HubPhase::Funded as u8, true, &[0; 32], funded())
                .unwrap();
        };
        // Not told what it charges: nothing kept.
        sign(1);
        assert_eq!(opened_for_less(dir.path(), &now).unwrap(), 0);
        let kept = || -> i64 {
            let db = rusqlite::Connection::open(dir.path().join("hub.sqlite")).unwrap();
            db.query_row(
                "SELECT count(*) FROM openings WHERE fees IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(kept(), 0);

        openings.charging(fees(1, 50));
        sign(2);
        assert_eq!(kept(), 1);
        // One never signed, one whose deposit is another's, one given up.
        assert!(openings
            .store()
            .insert(&[3; 32], 0, true, false, &deposit(3), &[0; 32], funded())
            .unwrap());
        assert!(!openings
            .store()
            .insert(&[4; 32], 0, true, false, &deposit(3), &[0; 32], funded())
            .unwrap());
        openings.store().abandon(&[3; 32], i64::MAX).unwrap();
        openings.charging(now);
        sign(5);

        // Only the one signed for less, in one fee, than it charges now.
        assert_eq!(opened_for_less(dir.path(), &now).unwrap(), 1);
        assert_eq!(opened_for_less(dir.path(), &fees(1, 50)).unwrap(), 0);
        assert_eq!(opened_for_less(dir.path(), &fees(1, 101)).unwrap(), 2);
        assert_eq!(opened_for_less(dir.path(), &fees(0, 0)).unwrap(), 0);
        // Read by a hub that reopens them, and still of its version.
        drop(openings);
        let reopened = test_openings(dir.path());
        assert_eq!(reopened.store().signed_ids().unwrap().len(), 3);
        assert_eq!(signed(dir.path()).unwrap(), 3);
    }

    #[test]
    fn openings_read_as_stored_with_their_terms_and_none_are_made() {
        let dir = tempfile::tempdir().unwrap();
        assert!(openings(dir.path()).unwrap().is_empty());
        assert!(!dir.path().join("hub.sqlite").exists());
        let store = Store::open(&crate::testing::hub_data(dir.path())).unwrap();
        assert!(openings(dir.path()).unwrap().is_empty());
        store
            .insert(&[1; 32], 0, true, false, &deposit(0), &[0; 32], funded())
            .unwrap();
        store
            .save(&[1; 32], HubPhase::Funded as u8, true, &[0; 32], funded())
            .unwrap();
        // A state that does not read, given up.
        store
            .insert(&[2; 32], 0, true, false, &deposit(1), &[0; 32], b"state")
            .unwrap();
        store.abandon(&[2; 32], i64::MAX).unwrap();
        let all = openings(dir.path()).unwrap();
        let [funded, abandoned] = &all[..] else {
            panic!("two openings, not {all:?}");
        };
        assert_eq!(funded.id, [1; 32]);
        assert_eq!(funded.phase, Some(HubPhase::Funded));
        assert!(funded.mock && funded.signed && !funded.abandoned);
        assert!(funded.updated_at >= funded.created_at && funded.created_at > 0);
        let terms = funded.terms.as_ref().unwrap();
        let peek = Hub::peek(&crate::testing::opened().hub).unwrap();
        let parts = peek.base.parts();
        assert_eq!(
            (terms.cap, terms.close, terms.fee, terms.reserve),
            (
                u64::from(parts.cap),
                parts.graph.close_height,
                parts.fees.opening_fee_quote,
                parts.graph.reserve_alice
            )
        );
        // A 17-bit graph, her reserve 20 000 sat and the hub's 100 000.
        assert_eq!(
            (
                terms.cap,
                terms.close,
                terms.fee,
                terms.reserve,
                terms.graph
            ),
            (131_071, 504, 3_000, 20_000, (1 << 17) - 1 + 120_000)
        );
        assert_eq!(terms.funding, peek.funding.map(|tx| tx.compute_txid()));
        assert!(terms.funding.is_some());
        assert_eq!(abandoned.phase, Some(HubPhase::Termed));
        assert!(abandoned.abandoned && !abandoned.signed);
        assert_eq!(abandoned.terms, None);
    }

    /// A standby takes no step of its own before it is ripe, nor on a
    /// ledger older than it; its first marks it acted, durably, and every
    /// way it pays, signs or posts fails it before then.
    #[test]
    fn a_standby_acts_late_on_a_fresh_ledger_and_marks_it_first() {
        let dir = tempfile::tempdir().unwrap();
        let hub = test_openings(dir.path());
        // A hub: at once, and never marked.
        assert!(hub.ready(&[1; 32], 500, true, 0).unwrap());
        assert!(hub.unacted("posted").is_ok());
        assert_eq!(hub.proves_from(110, 100, 300), 110);
        std::fs::write(dir.path().join(standby::RESTORED), "").unwrap();
        let standby = test_openings(dir.path());
        standby.defer_as_standby();
        assert!(standby.unacted("posted").is_err());
        // Its proof started halfway to the assertion's deadline.
        assert_eq!(standby.proves_from(110, 100, 300), 200);
        // Opened at 100: due at 120 and not fresh, a step with no deadline
        // waits; one with a deadline stops it.
        standby.round_at(100);
        assert!(!standby.ready(&[1; 32], 99 + 21, false, 119).unwrap());
        assert!(!standby.ready(&[1; 32], 120, false, 120).unwrap());
        assert!(!standby.stale());
        assert!(!standby.ready(&[1; 32], 120, true, 120).unwrap());
        assert!(standby.stale());
        assert!(!dir.path().join(standby::ACTED).exists());
        // Opened again later: it acts, marked first.
        let standby = test_openings(dir.path());
        standby.defer_as_standby();
        standby.round_at(120);
        assert!(standby.fresh(120, true, 120));
        assert!(!dir.path().join(standby::ACTED).exists());
        assert!(standby.ready(&[1; 32], 120, true, 125).unwrap());
        assert!(dir.path().join(standby::ACTED).exists());
        assert!(standby.unacted("posted").is_ok());
        // Opened again: still acted, whatever the age of its ledger, and
        // never stopped to be restored.
        let standby = test_openings(dir.path());
        standby.defer_as_standby();
        standby.round_at(10);
        assert!(standby.unacted("posted").is_ok());
        assert!(standby.ready(&[2; 32], 120, true, 125).unwrap());
        standby.round_at(10_000);
        assert!(!standby.stale());
    }

    /// A standby not acted stops for a newer ledger once it played on its
    /// own for a quarter of the response window: a contract opened since
    /// is not in it.
    #[test]
    fn a_standby_not_acted_is_restored_every_quarter_window() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(standby::RESTORED), "").unwrap();
        let standby = test_openings(dir.path());
        standby.defer_as_standby();
        let every = standby.refresh();
        assert!(every >= 1);
        standby.round_at(100);
        standby.round_at(100 + every - 1);
        assert!(!standby.stale());
        standby.round_at(100 + every);
        assert!(standby.stale());
        // A hub, never.
        let hub = test_openings(dir.path());
        hub.round_at(100);
        hub.round_at(100_000);
        assert!(!hub.stale());
        // Nor a standby nothing restores: it plays on what it has.
        std::fs::remove_file(dir.path().join(standby::RESTORED)).unwrap();
        let manual = test_openings(dir.path());
        manual.defer_as_standby();
        manual.round_at(100);
        manual.round_at(100_000);
        assert!(!manual.stale());
        assert!(manual.fresh(150, true, 150_000));
    }
}
