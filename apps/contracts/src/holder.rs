//! The holder's side of openings, in her wallet: [`open`] a contract at
//! a hub she trusts, [`resume`] those under way and watch their F, and
//! [`list`] them. Her deposit is a coin of the wallet's, signed into F by
//! it; her change returns to its fallback address. She may fund part of
//! the contract herself, the hub issuing her notes of as much once F is
//! buried ([`funded`]). One her hub left silent she forces closed, in
//! [`recovery`]. What a hub charged as a contract opened there is the most
//! it may charge her since, until she agrees to more: [`fees`]. Her
//! contracts at a hub share her notes there out, to show and to claim
//! alike: [`claims`].

pub mod activation;
pub mod backup;
mod chain;
pub mod claims;
mod driver;
mod eta;
pub mod exit;
pub mod fees;
mod fold;
pub mod funded;
#[cfg(feature = "node")]
pub(crate) mod node;
pub mod paid;
pub mod pool;
pub mod recovery;
pub mod safety;
mod store;
pub mod txlock;

use std::{
    collections::{HashMap, HashSet},
    path::Path,
};

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use bitcoin::OutPoint;
use licash_contract::opening::{Ceilings, Holder, Out, Quote, Start};
use licash_contract::wire::{Kind, Wanted};
use licash_wallet::{SilentCoin, Transport, Wallet};

pub use chain::{fee_rate_of, Chain, RATE_BLOCKS};
use driver::Driver;
pub use driver::{garbled, latest_opening, stepping, traffic, Traffic};
pub use eta::{eta, Eta, Stage};
pub use fold::close;
pub use licash_contract::opening::{Fate, Phase};
#[cfg(feature = "node")]
pub use node::Node;
pub use store::{kept, Contract};
use store::{New, Store};

use crate::{Offer, Opening, QUOTE};

/// Blocks from a recovery's assertion deadline to the close, at least:
/// as the regtest fixture has.
pub const AFTER_ASSERT: u32 = 140;

/// Blocks to spare beyond the windows after an assertion, for what is
/// published in them to confirm.
const SPARE: u32 = 12;

/// Blocks from a recovery's assertion deadline to the close on `quote`:
/// the hub's challenge, her answer to it and the delays on what she is
/// paid after, with `SPARE` blocks to confirm in; [`AFTER_ASSERT`] at
/// least.
pub fn after_assert(quote: &Quote) -> u32 {
    let g = &quote.graph;
    let windows: u32 = [g.challenge_window, g.answer_window, g.delta, g.delta_prime]
        .map(u32::from)
        .iter()
        .sum();
    (windows + SPARE).max(AFTER_ASSERT)
}

/// The fewest useful blocks ([`useful_blocks`]) a contract is offered for
/// on the networks with a week of blocks to pay in: 1,008 of Bitcoin's,
/// and as many of signet's and Mutinynet's (8.4 hours there).
pub const LEAST_USEFUL: u32 = 1_008;

/// The fewest useful blocks a contract is offered for on `profile`:
/// [`LEAST_USEFUL`], but for regtest's, none. Its tests mine a few hundred
/// blocks a contract, fewer than its exit's plan holds back ([`useless_blocks`]),
/// so they have no week of blocks to pay in and no least length is asked.
pub const fn least_useful(profile: licash::spend::ChainProfile) -> u32 {
    match profile {
        licash::spend::ChainProfile::Core30DefaultRegtest => 0,
        _ => LEAST_USEFUL,
    }
}

/// The blocks she has to respond to the hub's request, at least.
pub const RESPONSE_WINDOW: u16 = 8;

/// Blocks a contract may close sooner than she asked, its hub counting
/// from a checkpoint behind her tip: the 6 a checkpoint is buried, as many
/// the hub's scan may trail by, as many its quote may age, and her tip
/// some ahead of its. A hub quoting an older checkpoint would sell her
/// blocks it never covers.
pub const STALE_CHECKPOINT: u32 = 36;

/// What she asks of a hub.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// Blocks from now to the close, when the hub's collateral returns
    /// to it: at most what the hub offers.
    pub blocks: u32,
    /// The most she pays to open, in sat: `u64::MAX` for no ceiling of
    /// hers, a price no one saw, bounded then by what is sane of her coin
    /// ([`fees::costly`]).
    pub max_price: u64,
    /// The least notes it protects, in sat, of terms she chooses within
    /// the hub's range (its info's), over `blocks` from the hub's quote: any
    /// number, up to a cap the hub takes ([`licash_api::cap_at_least`]);
    /// none for her part and `inbound` only ([`fit`]), and its fixed terms
    /// at a hub with no range.
    pub cap: Option<u32>,
    /// The notes past her part it protects, in sat, the hub funding them
    /// on its terms (its interest on its part): liquidity she may receive
    /// in. 0 for none, the contract all hers but what makes it a cap the
    /// hub takes (under [`licash_api::MIN_REST`] sat, or the least).
    pub inbound: u32,
    /// The coin she deposits: none for the smallest free that a contract
    /// absorbs whole ([`fit`]). Her coin pays the price and all the rest
    /// she funds of the contract herself, issued her as notes at the hub
    /// once F is buried: no change comes back from it.
    pub deposit: Option<OutPoint>,
    /// The key of her own Groth16 setup the contract's proofs are to
    /// verify under, one the hub holds ready ([`crate::setup`]): none for
    /// SP1's public one. Its fee more ([`licash_api::ContractRange::own_setup`]).
    pub setup: Option<std::sync::Arc<lichen_babe::sp1::Key>>,
}

/// Open a contract at `hub`, a hub `wallet` trusts, on its offer now:
/// its keyset one the hub shows the wallet, its terms as `ask`ed, its
/// price within it, her deposit the coin she names or else the smallest
/// free that a contract absorbs whole ([`fit`]). Kept in `wallet_file`, the wallet's directory,
/// from her first message on, with the fees the hub charges now: the most
/// it may charge her since ([`fees`]). Refused at a hub charging more
/// than is sane ([`fees::abusive`]), or, of no ceiling of hers on its
/// price, for a contract costing more than is sane of her coin
/// ([`fees::costly`]).
/// Driven once: an upload dropped leaves it to [`resume`].
pub async fn open<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &Path,
    hub: &str,
    ask: Ask,
) -> Result<Contract> {
    open_at(wallet, chain, wallet_file, hub, ask, true, 0).await
}

/// How many times [`open_with`] resumes an opening that failed short of
/// F but for a refusal: over Tor, a 25 MB instance's upload drops now and
/// then, a step's answer too.
const RESUMES: u32 = 2;

/// [`open`], resumed at once, up to `RESUMES` times, should it fail
/// short of F but for a refusal.
pub async fn open_with<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &Path,
    hub: &str,
    ask: Ask,
) -> Result<Contract> {
    open_at(wallet, chain, wallet_file, hub, ask, true, RESUMES).await
}

/// [`open_with`], at a hub charging more than is sane too
/// ([`fees::abusive`]), or of a contract costing more than is sane of her
/// coin ([`fees::costly`]): for her who was told, and asks all the same.
pub async fn open_anyway<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &Path,
    hub: &str,
    ask: Ask,
) -> Result<Contract> {
    open_at(wallet, chain, wallet_file, hub, ask, false, RESUMES).await
}

/// One opening as [`open_once`], or, refused as the hub quotes otherwise
/// now (its fee surcharged since, say), given up and made once more on a
/// quote asked anew: within her ceilings still. Turned away busy at its
/// start, made anew a while later, as [`driver::Busy`] waits.
async fn open_at<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &Path,
    hub: &str,
    ask: Ask,
    sane: bool,
    resumes: u32,
) -> Result<Contract> {
    let (mut requoted, mut busy, mut again) = (false, driver::Busy::default(), 0);
    loop {
        match open_once(wallet, chain, wallet_file, hub, ask.clone(), sane, resumes).await {
            Err(e) if !requoted && e.downcast_ref::<driver::Requote>().is_some() => {
                tracing::info!(%hub, "its quote refused as the hub's no longer: asked again: {e:#}");
                requoted = true;
            }
            Err(e)
                if e.downcast_ref::<driver::Later>().is_some()
                    && again < driver::OPENS_AGAIN
                    && busy.wait().await =>
            {
                again += 1;
                tracing::info!(%hub, again, "turned away busy: opening again: {e:#}");
            }
            opened => return opened,
        }
    }
}

/// Refused unless the hub of `info`, at `hub`, speaks this wallet's
/// [`licash_api::PROTOCOL`], or tells none (an older hub, whose is not
/// known): before anything of a contract is sent to it or paid for.
pub(crate) fn speaks(hub: &str, info: &licash_api::Info) -> Result<()> {
    match info.protocol {
        Some(theirs) if theirs != licash_api::PROTOCOL => bail!(
            "{hub} speaks Licash protocol {theirs}, this wallet {}: no contract opens there \
             until the one behind is updated",
            licash_api::PROTOCOL
        ),
        _ => Ok(()),
    }
}

/// Refused if the hub at `hub`, saying `info` of itself, showed another
/// party other keysets than this wallet keeps ([`Wallet::disputed`]): no
/// contract opens there, for notes a hub may tell apart.
fn undisputed<T: Transport>(wallet: &Wallet<T>, hub: &str, info: &licash_api::Info) -> Result<()> {
    if wallet.disputed(&info.address)? {
        return Err(licash_wallet::Error::Disputed {
            hub: hub.to_owned(),
        }
        .into());
    }
    Ok(())
}

async fn open_once<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &Path,
    hub: &str,
    ask: Ask,
    sane: bool,
    resumes: u32,
) -> Result<Contract> {
    let hub = hub.trim_end_matches('/').to_owned();
    let trust = crate::trust(wallet.network())?;
    let trusted = wallet.hubs()?;
    let (_, info) = trusted
        .iter()
        .find(|(url, _)| *url == hub)
        .with_context(|| format!("{hub} is no hub this wallet trusts"))?;
    undisputed(wallet, &hub, info)?;
    // What it charges now, not as the wallet last heard: her ceilings.
    let now = wallet.hub_info(&hub).await;
    let now = now.map_err(|e| anyhow!("{hub}'s fees: {e}"))?;
    speaks(&hub, &now)?;
    let contracts = now
        .contracts
        .with_context(|| format!("{hub} opens no contracts"))?;
    if let Some(why) = fees::abusive(&now.fees).filter(|_| sane) {
        bail!("{hub} charges more than is sane, {why}: no contract opens there unless asked all the same");
    }
    let store = Store::open(wallet_file)?;
    // Its quote of the least it offers tells the notes her part is
    // funded in, and the dust her coin may leave.
    let least_offer = least_offer(wallet, &hub, &contracts.range, ask.blocks).await?;
    // A graph before the slim one returns her reserve at the close to a
    // deposit of the hub's, which no hub takes any more: it opens none.
    ensure!(
        licash::recovery::reserve_free(least_offer.quote.graph.id),
        "{hub} quotes a graph before the slim one, whose contracts return her reserve to a deposit no hub takes: no contract opens there"
    );
    // Under her own setup, priced as the hub prices one.
    let range = match &ask.setup {
        None => contracts.range,
        Some(_) => contracts
            .range
            .own_setup()
            .with_context(|| format!("{hub} opens no contract under a setup of her own"))?,
    };
    let pricing = Pricing {
        range: &range,
        lends: contracts.funds,
    };
    let dust = least_offer.quote.graph.dust;
    let least = ask.cap.unwrap_or(0);
    let free = free(wallet, &store)?;
    let is_runes = least_offer.quote.rune.is_some();
    // Guard against UTXO poisoning: when opening a Runes contract and an `ord`
    // indexer is configured, filter out any wallet UTXOs carrying Runes or
    // inscriptions so Alice never accidentally hands over or burns collectibles
    // as her BTC opening fee coin.
    let free = if is_runes {
        btc_only_coins(free).await
    } else {
        free
    };
    let (coin, fitted) = if is_runes {
        // For Runes contracts, Alice's deposit coin pays only the BTC opening fee
        // (and optional reserve_alice == 0); the Rune pool is funded via `ord`.
        let cap = ask
            .cap
            .unwrap_or(range.min_cap)
            .clamp(range.min_cap, range.max_cap);
        let funded_units: u32 = 1;
        let needed_btc = range.price(cap, ask.blocks, funded_units).max(dust);
        let matches_btc = |v: u64| v >= needed_btc && v - needed_btc < dust;
        let coin = match ask.deposit {
            Some(named) => free
                .into_iter()
                .find(|c| c.outpoint == named && matches_btc(c.value))
                .with_context(|| {
                    format!("{named}: runes deposit coin must hold {needed_btc}..{} sat", needed_btc + dust)
                })?,
            None => free
                .into_iter()
                .filter(|c| matches_btc(c.value))
                .min_by_key(|c| c.value)
                .with_context(|| {
                    format!(
                        "no free BTC coin of {needed_btc}..{} sat for runes opening fee",
                        needed_btc + dust
                    )
                })?,
        };
        (
            coin,
            Fit {
                cap,
                funded: funded_units,
            },
        )
    } else {
        match ask.deposit {
            Some(named) => {
                let coin = free.into_iter().find(|c| c.outpoint == named);
                let coin = coin.with_context(|| format!("{named}: no coin free to deposit"))?;
                let fitted = fit(&pricing, ask.blocks, coin.value, dust, least, ask.inbound)
                    .with_context(|| format!("{named}: {NO_FIT}"))?;
                (coin, fitted)
            }
            None => smallest_fit(free, &pricing, ask.blocks, dust, least, ask.inbound)
                .with_context(|| format!("no coin free to deposit: {NO_FIT}"))?,
        }
    };
    let chosen = (fitted.cap, ask.blocks);
    let setup = ask.setup.as_ref().map(|k| k.digest());
    let offer = offer_of(wallet, &hub, chosen, u64::from(fitted.funded), setup).await?;
    let keysets = info
        .keysets()
        .map_err(|e| anyhow!("{hub}'s keysets: {e:?}"))?;
    ensure!(
        keysets.contains(&offer.quote.keyset),
        "{hub} quotes on a keyset it does not show its wallets"
    );
    let price = offer.price();
    ensure!(
        price <= ask.max_price,
        "{hub} asks {price} sat to open, more than {}",
        ask.max_price
    );
    // Of a price she bounded, she chose it: the bound is hers.
    let reserve = offer.quote.graph.reserve_alice;
    let unbounded = ask.max_price == u64::MAX;
    if let Some(why) = fees::costly(price, reserve, coin.value)
        .filter(|_| sane && unbounded && offer.quote.rune.is_none())
    {
        bail!(
            "{hub}'s contract costs more than is sane, {why}: it opens only if asked all the same"
        );
    }
    let funded = u64::from(fitted.funded);
    // Quoted as she priced it: her coin is spent whole.
    let needed_btc = if offer.quote.rune.is_some() {
        price.max(dust)
    } else {
        price + funded
    };
    let left = coin.value.checked_sub(needed_btc);
    ensure!(
        left.is_some_and(|left| left < dust),
        "{hub} quotes {price} sat and her part of {funded} for a coin of {}, not what it \
         absorbs: ask again",
        coin.value
    );
    ensure!(
        licash::recovery::reserve_free(offer.quote.graph.id),
        "{hub} quotes a graph before the slim one, whose contracts return her reserve to a deposit no hub takes: no contract opens there"
    );
    // From the slim graph she has no reserve to afford one: her forced close
    // is paid from coins of her own, which it asks of her when she forces it.
    tracing::info!(
        %hub,
        "no reserve of hers in this contract: a forced close is paid from coins of hers on Bitcoin"
    );
    let tip = chain.height().await.map_err(|e| anyhow!(e))?;
    let at = offer.quote.chain.checkpoint.height();
    ensure!(
        at <= tip,
        "{hub} is at block {at}, the chain at {tip}: try again"
    );
    // Hers: the hub's quote is checked against it.
    let checkpoint = chain.checkpoint(at).await.map_err(|e| anyhow!(e))?;
    let wanted = wanted(&offer, tip, ask.blocks)?;
    let deposit = coin.outpoint;
    let coin = wallet
        .silent_coin_output(&deposit)?
        .context("a coin gone")?;
    let funded_notes = funded_notes(wallet, &offer.quote, funded)?;
    // No reserve of hers returns at the close: the default pays the hub
    // alone, and the form the Base asks of it is empty.
    let close = licash_contract::wire::CloseOffer {
        script: bitcoin::ScriptBuf::new(),
        fee: 0,
    };
    let secrets = wallet.contract_secrets();
    let start = Start {
        seed: secrets.seed,
        quote: offer.quote.clone(),
        deposit,
        coin: coin.clone(),
        // Her reserve back after a corrected payout, and what her claim
        // pays: to her wallet, which finds it as any payment.
        payout: wallet.fallback_address()?.script_pubkey(),
        wanted,
        checkpoint,
        funded: funded_notes,
        close,
        setup: ask.setup,
    };
    let ctx = licash_contract::opening::Context { tip, trust };
    let (holder, outs) = Holder::start(start, &ctx)?;
    let id = holder.id();
    // Her Open signed by the coin she deposits: hers to open on.
    let open = outs.iter().find_map(|out| match out {
        Out::Send(message) if Kind::peek(message) == Some(Kind::Open) => Some(message),
        _ => None,
    });
    let digest = Opening::digest(&offer.quote, open.context("an opening without its Open")?);
    let signature = wallet.sign_with_coin(&deposit, digest)?;
    let new = New {
        id,
        hub: &hub,
        mock: trust.mock,
        deposit,
        value: coin.value.to_sat(),
        price,
        cap: offer.quote.cap,
        assert_height: wanted.request_height,
        close_height: wanted.close_height,
        since: tip,
        state: &holder.to_bytes(),
    };
    store.insert_under(&new, &now.fees, funded)?;
    tracing::info!(id = %crate::hex_id(&id), %hub, %deposit, price, funded, mock = trust.mock, "opening a contract");
    let mut driver = Driver {
        wallet,
        chain,
        store: &store,
        trust,
        hub,
        id,
        holder: Some(holder),
        quote: Some((offer.quote, signature)),
        took_f: Default::default(),
        unversioned: now.protocol.is_none(),
    };
    let driven = driver.drive(outs).await;
    let driven = driver.carry_on(driven, resumes).await;
    driver.settle(driven)?;
    refresh(&driver, chain).await?;
    found(&store, &id)
}

/// How long an opening may take, from her first message to her signing
/// F: over Tor, minutes, an hour at worst. Its hub gives up one idle for
/// an hour; resumed past this, an upload dropped would be sent again and
/// again, 25 MB at a time.
pub const OPENS_WITHIN: i64 = 86_400;

/// The openings this process found it cannot load: those whose F she
/// signed, kept as they are, not read again at each of the app's syncs
/// for nothing. Not stored: a later build may read them.
fn unreadable() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<[u8; 32]>> {
    static UNREADABLE: std::sync::Mutex<std::collections::BTreeSet<[u8; 32]>> =
        std::sync::Mutex::new(std::collections::BTreeSet::new());
    UNREADABLE.lock().unwrap_or_else(|e| e.into_inner())
}

/// An opening at `phase`, begun at `began`, still short of her signing F
/// [`OPENS_WITHIN`] later, at `now`: to give up. She never signed her
/// deposit into an F, so none can confirm, and her coin is free.
fn overdue(phase: Phase, began: i64, now: i64) -> bool {
    phase < Phase::Signing && now - began > OPENS_WITHIN
}

/// Carry on with the openings in `wallet_file` under way, and see where the F
/// of each signed stands: every contract, the newest first. Nothing is
/// made in `wallet_file` if none was ever opened there.
pub async fn resume<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &Path,
) -> Result<Vec<Contract>> {
    let Some(store) = Store::existing(wallet_file)? else {
        return Ok(Vec::new());
    };
    let tip = chain.height().await.map_err(|e| anyhow!(e))?;
    let trust = crate::trust(wallet.network())?;
    let now = crate::now();
    for contract in store.list()? {
        let id = contract.id;
        if contract.over(tip) || contract.fate == Some(Fate::Dead) {
            continue;
        }
        // Live: carried on, F broadcast again and its fate found anew, only
        // once its block left the chain.
        if contract.fate == Some(Fate::Live) {
            match unburied_f(&store, chain, &id).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(e) => {
                    tracing::warn!(id = %crate::hex_id(&id), "following F's block: {e:#}");
                    continue;
                }
            }
        }
        if unreadable().contains(&id) {
            continue;
        }
        if overdue(contract.phase, contract.created_at, now) {
            tracing::warn!(id = %crate::hex_id(&id), "an opening not opened in a day: given up");
            store.abandon(&id, "not opened in a day")?;
            // Reserved if she signed her deposit into F, a step unstored:
            // her signature never left.
            if let Some(f) = contract.funding {
                let _ = wallet.abandon_silent(&f);
            }
            continue;
        }
        let (state, _) = store.state(&id)?;
        let secrets = wallet.contract_secrets();
        let ctx = licash_contract::opening::Context { tip, trust };
        let holder = match Holder::load(&state, &secrets.seed, &ctx) {
            Ok(holder) => holder,
            Err(e) => {
                // One that cannot be read (opened under programs this build
                // does not name, say) holds up none of the others: given up
                // if she never signed its F, else kept as it is.
                tracing::warn!(id = %crate::hex_id(&id), "loading an opening: {e:#}");
                store.abandon(&id, &format!("cannot be carried on: {e}"))?;
                unreadable().insert(id);
                continue;
            }
        };
        let mut driver = Driver {
            wallet,
            chain,
            store: &store,
            trust,
            hub: contract.hub.clone(),
            id,
            holder: Some(holder),
            quote: None,
            took_f: Default::default(),
            unversioned: false,
        };
        // Her coin taken back from F, which she signed first: nothing more
        // to tell its hub.
        let resumed = match canceled(wallet, driver.holder()) {
            Some(_) => Ok(()),
            None => driver.resume().await,
        };
        if let Err(e) = driver.settle(resumed) {
            tracing::warn!(id = %crate::hex_id(&id), "resuming an opening: {e:#}");
            // Her deposit signed into F: watched all the same, and her
            // coin taken back if the hub never answers F whole.
            if driver.holder().phase() < Phase::Funded {
                continue;
            }
        }
        if let Err(e) = refresh(&driver, chain).await {
            tracing::warn!(id = %crate::hex_id(&id), "watching F: {e:#}");
        }
    }
    funded::collect(wallet, &store, tip).await;
    // Openings paid for with notes: opened once their coin is hers.
    paid::carry_on(wallet, chain, wallet_file, &store).await;
    let all = store.list()?;
    drop(store);
    // As they stand now: one newly buried, or past its time.
    if let Err(e) = fees::agree(wallet, wallet_file, Some(tip)) {
        tracing::warn!("what her contracts' hubs may charge: {e:#}");
    }
    Ok(all)
}

/// Whether F of the live contract `id` left the chain since found buried:
/// the block it was found in, followed for as long as the contract lasts
/// however deep (a reorganization deeper than any expected takes it out
/// all the same), replaced. Its fate is then open again, to be found
/// anew. One found live by a build before, or buried deep under one, is
/// not followed: trusted as it stands.
async fn unburied_f(store: &Store, chain: &impl Chain, id: &[u8; 32]) -> Result<bool> {
    let Some((height, hash)) = store.fate_block(id)? else {
        return Ok(false);
    };
    match chain.hash(height).await {
        Ok(now) if now == hash => Ok(false),
        Ok(_) => {
            tracing::warn!(id = %crate::hex_id(id), height, "F's block left the chain: its fate found again");
            store.unbury(id)?;
            Ok(true)
        }
        // A chain shorter, or not read: looked at again next time.
        Err(e) => {
            tracing::debug!(id = %crate::hex_id(id), "no block at {height}: {e}");
            Ok(false)
        }
    }
}

/// The contracts in `wallet_file`, the newest first: none if none was ever
/// opened there.
pub fn list(wallet_file: &Path) -> Result<Vec<Contract>> {
    match Store::existing(wallet_file)? {
        Some(store) => store.list(),
        None => Ok(Vec::new()),
    }
}

/// Her reserve in each of `contracts` of `wallet_file`, in sat, by id, as
/// each opening's stored quote has it ([`Holder::reserve`]): read once
/// for this process, as it never changes. None of one whose state this
/// build does not read (opened under RISC Zero, say): not guessed.
pub fn reserves(wallet_file: &Path, contracts: &[Contract]) -> Result<HashMap<[u8; 32], u64>> {
    type Known = HashMap<(std::path::PathBuf, [u8; 32]), Option<u64>>;
    static KNOWN: std::sync::LazyLock<std::sync::Mutex<Known>> =
        std::sync::LazyLock::new(Default::default);
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    let mut store = None;
    let mut each = HashMap::with_capacity(contracts.len());
    for c in contracts {
        let key = (wallet_file.to_path_buf(), c.id);
        let reserve = match known.get(&key) {
            Some(reserve) => *reserve,
            None => {
                let store = match &mut store {
                    Some(store) => store,
                    None => match Store::existing(wallet_file)? {
                        Some(opened) => store.insert(opened),
                        None => return Ok(each),
                    },
                };
                let (state, _) = store.state(&c.id)?;
                let read = Holder::reserve(&state);
                if let Err(e) = &read {
                    let id = crate::hex_id(&c.id);
                    tracing::warn!(%id, "a contract's reserve cannot be read: {e:#}");
                }
                *known.entry(key).or_insert(read.ok())
            }
        };
        if let Some(reserve) = reserve {
            each.insert(c.id, reserve);
        }
    }
    Ok(each)
}

/// Her reserves held in `contracts` of `wallet_file` at `tip`, in sat:
/// hers, on Bitcoin in each, counted in her balance though not to spend
/// until it ends. Held from when its price left her wallet (its funding
/// buried, or among `paying`, the fundings her coins went into, in a block
/// not yet buried or in none) until it is over or a forced close of it is
/// past giving up, which spends the reserve on its fees. Its return at the
/// end, as notes or on Bitcoin, counts as they do. None of one whose terms
/// this build does not read.
pub fn reserved(
    wallet_file: &Path,
    contracts: &[Contract],
    tip: u32,
    paying: &[bitcoin::Txid],
) -> Result<u64> {
    let spending: HashSet<[u8; 32]> = recovery::recoveries(wallet_file)?
        .into_iter()
        .filter(|r| r.irrevocable)
        .map(|r| r.id)
        .collect();
    let held: Vec<Contract> = (contracts.iter())
        .filter(|c| holds_reserve(c, tip, &spending, paying))
        .cloned()
        .collect();
    Ok(reserves(wallet_file, &held)?.values().sum())
}

/// What each fold of `contracts` of `wallet_file` pays her wallet, in sat, by
/// the fold's txid: her claim (the notes it retired) and her reserve, whatever
/// the fee, which the hub pays. Of the contracts whose fold the hub signed,
/// which her recovery keeps ([`recovery::Recovery::fold`], the txid the
/// contract was folded by) while it still folds or is done: a fold only begun,
/// whose signature never came, pays nothing, nor does a close that moved on.
/// The money is hers on Bitcoin from then on, though no coin of it is seen
/// until a scan finds the fold. None of a fold that pays her nothing.
pub fn fold_returns(
    wallet_file: &Path,
    contracts: &[Contract],
) -> Result<Vec<(bitcoin::Txid, u64)>> {
    let folded: Vec<(&Contract, bitcoin::Txid)> = (contracts.iter())
        .filter(|c| c.abandoned.is_none())
        .filter_map(|c| c.folded.map(|txid| (c, txid)))
        .collect();
    if folded.is_empty() {
        return Ok(Vec::new());
    }
    let signed: HashMap<[u8; 32], (bitcoin::Txid, u64)> = recovery::recoveries(wallet_file)?
        .into_iter()
        .filter(|r| {
            r.irrevocable && matches!(r.stage, recovery::Stage::Folding | recovery::Stage::Done)
        })
        .filter_map(|r| r.fold.map(|txid| (r.id, (txid, r.claimed))))
        .collect();
    let owned: Vec<Contract> = (folded.iter())
        .filter(|(c, txid)| signed.get(&c.id).is_some_and(|(fold, _)| fold == txid))
        .map(|(c, _)| (*c).clone())
        .collect();
    if owned.is_empty() {
        return Ok(Vec::new());
    }
    let reserves = reserves(wallet_file, &owned)?;
    Ok(owned
        .iter()
        .filter_map(|c| {
            let (txid, claim) = signed.get(&c.id).copied()?;
            Some((txid, claim + reserves.get(&c.id).copied().unwrap_or(0)))
        })
        .filter(|(_, sat)| *sat > 0)
        .collect())
}

/// Whether her reserve in `c` is held at `tip`, as [`reserved`] says,
/// `spending` the contracts a forced close past giving up spends.
pub fn holds_reserve(
    c: &Contract,
    tip: u32,
    spending: &HashSet<[u8; 32]>,
    paying: &[bitcoin::Txid],
) -> bool {
    let paid = c.fate == Some(Fate::Live) || c.funding.is_some_and(|f| paying.contains(&f));
    paid && !c.over(tip) && !spending.contains(&c.id)
}

/// The hubs `wallet` trusts in the order its payment codes name them: those
/// whose contracts in `wallet_file`, live at `tip`, have the most room to protect
/// more than is held there first, then those holding the least, so that
/// what payers pay is protected and does not pile up at one hub; then by
/// URL.
pub fn code_hubs<T: Transport>(
    wallet: &Wallet<T>,
    wallet_file: &Path,
    tip: u32,
) -> Result<Vec<String>> {
    let contracts = list(wallet_file)?;
    let balance = wallet.balance()?;
    let mut hubs = Vec::new();
    for (url, _) in wallet.hubs()? {
        let urls = wallet.hub_urls(&url)?;
        let at = |hub: &str| {
            urls.iter()
                .any(|u| u.trim_end_matches('/') == hub.trim_end_matches('/'))
        };
        let held = |b: &licash_wallet::Balance| at(&b.hub).then_some(b.available + b.pending);
        let held = (balance.iter().filter_map(held))
            .fold(
                licash::amount::Msat::ZERO,
                licash::amount::Msat::saturating_add,
            )
            .sat_floor();
        let live = contracts.iter().filter(|c| c.live(tip) && c.at(&urls));
        let caps: u64 = live.map(|c| u64::from(c.cap)).sum();
        hubs.push((url, held, caps));
    }
    Ok(rank_code_hubs(hubs))
}

/// Whether `wallet` may stop trusting the hub at `url` at `tip` (0 if
/// unknown, which judges the least over): refused while any contract of
/// hers at it, reached by any URL the wallet knows it by (or `url`
/// itself), is not [`Contract::over`], or a recovery of one is not over,
/// or an opening paid for with notes there has not ended ([`paid::list`]).
/// Reads only: a wallet that never kept a contract has none. Should what
/// is kept not be read (a recovery of a state this build cannot decode
/// is outstanding, too), it is refused, as not known to be free.
pub fn check_hub_removal<T: Transport>(wallet: &Wallet<T>, url: &str, tip: u32) -> Result<()> {
    let mut urls = wallet.hub_urls(url)?;
    urls.push(url.to_owned());
    let Some(store) =
        Store::existing(wallet.path()).with_context(|| format!("{url}'s contracts not read"))?
    else {
        return Ok(());
    };
    let kept = || format!("{url}'s contracts not read");
    let contracts = store.list().with_context(kept)?;
    let there: Vec<&Contract> = contracts.iter().filter(|c| c.at(&urls)).collect();
    if let Some(c) = there.iter().find(|c| !c.over(tip)) {
        bail!(
            "{url} holds contract {} of hers, not over: remove the hub once it is",
            crate::hex_id(&c.id)
        );
    }
    let ended = [recovery::Stage::Done, recovery::Stage::Lost].map(recovery::Stage::as_str);
    let recoveries = store.recoveries().with_context(kept)?;
    let recovering = (recoveries.iter())
        .find(|r| !ended.contains(&r.stage.as_str()) && there.iter().any(|c| c.id == r.id));
    if let Some(r) = recovering {
        bail!(
            "{url} holds a recovery of hers ({}), not over: remove the hub once it is",
            crate::hex_id(&r.id)
        );
    }
    let paid = store.paid().with_context(kept)?;
    let at = |hub: &str| {
        let hub = hub.trim_end_matches('/');
        urls.iter().any(|u| u.trim_end_matches('/') == hub)
    };
    if paid.iter().any(|p| p.ended.is_none() && at(&p.hub)) {
        bail!("{url} has an opening she paid for with notes, not over: remove the hub once it is");
    }
    Ok(())
}

/// `hubs`, each with what is held there and the caps of its live
/// contracts, as [`code_hubs`] orders them.
fn rank_code_hubs(mut hubs: Vec<(String, u64, u64)>) -> Vec<String> {
    hubs.sort_by(|(a, held_a, caps_a), (b, held_b, caps_b)| {
        let room = |held: &u64, caps: &u64| caps.saturating_sub(*held);
        (room(held_b, caps_b).cmp(&room(held_a, caps_a)))
            .then(held_a.cmp(held_b))
            .then(a.cmp(b))
    });
    hubs.into_iter().map(|(url, ..)| url).collect()
}

/// A live contract of hers at `hub`, F buried, its hub held to `fees`, kept
/// in the wallet's file `wallet_file` as opening one leaves it: for tests of
/// what such a contract holds a wallet to, which need none opened.
#[cfg(feature = "testing")]
#[doc(hidden)]
pub fn seed_contract(wallet_file: &Path, hub: &str, fees: &licash_api::Fees) -> Result<()> {
    use bitcoin::hashes::Hash as _;
    let store = Store::open(wallet_file)?;
    let new = New {
        id: [1; 32],
        hub,
        mock: true,
        deposit: OutPoint {
            txid: bitcoin::Txid::all_zeros(),
            vout: 0,
        },
        value: 60_000,
        price: 23_000,
        cap: 4_096,
        assert_height: 360,
        close_height: 500,
        since: 200,
        state: b"",
    };
    store.insert_under(&new, fees, 0)?;
    store.settle_fate(&new.id, Fate::Live, None)
}

/// A funded contract of `saved` kept in `store` as opening it leaves it:
/// live, `funded` sat of it hers, its hub `hub`. Its id.
#[cfg(any(test, feature = "testing"))]
fn keep_funded(
    store: &Store,
    saved: &crate::testing::Opened,
    hub: &str,
    funded: u64,
) -> Result<[u8; 32]> {
    use bitcoin::hashes::Hash as _;
    use licash_contract::opening::{Context, Fate, Phase, Trust};
    let ctx = Context {
        tip: 0,
        trust: Trust::mock(),
    };
    let holder = Holder::load(&saved.holder, &saved.seed, &ctx)?;
    let id = holder.id();
    let o = holder.signed()?;
    let deposit = o.base.deposit_outpoint();
    let new = New {
        id,
        hub,
        mock: true,
        deposit: OutPoint {
            txid: bitcoin::Txid::from_byte_array(deposit.txid),
            vout: deposit.index,
        },
        value: 60_000,
        price: 23_000,
        cap: o.base.parts().cap,
        assert_height: o.base.parts().graph.request_height,
        close_height: o.base.parts().graph.close_height,
        since: 7,
        state: &saved.holder,
    };
    store.insert_under(&new, &licash_api::Fees::default(), funded)?;
    store.save(
        &id,
        Phase::Funded,
        Some(o.funding.compute_txid()),
        &saved.holder,
    )?;
    store.settle_fate(&id, Fate::Live, None)?;
    Ok(id)
}

/// A live contract of hers at `hub` in the wallet's file `wallet_file`, as
/// [`seed_contract`] leaves one, but a real one: opened with the mock
/// authority under the wallet's contract seed, funded, its signed
/// transaction graph and the hub's signatures kept, so that a backup record
/// is made of it. The wallet must keep its own seed. Its id.
#[cfg(feature = "testing")]
#[doc(hidden)]
pub fn seed_funded_contract(wallet_file: &Path, hub: &str) -> Result<[u8; 32]> {
    let wallet = Wallet::open(wallet_file, crate::testing::Offline)?;
    let saved =
        crate::testing::build_for(licash::recovery::SLIM_FROM, wallet.contract_secrets().seed);
    keep_funded(&Store::open(wallet_file)?, &saved, hub, 5_000)
}

/// Check a restored store before installing it, without advancing a driver
/// or touching the chain: every recovery row must be one this build carries
/// on, and every signed opening it can read must have the instances its
/// recovery needs. An opening this build cannot read is carried as it was,
/// as on the phone it came from; it covers nothing here either.
pub fn validate_backup<T: Transport>(wallet: &Wallet<T>, wallet_file: &Path) -> Result<()> {
    let Some(store) = Store::existing(wallet_file)? else {
        return Ok(());
    };
    recovery::validate_backup(&store).context("this backup needs a newer version of the app")?;
    let ctx = licash_contract::opening::Context {
        tip: 0,
        trust: crate::trust(wallet.network())?,
    };
    let keys = wallet.contract_secrets();
    for c in store.list()? {
        if c.phase < Phase::Funded {
            continue;
        }
        let (state, _) = store.state(&c.id)?;
        if let Err(e) = Holder::load(&state, &keys.seed, &ctx).and_then(|holder| holder.signed()) {
            tracing::warn!(id = %crate::hex_id(&c.id), "restoring an unreadable opening as is: {e:#}");
        }
    }
    Ok(())
}

/// Financial and technical details from the holder's kept signed opening.
#[derive(Clone)]
pub struct Inspection {
    pub address: String,
    pub locked: u64,
    pub payout_pool: u64,
    pub holder_reserve: u64,
    pub hub_reserve: u64,
    /// What her reserve affords a forced close of the most notes, sat/vB.
    pub forced_close_rate: f64,
    pub claim_limit: u32,
    pub note_limit: u32,
    pub keyset: String,
    pub graph_version: u32,
    pub program: String,
    /// The granularity of a claim paid through a dispute (Lichen's `u`),
    /// in sat.
    pub payout_unit: u64,
    /// The smallest output of that payout, `u * 2^low_bits`, in sat: a
    /// claim is paid in outputs of it times powers of two, less is rounded
    /// down.
    pub smallest_output: u64,
    /// The payout's output beyond its binary ones (`u * R`), in sat: 0 if
    /// the cap leaves none.
    pub extra_output: u64,
}

/// Read only when requested. Earlier opening stages may not have a signed
/// graph yet, in which case these details are unavailable rather than guessed.
pub fn inspect<T: Transport>(
    wallet: &Wallet<T>,
    wallet_file: &Path,
    id: &[u8; 32],
    tip: u32,
) -> Result<Inspection> {
    let secrets = wallet.contract_secrets();
    // Kept where [`keep_signed_graphs`] says: what was signed does not change.
    safety::kept_once(
        &INSPECTIONS,
        "licash/holder/inspection",
        (id, &secrets.seed),
        || {
            let store = Store::existing(wallet_file)?.context("no contracts")?;
            let (state, _) = store.state(id)?;
            let ctx = licash_contract::opening::Context {
                tip,
                trust: crate::trust(wallet.network())?,
            };
            let opening = Holder::load(&state, &secrets.seed, &ctx)?.signed()?;
            let network = match wallet.network() {
                licash::spend::ChainProfile::Core30Mainnet => bitcoin::Network::Bitcoin,
                licash::spend::ChainProfile::Core30DefaultRegtest => bitcoin::Network::Regtest,
                _ => bitcoin::Network::Signet,
            };
            inspection(&opening, network)
        },
    )
}

static INSPECTIONS: std::sync::Mutex<Vec<([u8; 32], Inspection)>> =
    std::sync::Mutex::new(Vec::new());

fn inspection(
    opening: &licash_contract::opening::Opening,
    network: bitcoin::Network,
) -> Result<Inspection> {
    let parts = opening.base.parts();
    let script = opening.babe.tree()?.script_pubkey();
    let locked = opening
        .funding
        .output
        .iter()
        .find(|out| out.script_pubkey == script)
        .context("no contract output")?
        .value
        .to_sat();
    ensure!(
        locked == parts.graph_value()?,
        "contract lock disagrees with its signed terms"
    );
    Ok(Inspection {
        address: bitcoin::Address::from_script(&script, network)?.to_string(),
        locked,
        payout_pool: u64::from(parts.pool()?),
        holder_reserve: parts.graph.reserve_alice,
        hub_reserve: parts.graph.reserve_hub,
        forced_close_rate: licash_contract::reserve::affordable_rate_at_most(&parts.graph) as f64
            / 1_000.0,
        claim_limit: parts.cap,
        note_limit: parts
            .limits
            .max_authorizations
            .min(licash::claim::MAX_ITEMS as u32),
        keyset: crate::hex_id(parts.keyset.id()),
        graph_version: parts.recipe.graph_version,
        program: crate::hex_id(&parts.recipe.program),
        payout_unit: parts.graph.unit_sats,
        smallest_output: parts.graph.unit_sats << parts.graph.low_bits,
        extra_output: parts.graph.unit_sats * u64::from(parts.rest()?),
    })
}

/// Precisely what live contracts can claim now, by id: what their
/// recoveries would claim of the notes at their hubs, shared out among
/// them ([`claims`]), from the terms they opened with rather than current
/// hub offers. One under recovery shows none: its recovery fixes its notes
/// once, and it cannot also protect those left over or received after.
/// It still takes its share, which the others then cannot claim. Each
/// claims the lock branches owed first, which leave less of its cap to
/// notes: the refunds owed, and the pays owed that it is the one to
/// claim. One whose opening cannot be read or is of
/// an untrusted holder program covers nothing; this never triggers
/// recovery or reserves notes.
pub fn coverage<T: Transport>(
    wallet: &Wallet<T>,
    wallet_file: &Path,
    contracts: &[Contract],
    tip: u32,
) -> Result<std::collections::HashMap<[u8; 32], u64>> {
    let Some(store) = Store::existing(wallet_file)?.filter(|_| tip > 0) else {
        return Ok(std::collections::HashMap::new());
    };
    let held = wallet.balance()?;
    let live = coverage_order(contracts, tip, &held, &HashSet::new());
    let terms = claims::terms(wallet, &store, &live, tip)?;
    let mut hubs = Vec::new();
    for (url, _) in wallet.hubs()? {
        hubs.push(wallet.hub_urls(&url)?);
    }
    let mut claimants = std::collections::BTreeMap::new();
    for o in wallet.owed_locks()? {
        if let Some(id) = activation::claimant(wallet, &store, wallet_file, &o, tip)? {
            claimants.insert(o.id, id);
        }
    }
    for w in wallet.tx_watches()? {
        if let Some(id) = activation::claimant_tx(wallet, &store, wallet_file, &w, tip)? {
            claimants.insert(w.id, id);
        }
    }
    let pays =
        |slot: &[u8; 32], pay: &licash_wallet::LockClaim| claimants.get(&pay.id) == Some(slot);
    let mut amounts = claims::shared_out(&live, &terms, &hubs, |slots| {
        Ok::<_, anyhow::Error>(wallet.recoverable(slots, tip, Some(&pays))?)
    })?;
    let recovering: HashSet<_> = store.recoveries()?.into_iter().map(|r| r.id).collect();
    amounts.retain(|id, _| !recovering.contains(id));
    Ok(amounts)
}

fn coverage_order<'a>(
    contracts: &'a [Contract],
    tip: u32,
    held: &[licash_wallet::Balance],
    recovering: &HashSet<[u8; 32]>,
) -> Vec<&'a Contract> {
    let mut live: Vec<_> = contracts
        .iter()
        .filter(|c| {
            tip > 0
                && c.live(tip)
                && !recovering.contains(&c.id)
                && held
                    .iter()
                    .any(|at| at.hub.trim_end_matches('/') == c.hub.trim_end_matches('/'))
        })
        .collect();
    live.sort_by_key(|c| (c.assert_height, c.id));
    live
}

/// The coin of `wallet`'s that [`open`] would deposit of `least` sat at
/// least (`least`), with the contracts in `wallet_file`: the smallest free.
/// None if no coin does.
pub fn coin<T: Transport>(
    wallet: &Wallet<T>,
    wallet_file: &Path,
    least: u64,
) -> Result<Option<SilentCoin>> {
    Ok(smallest(coins(wallet, wallet_file)?, least))
}

/// The coins of `wallet`'s free to deposit, with the contracts in `wallet_file`:
/// confirmed on Bitcoin, unspent and no other contract's deposit, the
/// largest first.
pub fn coins<T: Transport>(wallet: &Wallet<T>, wallet_file: &Path) -> Result<Vec<SilentCoin>> {
    let mut coins = match Store::existing(wallet_file)? {
        Some(store) => free(wallet, &store)?,
        None => free_of(wallet, &[])?,
    };
    coins.sort_by_key(|c| std::cmp::Reverse(c.value));
    Ok(coins)
}

/// What a hub charges for a contract and lends of it, as her coin is
/// fitted to one: terms she chooses within its range.
#[derive(Clone, Copy, Debug)]
pub struct Pricing<'a> {
    pub range: &'a licash_api::ContractRange,
    /// The most of a contract's cap it lends, as it last said: what her
    /// part leaves of the cap. Unbounded if it did not say.
    pub lends: Option<u32>,
}

impl<'a> Pricing<'a> {
    /// As the hub's info says its contracts are.
    pub fn of(contracts: &'a licash_api::Contracts) -> Self {
        Self {
            range: &contracts.range,
            lends: contracts.funds,
        }
    }

    /// What a contract of `cap` sat over `blocks` costs besides her part of
    /// it, `funded` sat, which her coin pays too.
    fn price(&self, cap: u32, blocks: u32, funded: u32) -> u64 {
        self.range.price(cap, blocks, funded)
    }

    /// The cap of a contract of a coin of `coin` sat that protects `want`
    /// sat, `least` at least: the smallest the hub takes. None if none is.
    fn cap_for(&self, coin: u64, want: u64, least: u32) -> Option<u32> {
        let range = self.range;
        let cap = range.cap_at_least(want.max(u64::from(least)))?;
        // Its cap at most so many times her coin, but the least, which any
        // coin may take.
        (cap == range.min_cap || u64::from(cap) <= coin.saturating_mul(u64::from(range.per_coin)))
            .then_some(cap)
    }

    /// Whether the hub lends what her part of `funded` sat leaves of a
    /// contract of `cap`.
    fn lends(&self, cap: u32, funded: u32) -> bool {
        self.lends
            .is_none_or(|most| cap.saturating_sub(funded) <= most)
    }
}

/// A contract that absorbs a coin whole: its cap and her part of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fit {
    pub cap: u32,
    pub funded: u32,
}

/// Why no contract absorbs a coin.
pub const NO_FIT: &str =
    "no contract of this hub absorbs it whole: a coin pays the price and funds \
     the rest of its part of the contract, leaving less than dust, and is not below the price or \
     beyond what its largest contract takes";

/// The smallest of `coins` that a contract absorbs whole ([`fit`]), with
/// the contract.
pub fn smallest_fit(
    mut coins: Vec<SilentCoin>,
    pricing: &Pricing,
    blocks: u32,
    dust: u64,
    least: u32,
    inbound: u32,
) -> Option<(SilentCoin, Fit)> {
    coins.sort_by_key(|c| c.value);
    coins.into_iter().find_map(|coin| {
        let fitted = fit(pricing, blocks, coin.value, dust, least, inbound)?;
        Some((coin, fitted))
    })
}

/// The contract that absorbs a coin of `coin` sat whole, over `blocks`:
/// her part the most her coin pays beyond the price, leaving less than
/// `dust` (one funded note of any amount, which a claim names); its cap the smallest the hub
/// takes of her part and `inbound` sat more, `least` at least, of which
/// the hub lends the rest, as much as it lends ([`Pricing`]). So with no inbound, the hub
/// funds nothing of it but what makes a cap. No change comes back from her
/// coin, so what is left of it is below what an output is worth. None if
/// no contract does.
pub fn fit(
    pricing: &Pricing,
    blocks: u32,
    coin: u64,
    dust: u64,
    least: u32,
    inbound: u32,
) -> Option<Fit> {
    let cap_of = |funded: u32| pricing.cap_for(coin, u64::from(funded) + u64::from(inbound), least);
    // What her coin pays for her part, `funded`: it grows with it, by no
    // more than 2 sat for each, the interest on the hub's part falling as
    // it rises and rounded down, and its cap rising with it.
    let pays = |funded: u32| {
        let cap = cap_of(funded)?;
        Some(u64::from(funded) + pricing.price(cap, blocks, funded))
    };
    let affords = |funded| pays(funded).is_some_and(|paid| paid <= coin);
    if !affords(1) {
        return None;
    }
    let (mut low, mut high) = (1, u32::try_from(coin).unwrap_or(u32::MAX));
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        match affords(mid) {
            true => low = mid,
            false => high = mid - 1,
        }
    }
    for funded in (1..=low).rev() {
        // A hub's interest may fall faster than her part rises: a smaller
        // part may cost more than her coin.
        let Some(left) = pays(funded).and_then(|paid| coin.checked_sub(paid)) else {
            continue;
        };
        if left >= dust {
            // Less of her part leaves more of her coin.
            break;
        }
        let Some(cap) = cap_of(funded) else { continue };
        if !pricing.lends(cap, funded) {
            continue;
        }
        return Some(Fit { cap, funded });
    }
    None
}

/// The offer of `hub` now of `range`'s least cap over `blocks`, all of it
/// hers: one the hub lends nothing of, to learn the notes her part is
/// funded in and the dust a coin may leave before her terms are fitted.
pub async fn least_offer<T: Transport>(
    wallet: &Wallet<T>,
    hub: &str,
    range: &licash_api::ContractRange,
    blocks: u32,
) -> Result<Offer> {
    let cap = range.min_cap;
    offer(wallet, hub, (cap, blocks), u64::from(cap)).await
}

/// The offer of `hub` now of `chosen` terms, a cap in sat over blocks,
/// `funded` sat of it hers. Refused unless of those terms exactly.
pub async fn offer<T: Transport>(
    wallet: &Wallet<T>,
    hub: &str,
    chosen: (u32, u32),
    funded: u64,
) -> Result<Offer> {
    offer_of(wallet, hub, chosen, funded, None).await
}

/// [`offer`], of a contract under her own setup, `setup` its digest, if
/// named: one the hub holds ready, its fee more.
async fn offer_of<T: Transport>(
    wallet: &Wallet<T>,
    hub: &str,
    (cap, blocks): (u32, u32),
    funded: u64,
    setup: Option<[u8; 32]>,
) -> Result<Offer> {
    let mut url = format!(
        "{}{QUOTE}?cap={cap}&blocks={blocks}",
        hub.trim_end_matches('/')
    );
    if funded > 0 {
        url.push_str(&format!("&funded={funded}"));
    }
    if let Some(digest) = setup {
        url.push_str(&format!("&setup={}", hex::encode(digest)));
    }
    // Turned away busy, asked again a while: see [`driver::Busy`].
    let mut busy = driver::Busy::default();
    let response = loop {
        let response = wallet.transport().request(&url, None).await;
        let response = response.map_err(|e| anyhow!("{hub}: {e}"))?;
        if response.status != 503 || !busy.wait().await {
            break response;
        }
    };
    ensure!(
        response.status == 200,
        "{hub} offers no contracts of {cap} sat over {blocks} blocks: status {}: {}",
        response.status,
        String::from_utf8_lossy(&response.body[..response.body.len().min(500)])
    );
    let offer = Offer::decode(&response.body).with_context(|| format!("{hub}'s offer"))?;
    let (quoted, lock) = (offer.quote.cap, offer.bounds.lock);
    ensure!(
        (quoted, lock) == (cap, blocks),
        "{hub} offers contracts of {quoted} sat over {lock} blocks, not {cap} over {blocks}"
    );
    ensure!(
        offer.funded() == funded,
        "{hub} offers contracts {} sat of which she funds, not {funded}",
        offer.funded()
    );
    Ok(offer)
}

/// The blocks she gives the hub to respond to her request in on `offer`:
/// the least it asks, [`RESPONSE_WINDOW`] at least, and long enough for
/// her publication to confirm deep in.
fn response_window(offer: &Offer) -> u16 {
    RESPONSE_WINDOW
        .max(offer.bounds.response_window)
        .max(offer.quote.graph.publication_window.saturating_add(2))
}

/// The windows of a recovery without the hub of a contract on `offer`,
/// her response window as she asks it: what she weighs before opening
/// ([`licash_api::ContractWindows::exit_blocks`]).
pub fn windows(offer: &Offer) -> licash_api::ContractWindows {
    let g = &offer.quote.graph;
    licash_api::ContractWindows {
        response: u32::from(response_window(offer)),
        contest: u32::from(g.contest_window),
        assert: u32::from(g.assert_window),
        challenge: u32::from(g.challenge_window),
        answer: u32::from(g.answer_window),
    }
}

/// Her deadlines on `offer` at `tip`: the close `blocks` ahead, no later
/// than the hub's bounds allow, the assertion deadline before it, her
/// window to contest the hub's response before that.
fn wanted(offer: &Offer, tip: u32, blocks: u32) -> Result<Wanted> {
    let bounds = &offer.bounds;
    ensure!(
        blocks <= bounds.lock,
        "{blocks} blocks, more than the hub's {}",
        bounds.lock
    );
    // The hub counts from its tip, at its checkpoint or past it.
    let latest = offer
        .quote
        .chain
        .checkpoint
        .height()
        .saturating_add(bounds.lock);
    let asked = tip.saturating_add(blocks);
    let close_height = asked.min(latest);
    ensure!(
        asked - close_height <= STALE_CHECKPOINT,
        "the hub quotes from block {}, {} behind the chain: ask again",
        offer.quote.chain.checkpoint.height(),
        tip.saturating_sub(offer.quote.chain.checkpoint.height())
    );
    let response_window = response_window(offer);
    let most = Ceilings::of(offer.quote.chain.checkpoint.profile()).window;
    ensure!(
        response_window <= most,
        "the hub asks {response_window} blocks to respond in, more than {most}"
    );
    let request_height = close_height
        .checked_sub(request_to_close(offer))
        .filter(|a| *a > tip)
        .with_context(|| format!("{blocks} blocks leave no time to recover in"))?;
    Ok(Wanted {
        request_height,
        close_height,
        response_window,
    })
}

/// The blocks from her request height to the close on `offer` ([`wanted`]):
/// her window to contest the hub's response, the hub's to assert and
/// everything [`after_assert`].
fn request_to_close(offer: &Offer) -> u32 {
    let g = &offer.quote.graph;
    after_assert(&offer.quote)
        + u32::from(response_window(offer))
        + u32::from(g.contest_window)
        + u32::from(g.assert_window)
}

/// The blocks of a contract's length that are no use for payments: from
/// its opening, a request she must make to recover, with the hub's window
/// to answer, her exit margin and a timeout's slack kept before it
/// ([`safety::Safety::request_by`]), her exit's day for a forced close, and
/// the full length of a lock the hub admits, `lock` blocks
/// ([`exit::full_lock`]), are spent before the block it is renewed by
/// ([`exit::renew_by`]).
pub fn useless_blocks(offer: &Offer, exit_margin: u32, lock: u32) -> u32 {
    request_to_close(offer)
        + u32::from(response_window(offer))
        + exit_margin
        + exit::TIMEOUT_SLACK
        + exit::DAY
        + lock
}

/// The blocks of a contract of `blocks` on `offer` that are of use: those
/// from its opening to the block it is renewed by, as the lock guard
/// holds the locks of the hub at `locks` to its exit's plan
/// ([`exit::renew_by`], `exit_margin` her consent's, or none).
pub fn useful_blocks(offer: &Offer, blocks: u32, exit_margin: u32, lock: u32) -> u32 {
    blocks.saturating_sub(useless_blocks(offer, exit_margin, lock))
}

/// The fewest blocks a contract on `offer` is worth opening for on
/// `profile`: those [`least_useful`] blocks are of use ([`useful_blocks`])
/// in; none where it asks no blocks of use.
pub fn least_blocks(
    profile: licash::spend::ChainProfile,
    offer: &Offer,
    exit_margin: u32,
    lock: u32,
) -> u32 {
    match least_useful(profile) {
        0 => 0,
        least => useless_blocks(offer, exit_margin, lock).saturating_add(least),
    }
}

/// The note she funds `funded` sat of a contract on `quote` with: one
/// note of that amount (any up to the cap), which a claim names should the
/// hub never issue it.
fn funded_notes<T: Transport>(
    wallet: &Wallet<T>,
    quote: &Quote,
    funded: u64,
) -> Result<licash_contract::wire::FundedNotes> {
    ensure!(
        funded <= u64::from(quote.cap),
        "{funded} sat funded, more than the {} sat contract",
        quote.cap
    );
    let (ephemeral, outputs) = wallet.funded_outputs(&quote.keyset, funded)?;
    Ok(licash_contract::wire::FundedNotes { ephemeral, outputs })
}

/// The coins of `wallet` free to deposit: unspent and no other
/// contract's deposit.
/// Filter `coins` to confirmed BTC-only UTXOs (zero Runes, zero inscriptions)
/// via `LICASH_ORD_URL` when configured. If `LICASH_ORD_URL` is unset (or built
/// without the `node` feature), returns `coins` unchanged.
pub(crate) async fn btc_only_coins(
    coins: Vec<licash_wallet::SilentCoin>,
) -> Vec<licash_wallet::SilentCoin> {
    #[cfg(feature = "node")]
    {
        let ord = std::env::var("LICASH_ORD_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())
            .and_then(|u| crate::ord::OrdClient::new(&u).ok());
        if let Some(ord) = ord {
            let mut clean = Vec::with_capacity(coins.len());
            for coin in coins {
                match ord.is_btc_only(coin.outpoint).await {
                    Ok(true) => clean.push(coin),
                    Ok(false) => {
                        tracing::info!(
                            outpoint = %coin.outpoint,
                            value = coin.value,
                            "skipping non-BTC-only wallet UTXO (carries Runes or inscription)"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            outpoint = %coin.outpoint,
                            "skipping wallet UTXO that failed ord BTC-only check: {e:#}"
                        );
                    }
                }
            }
            return clean;
        }
    }
    coins
}

fn free<T: Transport>(wallet: &Wallet<T>, store: &Store) -> Result<Vec<SilentCoin>> {
    let taken: Vec<OutPoint> = store
        .list()?
        .into_iter()
        .filter(|c| c.abandoned.is_none() && c.fate != Some(Fate::Dead))
        .map(|c| c.deposit)
        .collect();
    free_of(wallet, &taken)
}

fn free_of<T: Transport>(wallet: &Wallet<T>, taken: &[OutPoint]) -> Result<Vec<SilentCoin>> {
    let mut coins = wallet.silent_coins()?;
    coins.retain(|c| c.spending.is_none() && !taken.contains(&c.outpoint));
    Ok(coins)
}

/// The smallest of `coins` of `least` sat at least.
fn smallest(coins: Vec<SilentCoin>, least: u64) -> Option<SilentCoin> {
    coins
        .into_iter()
        .filter(|c| c.value >= least)
        .min_by_key(|c| c.value)
}

/// How many blocks after she signed her deposit into F first, F in none
/// and in no mempool her chain sees, she takes her coin back
/// (`refresh`): the hub, which alone holds F whole, withholds it, or
/// never heard.
pub const F_UNSEEN: u32 = 6;

/// Watch the F of the opening `driver` drives, once she signed it: its
/// fate stored, her coin freed if F can never confirm, or once it lapsed
/// unconfirmed; or spent back to her, if she signed first and F is seen
/// nowhere [`F_UNSEEN`] blocks on.
async fn refresh<T: Transport, C: Chain>(driver: &Driver<'_, T, C>, chain: &C) -> Result<()> {
    let holder = driver.holder();
    if holder.phase() != Phase::Funded {
        return Ok(());
    }
    let (_, since) = driver.store.state(&driver.id)?;
    let Some((fate, block)) = chain::fate(holder, chain, since).await? else {
        return Ok(());
    };
    driver.store.settle_fate(&driver.id, fate, block)?;
    if fate == Fate::Dead {
        driver.store.forget(&driver.id)?;
    }
    let tip = chain.height().await.map_err(|e| anyhow!(e))?;
    let free = fate == Fate::Dead || (fate == Fate::Open && holder.lapsed(tip));
    let Some(f) = holder.funding() else {
        return Ok(());
    };
    let txid = f.tx.compute_txid();
    if free {
        // Freed already, or spent: nothing to free.
        let _ = driver.wallet.abandon_silent(&txid);
        tracing::warn!(id = %crate::hex_id(&driver.id), %txid, ?fate, "F will not confirm: her coin freed");
    } else if fate == Fate::Open && cancel(driver, chain, holder, tip, block.is_some()).await? {
        // Canceled: F confirms no more, but a block taking it before.
    } else if fate == Fate::Open {
        // Her coin kept for F: a wallet rewinding past it, as a reorg
        // makes it, forgets what reserved it. Refused once a block
        // spends it, which is no matter.
        if let Err(e) = driver.wallet.sign_input(f.tx, f.prevouts, f.deposit) {
            tracing::debug!(id = %crate::hex_id(&driver.id), %txid, "her coin not kept again: {e}");
        }
    }
    Ok(())
}

/// Whether she canceled F, which she signed first: her deposit spent by
/// her wallet otherwise, with the height of the block it is spent in, if
/// any.
fn canceled<T: Transport>(wallet: &Wallet<T>, holder: &Holder) -> Option<Option<u32>> {
    let f = holder.funding()?;
    holder.signed_at()?;
    let deposit = f.tx.input[f.deposit].previous_output;
    match wallet.silent_spender(&deposit) {
        Ok(Some((by, at))) if by != f.tx.compute_txid() => Some(at),
        _ => None,
    }
}

/// Her coin spent back to her wallet, the cancel broadcast, if she signed
/// her deposit into F first and F is in no block (`in_block`, however
/// shallow) nor in a mempool her chain sees, [`F_UNSEEN`] blocks after she
/// signed: whether she canceled, now or before. F answered whole is handed
/// to the network first, and canceled only if refused (signed otherwise
/// by the hub, say): she never checks its signatures. The cancel pays at
/// most F's rate, so that it never takes the place of an F a mempool
/// holds, which may confirm still: it is left waiting there. One her
/// wallet cannot make (her coin no longer kept for F) is left undone.
async fn cancel<T: Transport, C: Chain>(
    driver: &Driver<'_, T, C>,
    chain: &C,
    holder: &Holder,
    tip: u32,
    in_block: bool,
) -> Result<bool> {
    let (Some(f), Some(at)) = (holder.funding(), holder.signed_at()) else {
        return Ok(false);
    };
    let txid = f.tx.compute_txid();
    let id = crate::hex_id(&driver.id);
    match canceled(driver.wallet, holder) {
        // In a block: nothing more to do.
        Some(Some(_)) => return Ok(true),
        // Broadcast again below.
        Some(None) => {}
        None => {
            if in_block || tip < at.saturating_add(F_UNSEEN) {
                return Ok(false);
            }
            match chain.in_mempool(&txid).await {
                Ok(Some(true)) => return Ok(false),
                Ok(_) => {}
                Err(e) => {
                    tracing::debug!(%id, %txid, "is F in a mempool: {e}");
                    return Ok(false);
                }
            }
            // F whole, taken from her this time already, or now: it may
            // confirm still.
            if holder.wholly_funded() {
                if driver.took_f.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(false);
                }
                match chain.broadcast(f.tx).await {
                    Ok(()) => {
                        tracing::warn!(%id, %txid, "F seen nowhere since she signed it: broadcast again");
                        return Ok(false);
                    }
                    Err(e) => tracing::warn!(%id, %txid, "F answered whole, refused: {e}"),
                }
            }
        }
    }
    let paid = (f.prevouts.iter().map(|o| o.value.to_sat()).sum::<u64>())
        .saturating_sub(f.tx.output.iter().map(|o| o.value.to_sat()).sum());
    // F's rate as she holds it, the hub's inputs unsigned: more than it
    // pays, yet her cancel, smaller, pays less than F in all, as one
    // taking its place must not.
    let most =
        bitcoin::FeeRate::from_sat_per_kwu((paid * 1_000 / f.tx.weight().to_wu().max(1)).max(250));
    let rate = match chain.fee_rate(6).await {
        Ok(Some(rate)) => rate.min(most),
        _ => most,
    };
    let tx = match driver.wallet.cancel_signed(f.tx, f.deposit, rate) {
        Ok(tx) => tx,
        Err(e) => {
            tracing::debug!(%id, %txid, "her coin not canceled: {e}");
            return Ok(false);
        }
    };
    let by = tx.compute_txid();
    match chain.broadcast(&tx).await {
        Ok(()) => {
            tracing::warn!(%id, %txid, cancel = %by, "F seen nowhere since she signed it: her coin spent back")
        }
        Err(e) => tracing::warn!(%id, %txid, cancel = %by, "broadcasting her cancel of F: {e}"),
    }
    Ok(true)
}

fn found(store: &Store, id: &[u8; 32]) -> Result<Contract> {
    store
        .list()?
        .into_iter()
        .find(|c| c.id == *id)
        .context("the contract just stored")
}

#[cfg(test)]
mod tests {
    use bitcoin::{hashes::Hash as _, Block, BlockHash, Transaction, TxOut, Txid};
    use licash::{chain::Checkpoint, spend::ChainProfile};
    use licash_wallet::{Blocks, Response};

    use super::*;
    use licash::amount::Msat;

    #[test]
    fn codes_name_the_hubs_with_room_to_protect_more_then_the_least_held() {
        let hub = |url: &str, held: u64, caps: u64| (url.to_owned(), held, caps);
        let hubs = vec![
            // Room for 50 more: first.
            hub("http://d.test", 50, 100),
            // Unprotected, or full: by what they hold, the least first.
            hub("http://c.test", 300, 0),
            hub("http://b.test", 10, 0),
            hub("http://e.test", 100, 100),
            // Room for 10 more: after the room for 50.
            hub("http://a.test", 0, 10),
            // As much as another: by URL.
            hub("http://f.test", 10, 0),
        ];
        let ranked = rank_code_hubs(hubs);
        let wanted = ["d", "a", "b", "f", "e", "c"].map(|h| format!("http://{h}.test"));
        assert_eq!(ranked, wanted);
    }

    fn range() -> licash_api::ContractRange {
        licash_api::ContractRange {
            min_cap: 131_071,
            max_cap: 16_777_215,
            min_blocks: 300,
            max_blocks: 52_560,
            per_coin: 4,
            reserve: 20_000,
            fee: 3_000,
            ppm_year: 20_000,
            ppm_year_funded: 0,
            year_blocks: licash_api::YEAR_BLOCKS,
            own_setup_fee: None,
        }
    }

    /// What her coin pays in a contract: her part and the price.
    fn pays(range: &licash_api::ContractRange, fit: Fit) -> u64 {
        u64::from(fit.funded) + range.price(fit.cap, 52_560, fit.funded)
    }

    /// Interest on her part and on the hub's that all but cancel her part
    /// out: rounded down, what her coin pays goes up and down by a sat as
    /// her part rises. Never taken past her coin.
    #[test]
    fn a_price_not_rising_with_her_part_never_takes_more_than_her_coin() {
        let range = licash_api::ContractRange {
            ppm_year: 1_299_900,
            ppm_year_funded: 300_000,
            ..range()
        };
        let year = licash_api::YEAR_BLOCKS;
        let cap = 131_071;
        let pays = |funded| u64::from(funded) + range.price(cap, year, funded);
        let coin = 193_378;
        assert!(pays(4_096) <= coin && pays(7) > coin);
        // Each part looked at, down from the most: the first that leaves
        // less than dust, never past her coin.
        let fitted = fit(
            &Pricing {
                range: &range,
                lends: None,
            },
            year,
            coin,
            330,
            0,
            0,
        )
        .unwrap();
        let paid = pays(fitted.funded);
        assert!(paid <= coin && coin - paid < 330, "{fitted:?} pays {paid}");
    }

    #[test]
    fn a_coin_is_absorbed_whole_by_a_contract_of_her_part() {
        let range = range();
        let fits = |coin| {
            fit(
                &Pricing {
                    range: &range,
                    lends: None,
                },
                52_560,
                coin,
                330,
                0,
                0,
            )
        };
        // 1 M sat: the price, and her part all the rest, the cap that part
        // (or under 512 sat more, a cap whose payout pays it exactly).
        let fitted = fits(1_000_000).unwrap();
        assert!(licash_api::is_cap(fitted.cap));
        assert!(
            fitted.cap - fitted.funded < licash_api::MIN_REST,
            "{fitted:?}"
        );
        assert!(fitted.funded > 1_000_000 - 24_000, "{fitted:?}");
        let left = 1_000_000 - pays(&range, fitted);
        assert!(left < 330, "{left} sat left over");
        // A part below the least cap: the least.
        let small = fits(150_000).unwrap();
        assert_eq!(small.cap, 131_071);
        assert!(150_000 - pays(&range, small) < 330);
        // A coin short of the price, and one beyond the largest contract.
        assert_eq!(fits(25_000), None);
        assert_eq!(fits(100_000_000), None);
        // Or of the cap she asks at least: a cover at most 4 times the coin.
        let asked = |least| {
            fit(
                &Pricing {
                    range: &range,
                    lends: None,
                },
                52_560,
                1_000_000,
                330,
                least,
                0,
            )
        };
        assert_eq!(asked(2_000_000).map(|f| f.cap), Some(2_000_000));
        assert_eq!(asked(5_000_000), None);
        // Or inbound she asks of the hub past her part, at its interest.
        let inbound = |inbound| {
            fit(
                &Pricing {
                    range: &range,
                    lends: None,
                },
                52_560,
                1_000_000,
                330,
                0,
                inbound,
            )
        };
        let more = inbound(500_000).unwrap();
        assert!(
            more.cap - more.funded - 500_000 < licash_api::MIN_REST,
            "{more:?}"
        );
        assert!(
            more.funded < fitted.funded,
            "the hub's interest on its part"
        );
        assert!(1_000_000 - pays(&range, more) < 330);
        assert_eq!(inbound(4_000_000), None, "a cover at most 4 times the coin");
    }

    #[test]
    fn every_coin_between_the_price_and_what_the_largest_contract_takes_is_absorbed() {
        let range = range();
        for coin in (26_000..8_000_000).step_by(99_991) {
            let fitted = fit(
                &Pricing {
                    range: &range,
                    lends: None,
                },
                52_560,
                coin,
                330,
                0,
                0,
            )
            .unwrap_or_else(|| panic!("no contract absorbs {coin}"));
            let paid = pays(&range, fitted);
            assert!(
                paid <= coin && coin - paid < 330,
                "{coin}: {fitted:?} pays {paid}"
            );
            assert!(fitted.funded >= 1 && fitted.funded <= fitted.cap);
            assert!(licash_api::is_cap(fitted.cap));
            // The hub's part only what makes a cap.
            assert!(
                fitted.cap == range.min_cap || fitted.cap - fitted.funded < licash_api::MIN_REST,
                "{coin}: {fitted:?}"
            );
        }
    }

    /// A coin fits a contract the hub lends the rest of, as much as it
    /// lends: her part more, a coin too small for it fitting none.
    #[test]
    fn a_coin_fits_a_contract_the_hub_lends_the_rest_of() {
        let range = range();
        let lending = |lends| Pricing {
            range: &range,
            lends: Some(lends),
        };
        let price = range.price(131_071, 52_560, 0);
        let fits = |lends, coin| fit(&lending(lends), 52_560, coin, 330, 0, 0);
        // Lending it all, any coin past the price fits the least cap.
        let all = fits(131_071, price + 1_000).unwrap();
        assert_eq!(all.cap, 131_071);
        // Lending 100 000 sat, her part the rest at least.
        assert_eq!(fits(100_000, price + 1_000), None);
        let coin = price + 31_071 + 200;
        assert!(fits(100_000, coin).unwrap().funded >= 31_071);
        // Lending none but what rounds her part up: all of it hers.
        assert_eq!(fits(511, coin), None);
        let whole = fits(511, range.price(131_071, 52_560, 131_071) + 131_071).unwrap();
        assert_eq!(
            whole,
            Fit {
                cap: 131_071,
                funded: 131_071
            }
        );
    }

    #[test]
    fn an_opening_short_of_her_signing_f_a_day_on_is_given_up() {
        let began = 1_794_900_000;
        let day = began + OPENS_WITHIN;
        for phase in [
            Phase::Started,
            Phase::Committed,
            Phase::Chosen,
            Phase::Consented,
        ] {
            assert!(!overdue(phase, began, day), "{phase:?} within a day");
            assert!(overdue(phase, began, day + 1), "{phase:?} past a day");
        }
        // Her deposit signed into F: never given up for its age.
        for phase in [Phase::Signing, Phase::Funded] {
            assert!(!overdue(phase, began, day + 365 * 86_400), "{phase:?}");
        }
    }

    #[test]
    fn inspection_uses_the_funded_graph_not_the_deposit_and_never_adds_the_cap_twice() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = Wallet::create(
            &dir.path().join("wallet.sqlite"),
            &[7; 32],
            ChainProfile::Core30DefaultRegtest,
            Nowhere,
        )
        .unwrap();
        let keys = wallet.contract_secrets();
        let holder = Holder::load(
            &crate::testing::opened().holder,
            &keys.seed,
            &licash_contract::opening::Context {
                tip: 0,
                trust: crate::trust(ChainProfile::Core30DefaultRegtest).unwrap(),
            },
        )
        .unwrap();
        let opening = holder.signed().unwrap();
        let info = inspection(&opening, bitcoin::Network::Regtest).unwrap();
        assert_eq!(
            info.locked,
            info.payout_pool + info.holder_reserve + info.hub_reserve
        );
        assert!(u64::from(info.claim_limit) <= info.payout_pool);
        assert_eq!(
            info.note_limit,
            (licash::claim::MAX_ITEMS as u32).min(opening.base.parts().limits.max_authorizations)
        );
        // The payout's granularity: its unit, its smallest output and the rest.
        let graph = &opening.base.parts().graph;
        assert_eq!(info.payout_unit, graph.unit_sats);
        assert_eq!(
            info.smallest_output,
            graph.unit_sats * (1 << graph.low_bits)
        );
        assert!(info.smallest_output >= info.payout_unit);
        assert_eq!(
            info.extra_output,
            graph.unit_sats * u64::from(opening.base.parts().rest().unwrap())
        );
        let address = info
            .address
            .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            .unwrap()
            .require_network(bitcoin::Network::Regtest)
            .unwrap();
        assert_eq!(
            address.script_pubkey(),
            opening.babe.tree().unwrap().script_pubkey()
        );
        assert_eq!(
            info.graph_version,
            opening.base.parts().recipe.graph_version
        );
    }

    /// Her reserve is held from when its price left her wallet until the
    /// contract is over or a forced close past giving up spends it.
    #[test]
    fn a_reserve_is_held_from_its_price_paid_until_the_contract_is_over() {
        let contract = |id, phase, fate| Contract {
            id: [id; 32],
            hub: "http://hub.example".into(),
            phase,
            mock: true,
            deposit: OutPoint::null(),
            value: 60_000,
            price: 23_000,
            cap: 4_096,
            assert_height: 360,
            close_height: 500,
            since: 200,
            funding: (phase == Phase::Funded).then(|| bitcoin::Txid::from_byte_array([id; 32])),
            fate,
            abandoned: None,
            created_at: 0,
            folded: None,
            funded: 0,
            funded_received: false,
            risc_zero: false,
            forced: false,
        };
        let none = HashSet::new();
        let holds = |c: &Contract, tip| holds_reserve(c, tip, &none, &[]);
        // Being opened, its coin still free: its price not paid yet.
        assert!(!holds(&contract(1, Phase::Consented, None), 300));
        let signed = contract(2, Phase::Funded, None);
        assert!(!holds(&signed, 300));
        // Its funding spending her coin, in no block yet: paid.
        let f = signed.funding.unwrap();
        assert!(holds_reserve(&signed, 300, &none, &[f]));
        // Her coin spent by another: not paid for it.
        let other = bitcoin::Txid::from_byte_array([9; 32]);
        assert!(!holds_reserve(&signed, 300, &none, &[other]));
        // Buried: held while protecting and ending, until it closes.
        let live = contract(3, Phase::Funded, Some(Fate::Live));
        assert!(holds(&live, 300));
        assert!(holds(&live, 360));
        assert!(!holds(&live, 500));
        // Its funding never to confirm, or given up: nothing held.
        assert!(!holds(&contract(4, Phase::Funded, Some(Fate::Dead)), 300));
        let mut abandoned = contract(5, Phase::Funded, Some(Fate::Live));
        abandoned.abandoned = Some("refused".into());
        assert!(!holds(&abandoned, 300));
        // Closed early: its reserve on its way back on Bitcoin.
        let mut folded = contract(6, Phase::Funded, Some(Fate::Live));
        folded.folded = Some(bitcoin::Txid::from_byte_array([6; 32]));
        assert!(!holds(&folded, 300));
        // A forced close past giving up spends it on fees.
        let forced = HashSet::from([[3; 32]]);
        assert!(!holds_reserve(&live, 300, &forced, &[]));
    }

    #[test]
    fn coverage_uses_live_trusted_contracts_in_deadline_and_id_order() {
        let contract = |id, deadline, fate| Contract {
            id: [id; 32],
            hub: "http://hub.example".into(),
            phase: Phase::Funded,
            mock: false,
            deposit: OutPoint::null(),
            value: 60_000,
            price: 23_000,
            cap: 4_096,
            assert_height: deadline,
            close_height: 500,
            since: 200,
            funding: None,
            fate: Some(fate),
            abandoned: None,
            created_at: 0,
            folded: None,
            funded: 0,
            funded_received: false,
            risc_zero: false,
            forced: false,
        };
        let mut other = contract(5, 320, Fate::Live);
        other.hub = "http://other.example".into();
        let all = [
            contract(3, 400, Fate::Live),
            contract(2, 380, Fate::Live),
            contract(1, 400, Fate::Live),
            contract(4, 350, Fate::Open),
            other,
        ];
        let held = [licash_wallet::Balance {
            hub: "http://hub.example/".into(),
            available: Msat::sats(104),
            pending: Msat::sats(1_000),
        }];
        let ids = |tip| {
            coverage_order(&all, tip, &held, &HashSet::new())
                .iter()
                .map(|c| c.id[0])
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(300), [2, 1, 3]);
        assert_eq!(ids(380), [1, 3]);
        assert!(ids(400).is_empty());
        assert!(ids(0).is_empty());
        assert_eq!(
            coverage_order(&all, 300, &held, &HashSet::from([[2; 32]]))
                .iter()
                .map(|c| c.id[0])
                .collect::<Vec<_>>(),
            [1, 3]
        );
    }

    #[test]
    fn a_restored_garbler_needs_no_instance_files_and_an_unreadable_opening_is_carried() {
        let dir = tempfile::tempdir().unwrap();
        let regtest = ChainProfile::Core30DefaultRegtest;
        let wallet = Wallet::create(
            &dir.path().join("wallet.sqlite"),
            &[7; 32],
            regtest,
            Nowhere,
        )
        .unwrap();
        // No contracts kept at all: nothing to check.
        validate_backup(&wallet, &dir.path().join("wallet.sqlite")).unwrap();
        let keys = wallet.contract_secrets();
        let ctx = licash_contract::opening::Context {
            tip: 0,
            trust: crate::trust(regtest).unwrap(),
        };
        let bytes = &crate::testing::opened().holder;
        let o = Holder::load(bytes, &keys.seed, &ctx)
            .unwrap()
            .signed()
            .unwrap();
        let id = o.base.parts().nonce;
        let store = Store::open(&crate::testing::wallet_file(dir.path())).unwrap();
        let insert = |id: [u8; 32], vout: u32, state: &[u8]| {
            store
                .insert(&New {
                    id,
                    hub: "http://hub.example",
                    mock: true,
                    deposit: OutPoint {
                        txid: bitcoin::Txid::all_zeros(),
                        vout,
                    },
                    value: 60_000,
                    price: 23_000,
                    cap: 4_096,
                    assert_height: 300,
                    close_height: 500,
                    since: 0,
                    state,
                })
                .unwrap();
            store.save(&id, Phase::Funded, None, state).unwrap();
        };
        insert(id, 0, bytes);
        // The backed-up wallet seed regenerates the holder's circuits.
        validate_backup(&wallet, &dir.path().join("wallet.sqlite")).unwrap();
        // One this build cannot read is restored as it was, not refused.
        insert([9; 32], 1, b"of a later version");
        validate_backup(&wallet, &dir.path().join("wallet.sqlite")).unwrap();
    }

    /// Her reserve in each contract, read from its stored quote alone: none
    /// of one this build cannot read, and none in a wallet of no contracts.
    #[test]
    fn a_contracts_reserve_is_its_quotes_and_none_of_one_unread() {
        let dir = tempfile::tempdir().unwrap();
        let file = crate::testing::wallet_file(dir.path());
        assert!(reserves(&file, &[]).unwrap().is_empty());
        let store = Store::open(&file).unwrap();
        for (id, state) in [
            ([1; 32], &crate::testing::opened().holder[..]),
            ([2; 32], &b"of a later version"[..]),
        ] {
            store
                .insert(&New {
                    id,
                    hub: "http://hub.example",
                    mock: true,
                    deposit: OutPoint {
                        txid: bitcoin::Txid::all_zeros(),
                        vout: u32::from(id[0]),
                    },
                    value: 60_000,
                    price: 23_000,
                    cap: 4_096,
                    assert_height: 300,
                    close_height: 500,
                    since: 0,
                    state,
                })
                .unwrap();
        }
        let all = store.list().unwrap();
        let read = reserves(&file, &all).unwrap();
        assert_eq!(read, HashMap::from([([1; 32], 20_000)]));
        // Read again, as kept for the process: the same.
        assert_eq!(reserves(&file, &all).unwrap(), read);
    }

    fn wallet_at(dir: &Path) -> Wallet<Nowhere> {
        let regtest = ChainProfile::Core30DefaultRegtest;
        Wallet::create(&dir.join("wallet.sqlite"), &[7; 32], regtest, Nowhere).unwrap()
    }

    fn kept_contract(store: &Store, id: u8, hub: &str, close_height: u32) -> [u8; 32] {
        let id = [id; 32];
        let new = New {
            id,
            hub,
            mock: true,
            deposit: OutPoint {
                txid: bitcoin::Txid::all_zeros(),
                vout: u32::from(id[0]),
            },
            value: 60_000,
            price: 23_000,
            cap: 4_096,
            assert_height: 300,
            close_height,
            since: 0,
            state: b"",
        };
        store.insert(&new).unwrap();
        id
    }

    #[test]
    fn a_hub_of_a_wallet_with_no_contracts_may_be_removed_and_nothing_is_made() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = wallet_at(dir.path());
        check_hub_removal(&wallet, "http://hub.example", 0).unwrap();
        assert!(Store::existing(wallet.path()).unwrap().is_none());
    }

    #[test]
    fn a_hub_with_a_contract_not_over_at_any_of_its_urls_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = wallet_at(dir.path());
        let store = Store::open(wallet.path()).unwrap();
        let id = kept_contract(&store, 1, "http://hub.example", 500);
        for url in ["http://hub.example", "http://hub.example/"] {
            let refused = check_hub_removal(&wallet, url, 250).unwrap_err();
            assert!(refused.to_string().contains("not over"), "{refused}");
        }
        check_hub_removal(&wallet, "http://other.example", 250).unwrap();
        store.set_fate(&id, Fate::Live).unwrap();
        check_hub_removal(&wallet, "http://hub.example", 499).unwrap_err();
        check_hub_removal(&wallet, "http://hub.example", 0).unwrap_err();
        check_hub_removal(&wallet, "http://hub.example", 500).unwrap();
        store.set_fate(&id, Fate::Dead).unwrap();
        check_hub_removal(&wallet, "http://hub.example", 0).unwrap();
    }

    #[test]
    fn a_hub_with_a_contract_given_up_may_be_removed() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = wallet_at(dir.path());
        let store = Store::open(wallet.path()).unwrap();
        let id = kept_contract(&store, 1, "http://hub.example", 500);
        store.abandon(&id, "changed her mind").unwrap();
        check_hub_removal(&wallet, "http://hub.example", 0).unwrap();
    }

    #[test]
    fn a_hub_with_a_recovery_not_over_is_kept_though_its_contract_is() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = wallet_at(dir.path());
        let store = Store::open(wallet.path()).unwrap();
        let id = kept_contract(&store, 1, "http://hub.example", 500);
        store.set_fate(&id, Fate::Dead).unwrap();
        assert!(store.start_recovery(&id, 1, "claiming", b"").unwrap());
        let refused = check_hub_removal(&wallet, "http://hub.example", 0).unwrap_err();
        assert!(refused.to_string().contains("recovery"), "{refused}");
        check_hub_removal(&wallet, "http://other.example", 0).unwrap();
        let saved = store
            .save_recovery(&id, ("claiming", b""), "done", false, b"")
            .unwrap();
        assert!(saved);
        check_hub_removal(&wallet, "http://hub.example", 0).unwrap();
    }

    #[test]
    fn a_hub_with_an_opening_paid_for_not_ended_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = wallet_at(dir.path());
        let store = Store::open(wallet.path()).unwrap();
        store
            .insert_paid(
                "ticket",
                "http://hub.example/",
                (1_008, u64::MAX, None),
                24_000,
            )
            .unwrap();
        let refused = check_hub_removal(&wallet, "http://hub.example", 0).unwrap_err();
        assert!(refused.to_string().contains("paid for"), "{refused}");
        check_hub_removal(&wallet, "http://other.example", 0).unwrap();
        store.end_paid("ticket", "opened").unwrap();
        check_hub_removal(&wallet, "http://hub.example", 0).unwrap();
    }

    /// Her Open, its answer lost, is sent again with her quote, as the
    /// opening's start: not as a step of an opening the hub never began.
    #[tokio::test(start_paused = true)]
    async fn an_open_unanswered_is_sent_again_with_its_quote() {
        let dir = tempfile::tempdir().unwrap();
        let regtest = ChainProfile::Core30DefaultRegtest;
        let asked = Asked::default();
        let wallet = Wallet::create(
            &dir.path().join("wallet.sqlite"),
            &[7; 32],
            regtest,
            asked.clone(),
        )
        .unwrap();
        let store = Store::open(&crate::testing::wallet_file(dir.path())).unwrap();
        let quote = licash_contract::opening::Quote::from_base(
            &licash_contract::opening::testing::base(&[3; 32]),
        );
        let mut driver = Driver {
            wallet: &wallet,
            chain: &Tip,
            store: &store,
            trust: crate::trust(regtest).unwrap(),
            hub: "http://hub.example".into(),
            id: [1; 32],
            holder: None,
            quote: Some((quote, [0; 64])),
            took_f: Default::default(),
            unversioned: false,
        };
        let mut open = licash_contract::wire::MAGIC.to_vec();
        open.extend(licash_contract::wire::VERSION.to_be_bytes());
        open.push(licash_contract::wire::Kind::Open as u8);
        for _ in 0..2 {
            let sent = driver
                .drive(vec![licash_contract::opening::Out::Send(open.clone())])
                .await;
            assert!(sent.is_err());
        }
        let urls = asked.0.lock().unwrap().clone();
        assert!(urls.len() > 2, "{urls:?}");
        let to_open = format!("http://hub.example{}", crate::OPEN);
        assert!(urls.iter().all(|url| *url == to_open), "{urls:?}");
    }

    /// Her first message refused by a hub that told no protocol version
    /// says it may be older than her wallet; by one that told its own, or
    /// any later message, it does not.
    #[tokio::test(start_paused = true)]
    async fn a_refused_open_says_an_unversioned_hub_may_be_older() {
        let dir = tempfile::tempdir().unwrap();
        let regtest = ChainProfile::Core30DefaultRegtest;
        let wallet = Wallet::create(
            &dir.path().join("wallet.sqlite"),
            &[7; 32],
            regtest,
            Refuses,
        )
        .unwrap();
        let store = Store::open(&crate::testing::wallet_file(dir.path())).unwrap();
        let mut open = licash_contract::wire::MAGIC.to_vec();
        open.extend(licash_contract::wire::VERSION.to_be_bytes());
        open.push(licash_contract::wire::Kind::Open as u8);
        for unversioned in [true, false] {
            let quote = licash_contract::opening::Quote::from_base(
                &licash_contract::opening::testing::base(&[3; 32]),
            );
            let mut driver = Driver {
                wallet: &wallet,
                chain: &Tip,
                store: &store,
                trust: crate::trust(regtest).unwrap(),
                hub: "http://hub.example".into(),
                id: [1; 32],
                holder: None,
                quote: Some((quote, [0; 64])),
                took_f: Default::default(),
                unversioned,
            };
            let refused = driver
                .drive(vec![licash_contract::opening::Out::Send(open.clone())])
                .await
                .unwrap_err();
            let said = format!("{refused:#}");
            assert!(said.contains("refused it: bytes past message"), "{said}");
            assert_eq!(said.contains(driver::UNVERSIONED), unversioned, "{said}");
        }
    }

    /// A hub telling another protocol than the wallet's is no hub to open
    /// a contract at; one telling none, older, is not known not to be.
    #[test]
    fn a_contract_opens_only_at_a_hub_of_the_wallets_protocol_or_one_not_telling() {
        let owner = licash::address::OwnerKeys::from_seed(&[1; 32]).unwrap();
        let mut info =
            licash_api::Info::new(&[], owner.address(), licash_api::Fees::default(), None);
        assert!(speaks("http://hub.example", &info).is_ok());
        info.protocol = None;
        assert!(speaks("http://hub.example", &info).is_ok());
        info.protocol = Some(licash_api::PROTOCOL + 1);
        let refused = speaks("http://hub.example", &info).unwrap_err().to_string();
        let both = format!(
            "protocol {}, this wallet {}",
            licash_api::PROTOCOL + 1,
            licash_api::PROTOCOL
        );
        assert!(refused.contains(&both), "{refused}");
    }

    /// Every opening refused as an older hub refuses a later one's.
    struct Refuses;

    impl Transport for Refuses {
        async fn request(&self, _: &str, _: Option<Vec<u8>>) -> Result<Response, String> {
            Ok(Response {
                status: 400,
                body: b"bytes past message".to_vec(),
            })
        }
    }

    /// No hub reached, the URLs asked kept.
    #[derive(Clone, Default)]
    struct Asked(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

    impl Transport for Asked {
        async fn request(&self, url: &str, _: Option<Vec<u8>>) -> Result<Response, String> {
            self.0.lock().unwrap().push(url.to_owned());
            Err("no hub here".into())
        }
    }

    /// No hub to reach.
    struct Nowhere;

    impl Transport for Nowhere {
        async fn request(&self, _: &str, _: Option<Vec<u8>>) -> Result<Response, String> {
            Err("no hub here".into())
        }
    }

    /// A chain at height 250, asked nothing else.
    struct Tip;

    impl Blocks for Tip {
        async fn height(&self) -> Result<u32, String> {
            Ok(250)
        }
        async fn hash(&self, _: u32) -> Result<BlockHash, String> {
            Err("not asked".into())
        }
        async fn filter(&self, _: &BlockHash) -> Result<Option<Vec<u8>>, String> {
            Err("not asked".into())
        }
        async fn block(&self, _: &BlockHash) -> Result<Block, String> {
            Err("not asked".into())
        }
    }

    impl Chain for Tip {
        async fn checkpoint(&self, _: u32) -> Result<Checkpoint, String> {
            Err("not asked".into())
        }
        async fn broadcast(&self, _: &Transaction) -> Result<(), String> {
            Err("not asked".into())
        }
    }

    #[cfg(feature = "node")]
    #[test]
    fn her_deadlines_leave_each_window_whole_on_the_hubs_terms() {
        use crate::hub::terms::Timing;
        let keyset = licash::note::IssuerKeys::from_seed(&[1; 32], 0);
        let keyset = keyset.keyset().clone();
        let regtest = ChainProfile::Core30DefaultRegtest;
        let signet = ChainProfile::Core30Signet;
        let mainnet = ChainProfile::Core30Mainnet;
        let mutinynet = ChainProfile::Mutinynet;
        // At the floor's work, the shortest contract it offers, her
        // deadlines tightest; and at the most a hub asks beyond it, half a
        // year.
        let deepest = |profile| {
            let floor = licash_contract::opening::Floors::of(profile).work_depth;
            let timing = Timing::of(profile, crate::hub::terms::RANGE).unwrap();
            (timing.with_work_depth(floor + crate::hub::terms::MAX_EXTRA_WORK)).unwrap()
        };
        // Of windows a hub chose, over its shortest contract: the longest
        // wallets take, and the shortest.
        let chosen = |profile, longest: bool| {
            use crate::hub::terms::{Windows, MAX_EXTRA_WORK};
            use licash_contract::opening::WEEK;
            let floors = licash_contract::opening::Floors::of(profile);
            let work = u16::try_from(floors.work_depth).unwrap();
            let timing = Timing::of(profile, crate::hub::terms::RANGE).unwrap();
            let extra = u16::try_from(MAX_EXTRA_WORK).unwrap();
            let windows = match longest {
                true => Windows {
                    response: Some(WEEK),
                    assert: Some(Ceilings::of(profile).assert_window - extra),
                    answer: Some(WEEK),
                    challenge: Some(WEEK),
                },
                false => Windows {
                    response: Some(RESPONSE_WINDOW),
                    assert: Some(work + 4),
                    answer: Some(2),
                    challenge: Some(floors.challenge_window),
                },
            };
            let timing = timing.with_windows(windows).unwrap();
            (profile, timing, timing.range().min_blocks)
        };
        let timings = [regtest, signet, mainnet, mutinynet]
            .into_iter()
            .flat_map(|profile| {
                let at_floor = Timing::of(profile, crate::hub::terms::RANGE).unwrap();
                let shortest = at_floor.range().min_blocks;
                [
                    (profile, at_floor, shortest),
                    (profile, deepest(profile), 26_280),
                    chosen(profile, true),
                    chosen(profile, false),
                ]
            });
        for (profile, timing, blocks) in timings {
            let checkpoint = Checkpoint::genesis(profile).unwrap();
            let tip = checkpoint.height();
            let r = timing.range();
            let mut quote = timing.quote_for(keyset.clone(), checkpoint, r.min_cap, blocks, 0);
            if profile == mainnet {
                // No program is trusted there yet, so its hub quotes no
                // graph of its own: of the one the signets quote.
                quote.graph.id = licash::recovery::PI1_ALONE_FROM;
                // Of a hub locking twice her reserve, as hers is afforded.
                quote.graph.reserve_hub = 2 * crate::hub::terms::RESERVE_ALICE;
            }
            let offer = Offer {
                bounds: timing.bounds(&quote),
                quote,
            };
            offer.quote.check(profile).unwrap();
            // Bounds past any height: refused, never overflowed.
            let mut endless = offer.clone();
            endless.bounds.lock = u32::MAX;
            assert!(wanted(&endless, u32::MAX - 1, u32::MAX).is_err());
            // A hub asking longer than a week to respond in: refused.
            let mut slow = offer.clone();
            slow.bounds.response_window = licash_contract::opening::WEEK + 1;
            let refused = wanted(&slow, tip, blocks).unwrap_err().to_string();
            assert!(refused.contains("1009 blocks to respond in"), "{refused}");
            let wanted = wanted(&offer, tip, blocks).unwrap();
            offer.bounds.check(&wanted, tip).unwrap();
            let (g, c) = (&offer.quote.graph, &offer.quote.chain);
            let window = u32::from(wanted.response_window);
            // After the assertion deadline: the hub's challenge, her answer
            // and the delays on what she is paid, whole.
            let after = [g.challenge_window, g.answer_window, g.delta, g.delta_prime];
            let after: u32 = after.map(u32::from).iter().sum();
            let gap = wanted.close_height - wanted.request_height;
            assert!(gap > after, "{profile}: {gap} blocks after asserting");
            // Before it, Base's funding gate: F and a request deep enough,
            // her outputs' delay and the window to respond.
            let delay = u32::from(g.to_self_delay);
            let gate = c.funding_depth + delay + c.work_depth + window + g.deadline_margin;
            assert!(
                wanted.request_height - tip >= gate,
                "{profile}: {blocks} blocks"
            );
            // A publication confirmed deep enough within the window.
            assert!(window > u32::from(g.publication_window) + 1, "{profile}");
            // What she weighs before opening: the windows she signs, her
            // response window as she asks it, at least the hub's.
            let weighed = windows(&offer);
            assert_eq!(weighed.response, window, "{profile}");
            assert!(weighed.response >= u32::from(offer.bounds.response_window));
            let signed = [
                window,
                u32::from(g.contest_window),
                u32::from(g.assert_window),
                u32::from(g.challenge_window),
                u32::from(g.answer_window),
            ];
            assert_eq!(weighed.exit_blocks(), signed.iter().sum::<u32>());
        }
        // Regtest's as before; signet's 180 blocks after asserting, and 12
        // to respond; Bitcoin's network's 456, and 144 to respond;
        // Mutinynet's the same.
        let gap = |profile| {
            let timing = Timing::of(profile, crate::hub::terms::RANGE).unwrap();
            let r = timing.range();
            let checkpoint = Checkpoint::genesis(profile).unwrap();
            let quote = timing.quote_for(keyset.clone(), checkpoint, r.min_cap, r.min_blocks, 0);
            (after_assert(&quote), timing.bounds(&quote).response_window)
        };
        assert_eq!(gap(regtest), (AFTER_ASSERT, 2));
        assert_eq!(gap(signet), (180, 12));
        assert_eq!(gap(mainnet), (456, 144));
        assert_eq!(gap(mutinynet), (456, 144));
        // Terms alone open no contract on Bitcoin's network: no program is
        // trusted there yet.
        assert!(crate::trust(mainnet).is_err());
    }

    /// Of terms she chose within the hub's range, the fewest blocks it
    /// lets her ask for and the most leave each window whole too, on a
    /// quote as old as the hub takes one (6 blocks).
    #[cfg(feature = "node")]
    #[test]
    fn her_deadlines_leave_each_window_whole_on_terms_she_chose() {
        use crate::hub::terms::{Range, Timing, CAP};
        let keyset = licash::note::IssuerKeys::from_seed(&[1; 32], 0);
        let keyset = keyset.keyset().clone();
        let range = Range {
            min_cap: CAP,
            max_cap: 100_000_000,
            max_blocks: 26_280,
            ppm_year: 10_000,
            ppm_year_funded: 0,
        };
        for profile in ChainProfile::ALL {
            let timing = Timing::of(profile, range).unwrap();
            let r = timing.range();
            let checkpoint = Checkpoint::genesis(profile).unwrap();
            for (cap, blocks) in [
                (CAP, r.min_blocks),
                (16_777_215, 26_280),
                (r.max_cap, r.max_blocks),
            ] {
                let mut quote =
                    timing.quote_for(keyset.clone(), checkpoint.clone(), cap, blocks, 0);
                if profile == ChainProfile::Core30Mainnet {
                    // As its hub will quote it, once a program is trusted
                    // there: of the graph the signets quote.
                    quote.graph.id = licash::recovery::PI1_ALONE_FROM;
                    quote.graph.reserve_hub = 2 * crate::hub::terms::RESERVE_ALICE;
                }
                quote.check(profile).unwrap();
                let offer = Offer {
                    bounds: timing.bounds(&quote),
                    quote,
                };
                let (g, c) = (&offer.quote.graph, &offer.quote.chain);
                // As old as a quote may be: refused older.
                let stale = checkpoint.height() + STALE_CHECKPOINT + 1;
                let refused = wanted(&offer, stale, blocks).unwrap_err().to_string();
                assert!(refused.contains("behind the chain"), "{refused}");
                for age in [0, 6] {
                    let tip = checkpoint.height() + age;
                    let wanted = wanted(&offer, tip, blocks).unwrap();
                    offer.bounds.check(&wanted, tip).unwrap();
                    // Her headers reach the assertion deadline.
                    assert!(checkpoint.height() + c.max_headers >= wanted.request_height);
                    let window = u32::from(wanted.response_window);
                    let delay = u32::from(g.to_self_delay);
                    let gate = c.funding_depth + delay + c.work_depth + window + g.deadline_margin;
                    let before = wanted.request_height - tip;
                    assert!(before >= gate, "{profile} {blocks}: {before} blocks");
                }
            }
            // One block fewer than the least leaves less than that.
            assert!(timing.allows(CAP, r.min_blocks - 1).is_err());
        }
    }

    /// The useful blocks of a length are those from opening to the block
    /// her exit's plan lets a lock of the hub's full length be made by,
    /// as her deadlines, her safety and her exit make it of the terms: on
    /// Bitcoin's blocks and on Mutinynet's, with and without a margin.
    #[cfg(feature = "node")]
    #[test]
    fn useful_blocks_are_those_before_the_exit_plans_refuse_a_full_lock() {
        use crate::hub::terms::{Range, Timing, CAP};
        let keyset = licash::note::IssuerKeys::from_seed(&[1; 32], 0);
        let keyset = keyset.keyset().clone();
        let range = Range {
            min_cap: CAP,
            max_cap: 100_000_000,
            max_blocks: 26_280,
            ppm_year: 10_000,
            ppm_year_funded: 0,
        };
        for profile in [ChainProfile::Core30Mainnet, ChainProfile::Mutinynet] {
            let timing = Timing::of(profile, range).unwrap();
            let checkpoint = Checkpoint::genesis(profile).unwrap();
            let tip = checkpoint.height();
            let blocks = 26_280;
            let mut quote = timing.quote_for(keyset.clone(), checkpoint, CAP, blocks, 0);
            if profile == ChainProfile::Core30Mainnet {
                quote.graph.id = licash::recovery::PI1_ALONE_FROM;
            }
            let offer = Offer {
                bounds: timing.bounds(&quote),
                quote,
            };
            for (window, reaction) in [(432, 6), (144, 0), (1_000, 12)] {
                let locks = licash_api::Locks {
                    checkpoint: licash_api::Hex(Vec::new()),
                    height: tip,
                    window,
                    reaction,
                    min_depth: 1,
                    max_headers: 0,
                    tx_min_depth: None,
                };
                let lock = exit::full_lock(&locks);
                for margin in [0, 6, 2_016] {
                    let wanted = wanted(&offer, tip, blocks).unwrap();
                    let safety = safety::Safety::new(
                        wanted.request_height,
                        u32::from(wanted.response_window),
                        margin,
                        exit::TIMEOUT_SLACK,
                        0,
                        None,
                    );
                    let renew_by = exit::renew_by(&safety, lock);
                    let useful = useful_blocks(&offer, blocks, margin, lock);
                    let what = format!("{profile} {window} {reaction} {margin}");
                    assert_eq!(renew_by, tip + useful, "{what}");
                    // A full lock made then is owed its refund by the block
                    // her exit forces closed, and one block later it is not.
                    let force_at = safety.request_by.unwrap() - exit::DAY;
                    assert_eq!(renew_by + lock, force_at, "{what}");
                    // The least length is just as long as a week's blocks.
                    let least = least_blocks(profile, &offer, margin, lock);
                    assert_eq!(useful_blocks(&offer, least, margin, lock), LEAST_USEFUL);
                    assert!(useful_blocks(&offer, least - 1, margin, lock) < LEAST_USEFUL);
                }
            }
            // A length too short to recover in is of no use at all.
            let locks = licash_api::Locks {
                checkpoint: licash_api::Hex(Vec::new()),
                height: tip,
                window: 432,
                reaction: 6,
                min_depth: 1,
                max_headers: 0,
                tx_min_depth: None,
            };
            assert_eq!(useful_blocks(&offer, 100, 0, exit::full_lock(&locks)), 0);
        }
    }

    /// A week of blocks to pay in is asked of every network but regtest,
    /// whose contracts of a few hundred blocks have none: it asks no least
    /// length, so its tests' contracts keep the hub's.
    #[cfg(feature = "node")]
    #[test]
    fn regtest_asks_no_least_length_and_the_others_a_week_of_use() {
        use crate::hub::terms::{Range, Timing, CAP};
        let keyset = licash::note::IssuerKeys::from_seed(&[1; 32], 0);
        let keyset = keyset.keyset().clone();
        let range = Range {
            min_cap: CAP,
            max_cap: 100_000_000,
            max_blocks: 26_280,
            ppm_year: 10_000,
            ppm_year_funded: 0,
        };
        for (profile, least_useful_blocks) in [
            (ChainProfile::Core30DefaultRegtest, 0),
            (ChainProfile::Core30Signet, LEAST_USEFUL),
            (ChainProfile::Core30Mainnet, LEAST_USEFUL),
            (ChainProfile::Mutinynet, LEAST_USEFUL),
        ] {
            assert_eq!(least_useful(profile), least_useful_blocks, "{profile}");
            let timing = Timing::of(profile, range).unwrap();
            let checkpoint = Checkpoint::genesis(profile).unwrap();
            let quote = timing.quote_for(keyset.clone(), checkpoint, CAP, 26_280, 0);
            let offer = Offer {
                bounds: timing.bounds(&quote),
                quote,
            };
            let least = least_blocks(profile, &offer, 0, 240);
            if least_useful_blocks == 0 {
                assert_eq!(least, 0, "{profile}");
            } else {
                assert_eq!(
                    useful_blocks(&offer, least, 0, 240),
                    LEAST_USEFUL,
                    "{profile}"
                );
            }
        }
    }

    #[tokio::test]
    async fn an_opening_that_cannot_be_loaded_holds_up_no_other() {
        let dir = tempfile::tempdir().unwrap();
        let regtest = ChainProfile::Core30DefaultRegtest;
        let path = dir.path().join("wallet.sqlite");
        let wallet = Wallet::create(&path, &[7; 32], regtest, Nowhere).unwrap();
        let store = Store::open(&crate::testing::wallet_file(dir.path())).unwrap();
        let new = |id: u8, vout: u32| New {
            id: [id; 32],
            hub: "http://hub.example",
            mock: true,
            deposit: OutPoint {
                txid: Txid::from_byte_array([9; 32]),
                vout,
            },
            value: 60_000,
            price: 23_000,
            cap: 4_096,
            assert_height: 360,
            close_height: 500,
            since: 200,
            state: b"not a state",
        };
        // One she never signed F for, then one she did: neither loads.
        store.insert(&new(1, 0)).unwrap();
        store.insert(&new(2, 1)).unwrap();
        let f = Some(Txid::from_byte_array([8; 32]));
        store.save(&[2; 32], Phase::Funded, f, b"nor this").unwrap();

        let contracts = resume(&wallet, &Tip, &dir.path().join("wallet.sqlite"))
            .await
            .unwrap();
        let of = |id: u8| contracts.iter().find(|c| c.id == [id; 32]).unwrap();
        // The first given up, its coin free again; the other kept as it is.
        let reason = of(1).abandoned.as_deref().unwrap();
        assert!(reason.starts_with("cannot be carried on"), "{reason}");
        assert_eq!(of(2).abandoned, None);
        assert_eq!(of(2).phase, Phase::Funded);
        // Not read again at each sync of the app: one found unreadable
        // is passed over, even one she never signed F for that loading
        // would give up.
        assert!(unreadable().contains(&[2; 32]));
        store.insert(&new(3, 2)).unwrap();
        unreadable().insert([3; 32]);
        let again = resume(&wallet, &Tip, &dir.path().join("wallet.sqlite"))
            .await
            .unwrap();
        assert_eq!(
            again.iter().find(|c| c.id == [3; 32]).unwrap().abandoned,
            None
        );
    }

    /// A chain made up to `tip`, of the fork `fork`, with `f` in the block
    /// at `at` if given: what is broadcast kept, the hashes asked counted.
    struct Fork {
        tip: u32,
        fork: u32,
        f: Option<(u32, Transaction)>,
        asked: std::sync::atomic::AtomicU32,
        sent: std::sync::Mutex<Vec<Transaction>>,
        /// Its blocks' filters, of the coins `spends` its F spends.
        filters: Option<Vec<TxOut>>,
        fetched: std::sync::atomic::AtomicU32,
    }

    impl Fork {
        fn new(tip: u32, fork: u32, f: Option<(u32, &Transaction)>) -> Self {
            Self {
                tip,
                fork,
                f: f.map(|(at, tx)| (at, tx.clone())),
                asked: Default::default(),
                sent: Default::default(),
                filters: None,
                fetched: Default::default(),
            }
        }

        fn filtered(mut self, spends: &[TxOut]) -> Self {
            self.filters = Some(spends.to_vec());
            self
        }

        fn at(&self, height: u32) -> Block {
            let mut header = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).header;
            (header.nonce, header.time) = (height, self.fork);
            // A filter reads the coins a block spends but for its first
            // transaction's, a coinbase's: F comes after one.
            let coinbase = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn::default()],
                output: vec![],
            };
            let txdata = match &self.f {
                Some((at, tx)) if *at == height => vec![coinbase, tx.clone()],
                _ => vec![],
            };
            Block { header, txdata }
        }
    }

    impl Blocks for Fork {
        async fn height(&self) -> Result<u32, String> {
            Ok(self.tip)
        }
        async fn hash(&self, height: u32) -> Result<BlockHash, String> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            match height <= self.tip {
                true => Ok(self.at(height).block_hash()),
                false => Err(format!("no block {height}")),
            }
        }
        async fn filter(&self, hash: &BlockHash) -> Result<Option<Vec<u8>>, String> {
            let Some(spends) = &self.filters else {
                return Ok(None);
            };
            let block = (0..=self.tip)
                .map(|h| self.at(h))
                .find(|b| b.block_hash() == *hash);
            let block = block.ok_or_else(|| format!("no block {hash}"))?;
            let filter = bitcoin::bip158::BlockFilter::new_script_filter(&block, |o| {
                let i = (self.f.iter().flat_map(|(_, tx)| &tx.input))
                    .position(|i| i.previous_output == *o)
                    .ok_or(bitcoin::bip158::Error::UtxoMissing(*o))?;
                Ok(spends[i].script_pubkey.clone())
            })
            .map_err(|e| e.to_string())?;
            Ok(Some(filter.content))
        }
        async fn block(&self, hash: &BlockHash) -> Result<Block, String> {
            self.fetched
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (0..=self.tip)
                .map(|h| self.at(h))
                .find(|b| b.block_hash() == *hash)
                .ok_or_else(|| format!("no block {hash}"))
        }
    }

    impl Chain for Fork {
        async fn checkpoint(&self, _: u32) -> Result<Checkpoint, String> {
            Err("not asked".into())
        }
        async fn broadcast(&self, tx: &Transaction) -> Result<(), String> {
            self.sent.lock().unwrap().push(tx.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_live_f_whose_block_leaves_the_chain_however_deep_is_watched_again() {
        let dir = tempfile::tempdir().unwrap();
        let regtest = ChainProfile::Core30DefaultRegtest;
        let path = dir.path().join("wallet.sqlite");
        let wallet = Wallet::create(&path, &[7; 32], regtest, Nowhere).unwrap();
        let bytes = &crate::testing::opened().holder;
        let ctx = licash_contract::opening::Context {
            tip: 0,
            trust: crate::trust(regtest).unwrap(),
        };
        let holder = Holder::load(bytes, &wallet.contract_secrets().seed, &ctx).unwrap();
        let f = holder.funding().unwrap().tx.clone();
        let id = holder.signed().unwrap().base.parts().nonce;
        let store = Store::open(&crate::testing::wallet_file(dir.path())).unwrap();
        store
            .insert(&New {
                id,
                hub: "http://hub.example",
                mock: true,
                deposit: f.input[0].previous_output,
                value: 60_000,
                price: 23_000,
                cap: 4_096,
                assert_height: 300,
                close_height: 500,
                since: 240,
                state: bytes,
            })
            .unwrap();
        store
            .save(&id, Phase::Funded, Some(f.compute_txid()), bytes)
            .unwrap();
        async fn fate_of(
            wallet: &Wallet<Nowhere>,
            chain: &Fork,
            dir: &Path,
            id: [u8; 32],
        ) -> Option<Fate> {
            let all = resume(wallet, chain, dir).await.unwrap();
            all.iter().find(|c| c.id == id).unwrap().fate
        }
        let file = dir.path().join("wallet.sqlite");
        let fate = |chain| fate_of(&wallet, chain, &file, id);

        // Found live by a build before: trusted, its chain not asked.
        store.set_fate(&id, Fate::Live).unwrap();
        let chain = Fork::new(250, 0, Some((247, &f)));
        assert_eq!(fate(&chain).await, Some(Fate::Live));
        assert_eq!(chain.asked.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Found live in its block: followed while that block stands. Of
        // a chain serving filters, only the block spending her coins read.
        store.set_fate(&id, Fate::Open).unwrap();
        let spends = holder.funding().unwrap().prevouts.to_vec();
        let filtered = Fork::new(250, 0, Some((247, &f))).filtered(&spends);
        assert_eq!(fate(&filtered).await, Some(Fate::Live));
        assert_eq!(
            filtered.fetched.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        store.set_fate(&id, Fate::Open).unwrap();
        assert_eq!(fate(&chain).await, Some(Fate::Live));
        let block = (247, chain.at(247).block_hash());
        assert_eq!(store.fate_block(&id).unwrap(), Some(block));
        // Not carried on: F not broadcast again.
        chain.sent.lock().unwrap().clear();
        assert_eq!(fate(&chain).await, Some(Fate::Live));
        assert_eq!(store.fate_block(&id).unwrap(), Some(block));
        assert!(chain.sent.lock().unwrap().is_empty());

        // Its block replaced, F in none: open again, and broadcast again.
        let replaced = Fork::new(250, 1, None);
        assert_eq!(fate(&replaced).await, Some(Fate::Open));
        assert_eq!(store.fate_block(&id).unwrap(), None);
        assert_eq!(*replaced.sent.lock().unwrap(), std::slice::from_ref(&f));

        // Mined again in another block: live, followed there, however
        // deep.
        let again = Fork::new(250, 1, Some((249, &f)));
        assert_eq!(fate(&again).await, Some(Fate::Live));
        let block = (249, again.at(249).block_hash());
        assert_eq!(store.fate_block(&id).unwrap(), Some(block));
        let buried = Fork::new(270, 1, Some((249, &f)));
        assert_eq!(fate(&buried).await, Some(Fate::Live));
        assert_eq!(store.fate_block(&id).unwrap(), Some(block));
        // A reorganization deeper than any expected: open again, found
        // anew.
        let deep = Fork::new(280, 2, None);
        assert_eq!(fate(&deep).await, Some(Fate::Open));
        assert_eq!(store.fate_block(&id).unwrap(), None);
    }

    /// The chain `from`, become `to` once a block spending a coin is read
    /// from it: a reorganization in the middle of a scan.
    struct Reorganizing {
        from: Fork,
        to: Fork,
        moved: std::sync::atomic::AtomicBool,
    }

    impl Reorganizing {
        fn now(&self) -> &Fork {
            match self.moved.load(std::sync::atomic::Ordering::SeqCst) {
                true => &self.to,
                false => &self.from,
            }
        }
    }

    impl Blocks for Reorganizing {
        async fn height(&self) -> Result<u32, String> {
            self.now().height().await
        }
        async fn hash(&self, height: u32) -> Result<BlockHash, String> {
            self.now().hash(height).await
        }
        async fn filter(&self, hash: &BlockHash) -> Result<Option<Vec<u8>>, String> {
            self.now().filter(hash).await
        }
        async fn block(&self, hash: &BlockHash) -> Result<Block, String> {
            let block = self.now().block(hash).await?;
            if block.txdata.len() > 1 {
                self.moved.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Ok(block)
        }
    }

    impl Chain for Reorganizing {
        async fn checkpoint(&self, _: u32) -> Result<Checkpoint, String> {
            Err("not asked".into())
        }
        async fn broadcast(&self, _: &Transaction) -> Result<(), String> {
            Err("not asked".into())
        }
    }

    #[tokio::test]
    async fn a_chain_reorganized_while_scanned_gives_f_no_fate() {
        let dir = tempfile::tempdir().unwrap();
        let regtest = ChainProfile::Core30DefaultRegtest;
        let wallet = Wallet::create(
            &dir.path().join("wallet.sqlite"),
            &[7; 32],
            regtest,
            Nowhere,
        )
        .unwrap();
        let ctx = licash_contract::opening::Context {
            tip: 0,
            trust: crate::trust(regtest).unwrap(),
        };
        let bytes = &crate::testing::opened().holder;
        let holder = Holder::load(bytes, &wallet.contract_secrets().seed, &ctx).unwrap();
        let f = holder.funding().unwrap().tx.clone();
        // Another transaction spending F's coins.
        let mut conflict = f.clone();
        conflict.lock_time = bitcoin::absolute::LockTime::from_height(1).unwrap();
        assert_ne!(conflict.compute_txid(), f.compute_txid());

        // Each chain alone: dead on the one, live on the other.
        let fate_on = |chain: Fork| {
            let holder = &holder;
            async move {
                chain::fate(holder, &chain, 240)
                    .await
                    .unwrap()
                    .map(|(f, _)| f)
            }
        };
        let dead = Fork::new(250, 0, Some((247, &conflict)));
        assert_eq!(fate_on(dead).await, Some(Fate::Dead));
        let live = Fork::new(250, 1, Some((247, &f)));
        assert_eq!(fate_on(live).await, Some(Fate::Live));

        // The conflict read on the one, the rest on the other: no fate of
        // either, refused, to be looked at again.
        let chain = Reorganizing {
            from: Fork::new(250, 0, Some((247, &conflict))),
            to: Fork::new(250, 1, Some((247, &f))),
            moved: Default::default(),
        };
        let e = chain::fate(&holder, &chain, 240).await.unwrap_err();
        assert!(chain.moved.load(std::sync::atomic::Ordering::SeqCst));
        assert!(e.to_string().contains("reorganized"), "{e}");
    }
}
