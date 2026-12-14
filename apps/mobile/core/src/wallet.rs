//! [`Wallet`]: the SDK's wallet as the apps use it.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{atomic::AtomicU32, Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use bitcoin::{FeeRate, OutPoint};
use licash_nostr::{
    wallet::{hub_relays, hubs_announced, hubs_found, plans_with, Announcements},
    Route,
};
use licash_transport::Http;
use licash_wallet::{
    in_lane, BearerDrop, DepositState, Lane, Msat, PaymentCode, PaymentNote, SilentCoin,
    REFERENCE_AMOUNT,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    bearers,
    chain::Chain,
    history::{
        self, lightning_invoice, moved_activity, received_activity, DetailsParts, HistoryParts,
    },
    msat, onchain_msat,
    sending::{self, CoinSendQuote, CoinSent, SendableCoin, SpeedUpQuote},
    Activity, Balance, BearerDropCode, BearerItem, BearerQuote, ChainError, ChainSource, Code,
    ContractTerms, Details, FoundHub, Holding, Hub, HubWays, HubsFound, InvoiceQuote, Kind,
    LicashError, LightningInvoice, Network, Notes, NotesOf, Paid, PayOffer, PayQuote, Rate, Scan,
    Scanned, State, TorClient,
};

/// The least rate deposits are paid at, in sat/vB, whatever the chain's
/// last blocks paid: a payment left unmined past its deposit's window is
/// canceled, and its coin taken back at a second fee.
const DEPOSIT_RATE: u64 = 2;

/// The providers taking deposits at a hub, the least a deposit through the
/// first takes, and the rate it is paid at ([`Wallet::move_ways`]).
type MoveWays = (
    Vec<(String, licash_nostr::wallet::DepositProvider)>,
    u64,
    FeeRate,
);

/// The blocks a scan looks in at most, to report progress between.
const SCAN_BATCH: u32 = 144;

/// A day, in seconds.
const DAY: i64 = 86_400;

mod autobackup;
mod backup;
pub mod bridges;
mod codes;
pub mod cold;
pub mod contacts;
mod contracts;
mod devices;
mod donations;
pub mod dust;
mod exits;
mod fees;
mod hubbackups;
mod moves;
mod payouts;
mod recoveries;
mod refunds;
mod safety;
pub mod samples;
pub mod stats;
mod upgrade;
mod vias;

pub use autobackup::{backup_file_most, find_backup};
pub use backup::state_bundle_most;
pub use bridges::{
    AppTerms, Bridge, BridgeAccount, BridgeApp, BridgeLine, BridgeTopUp, BudgetPeriod,
    ConnectedApp, ExportedNotes, FoundBridge, ImportSource, ImportedNotes, TopUpRules,
};
pub use contacts::Contact;
pub use devices::{FrozenHub, HubExport};
pub use dust::{Dust, DustPlace};
pub use hubbackups::{HubBackupRound, HubBackupStatus, HubRestore};
pub use recoveries::DisputeTrial;
pub use samples::BalanceSample;
pub use stats::{BalancePoint, Flow, HubAmount, StatEvent, Stats, Way};
pub use upgrade::{give_up_notes, upgrade_summary, UpgradeCount, UpgradeHub, UpgradeSummary};

/// The tweaks of the next blocks to look in for payments on Bitcoin,
/// fetched ahead of a scan ([`Wallet::tweaks`]).
#[derive(uniffi::Object)]
pub struct Tweaks(licash_wallet::SilentTweaks);

const DEEP_STACK: usize = 16 * 1024 * 1024;

/// `run` to its end on a thread with a stack of 16 MiB, the caller
/// blocked meanwhile. What a contract's driver awaits, in a debug build,
/// down to a Tor circuit being built, is deeper than the stack a host's
/// worker thread is given, a megabyte on Android. Its panic is the
/// caller's. Meant to hold the `block_on` of such a future, which is
/// built, and not [`Send`], there.
fn deep<R: Send>(run: impl FnOnce() -> R + Send) -> R {
    std::thread::scope(|scope| {
        let spawned = std::thread::Builder::new()
            .name("licash-deep".into())
            .stack_size(DEEP_STACK)
            .spawn_scoped(scope, run);
        match spawned {
            Ok(thread) => thread
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
            Err(e) => panic!("no thread for a deep operation: {e}"),
        }
    })
}

/// A wallet, kept in a directory of its own.
#[derive(uniffi::Object)]
pub struct Wallet {
    runtime: tokio::runtime::Runtime,
    wallet: licash_wallet::Wallet<Http>,
    route: Route,
    /// The app's Tor client, kept alive while the wallet uses it: none
    /// unless over Tor.
    tor: Option<Arc<TorClient>>,
    dir: PathBuf,
    /// Held while paying and finishing what is under way: the payments to
    /// send to mailboxes change only under it.
    delivering: Mutex<()>,
    /// The plan of the last [`Wallet::pay_quote`], for [`Wallet::pay`]:
    /// for the code, by its text, and the amount it pays.
    planned: Mutex<Option<(String, licash_nostr::wallet::Plan)>>,
    /// The chain's height as last seen: 0 until seen.
    tip: AtomicU32,
    /// Held while opening contracts or carrying them on: one driver to
    /// each.
    contracting: Mutex<()>,
    /// Held while moving notes between hubs: an attempt finds the swap it
    /// recorded as the one new since it began, which another would spoil.
    moving: Mutex<()>,
    /// The times the blocks of the coins found claim, by height, as the
    /// light client told them: learned on each scan, kept in memory only.
    times: Mutex<HashMap<u32, i64>>,
    /// When the hubs were last asked what URLs they name
    /// ([`Wallet::ask_onions`]): never since it opened if none.
    onions_asked: Mutex<Option<Instant>>,
    /// The swap providers announced, as last looked for
    /// ([`Wallet::refresh_providers`]): quotes ask them without looking.
    announced: Announcements,
    /// The height each deposit to refund whose payment its hub never saw
    /// was last looked for at, by its hash: in memory only.
    refunds_looked: Mutex<HashMap<String, u32>>,
    /// The mailbox, its relays kept connected between looks
    /// ([`Wallet::collect`]): opened at the first.
    mailbox: Mutex<Option<licash_nostr::mailbox::Mailbox>>,
    /// Held while changing what the app keeps ([`Wallet::update_kept`]).
    keeping: Mutex<()>,
    /// The donation address last offered, for the app to keep once shown
    /// ([`Wallet::keep_donation_address`]): by its LNURL.
    offered: Mutex<Option<(String, donations::Pinned)>>,
    /// The Lightning Addresses of donations registered since opened
    /// ([`Wallet::keep_donation_address`]): each once.
    named: Mutex<std::collections::HashSet<String>>,
}

/// How long the hubs asked what URLs they name may take, all at once
/// ([`Wallet::ask_onions`]).
const ASK_URLS: Duration = Duration::from_secs(30);

/// How often the hubs are asked what URLs they name, at most
/// ([`Wallet::ask_onions`]).
const ASK_URLS_EVERY: Duration = Duration::from_secs(6 * 3600);

/// What the app keeps of a wallet besides the SDK's file.
#[derive(Default, Serialize, Deserialize)]
struct Kept {
    /// The chain's height when the wallet was made: none of its payments
    /// on Bitcoin can be older. Unknown (0), from the blocks of the day
    /// before its file was made.
    #[serde(default)]
    birthday: u32,
    /// The provider of the donation address shown, kept while it takes
    /// donations ([`donations::Pinned`]). One unreadable is none: it never
    /// costs the rest.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "donations::lenient"
    )]
    donations: Option<donations::Pinned>,
}

fn wallet_file(dir: &Path) -> PathBuf {
    dir.join("wallet.sqlite")
}

fn kept_file(dir: &Path) -> PathBuf {
    dir.join("app.json")
}

/// Whether `dir` holds a wallet.
#[uniffi::export]
pub fn wallet_exists(dir: String) -> bool {
    wallet_file(Path::new(&dir)).exists()
}

#[uniffi::export]
impl Wallet {
    /// A new wallet of `network` in `dir`, which holds none, made at the
    /// chain's height `birthday` (0 if unknown), reaching hubs and relays
    /// through `tor` if any.
    #[uniffi::constructor]
    pub fn create(
        dir: String,
        network: Network,
        birthday: u32,
        tor: Option<Arc<TorClient>>,
    ) -> Result<Arc<Self>, LicashError> {
        let dir = PathBuf::from(dir);
        if wallet_exists(dir.display().to_string()) {
            return Err(LicashError::invalid("a wallet is there already"));
        }
        std::fs::create_dir_all(&dir).map_err(LicashError::failed)?;
        let kept = Kept {
            birthday,
            ..Kept::default()
        };
        let kept = serde_json::to_vec(&kept).map_err(LicashError::failed)?;
        std::fs::write(kept_file(&dir), kept).map_err(LicashError::failed)?;
        let mut seed = [0; 32];
        OsRng.fill_bytes(&mut seed);
        Self::start(dir, tor, |path, http| {
            licash_wallet::Wallet::create(path, &seed, network.profile(), http)
        })
    }

    /// The wallet in `dir`, reaching hubs and relays through `tor` if any.
    #[uniffi::constructor]
    pub fn open(dir: String, tor: Option<Arc<TorClient>>) -> Result<Arc<Self>, LicashError> {
        Self::start(PathBuf::from(dir), tor, licash_wallet::Wallet::open)
    }

    pub fn network(&self) -> Network {
        Network::of(self.wallet.network())
    }

    /// Whether it reaches hubs and relays through Tor.
    pub fn tor(&self) -> bool {
        self.tor.is_some()
    }

    /// The chain's height when the wallet was made, or the first block it
    /// looks in for payments on Bitcoin: none of its coins is older. None
    /// until known: write it down with the recovery words, as restoring
    /// from them looks from there.
    pub fn birthday(&self) -> Option<u32> {
        Some(self.kept().birthday).filter(|b| *b > 0)
    }
}

impl Wallet {
    /// The hubs the wallet's codes name, preferred first
    /// ([`licash_contracts::holder::code_hubs`]).
    pub(crate) fn code_hubs(&self) -> Result<Vec<String>, LicashError> {
        licash_contracts::holder::code_hubs(&self.wallet, self.wallet.path(), self.tip())
            .map_err(LicashError::failed)
    }

    /// The wallet's code, `amount` if given: in notes, else on Bitcoin if
    /// `onchain`.
    fn code(&self, amount: Option<Msat>, onchain: bool) -> Result<Code, LicashError> {
        let mut code = match onchain {
            // Payers pay a silent payment address rather than the
            // fallback: only if a hub's tweaks find those payments.
            true => {
                let trusted = self.wallet.hubs()?;
                let tweaks = trusted.iter().any(|(_, info)| info.tweaks.is_some());
                self.wallet.onchain_code(tweaks)?
            }
            false => self.wallet.payment_code(&self.code_hubs()?)?,
        };
        code.amount = amount.filter(|a| !a.is_zero());
        Ok(Code {
            text: code.to_string(),
            qr: code.qr(),
            address: code
                .address
                .as_ref()
                .map(|a| a.assume_checked_ref().to_string()),
            silent: code.silent.as_ref().map(|s| s.to_string()),
        })
    }

    fn start(
        dir: PathBuf,
        tor: Option<Arc<TorClient>>,
        wallet: impl FnOnce(&Path, Http) -> Result<licash_wallet::Wallet<Http>, licash_wallet::Error>,
    ) -> Result<Arc<Self>, LicashError> {
        // The contracts' list tells each when to renew it by: what was
        // signed never changes, so it is read once, not at each refresh.
        licash_contracts::keep_signed_graphs(8);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(LicashError::failed)?;
        let (http, route) = match &tor {
            Some(client) => (Http::tor(client.tor()), Route::Tor(client.tor())),
            None => (Http::new(None).map_err(LicashError::failed)?, Route::Direct),
        };
        let wallet = wallet(&wallet_file(&dir), http)?;
        // The block times learned in earlier runs, for the history to date
        // its lines on Bitcoin before the first scan.
        let times = crate::block_times::read(wallet.path());
        // Quotes read the providers' terms as last asked, by
        // `warm_providers` ahead of them: at once, asking nothing.
        wallet.keep_terms(licash_wallet::TERMS_FRESH);
        let wallet = Self {
            runtime,
            wallet,
            route,
            tor,
            dir,
            delivering: Mutex::new(()),
            planned: Mutex::new(None),
            tip: AtomicU32::new(0),
            contracting: Mutex::new(()),
            moving: Mutex::new(()),
            times: Mutex::new(times),
            onions_asked: Mutex::new(None),
            announced: Announcements::default(),
            refunds_looked: Mutex::new(HashMap::new()),
            mailbox: Mutex::new(None),
            keeping: Mutex::new(()),
            offered: Mutex::new(None),
            named: Mutex::default(),
        };
        wallet.onions();
        wallet.agree_fees();
        Ok(Arc::new(wallet))
    }

    /// Reach each hub trusted at the onion service it names as its own, if
    /// any, while over Tor: its own URL is asked if that one does not open.
    /// Of hubs only visited, or announced by others, none.
    fn onions(&self) {
        if self.tor.is_none() {
            return;
        }
        let hubs = match self.wallet.hubs() {
            Ok(hubs) => hubs,
            Err(e) => return tracing::warn!("reading the hubs for their onion services: {e}"),
        };
        let http = self.wallet.transport();
        for (url, info) in hubs {
            // The first it names that is taken. Naming none, it may not have
            // been asked since it named them: as it was.
            let onion = info
                .urls
                .iter()
                .find(|onion| http.set_onion(&url, Some(onion)));
            match onion {
                Some(onion) => tracing::debug!(%url, %onion, "reached at its onion service"),
                None if !info.urls.is_empty() => {
                    http.set_onion(&url, None);
                }
                None => {}
            }
        }
    }

    /// Over Tor, once open and every [`ASK_URLS_EVERY`] after at most:
    /// learn again what each hub trusted at an `https://` URL says of
    /// itself, for [`Wallet::onions`]. Its info kept may name no URLs, kept
    /// by earlier versions or before it named any, or others than it names
    /// now. All at once, in [`ASK_URLS`] at most: those not answering are
    /// asked again only next time.
    fn ask_onions(&self) {
        if self.tor.is_none() {
            return;
        }
        {
            let mut asked = self
                .onions_asked
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            if asked.is_some_and(|at| now.saturating_duration_since(at) < ASK_URLS_EVERY) {
                return;
            }
            *asked = Some(now);
        }
        let hubs = self.wallet.hubs().unwrap_or_default();
        let asks = hubs
            .iter()
            .filter(|(url, _)| url.starts_with("https://") && !licash_nostr::onion(url))
            .map(|(url, _)| async move {
                if let Err(e) = self.wallet.relearn_hub(url).await {
                    tracing::info!(%url, "asking the hub what URLs it names: {e}");
                }
            });
        // Its timer made within the runtime: not on the caller's thread.
        let asked =
            async { tokio::time::timeout(ASK_URLS, futures_util::future::join_all(asks)).await };
        if self.runtime.block_on(asked).is_err() {
            tracing::info!("asking the hubs what URLs they name: not all answered in time");
        }
        self.onions();
    }

    /// Change what the app keeps by `change`, kept whole or not at all,
    /// one change at a time.
    fn update_kept(&self, change: impl FnOnce(&mut Kept)) -> Result<(), LicashError> {
        let _keeping = self.keeping.lock().unwrap_or_else(PoisonError::into_inner);
        let mut kept = self.kept();
        change(&mut kept);
        self.keep(&kept)
    }

    /// Keep `kept`, whole or not at all.
    fn keep(&self, kept: &Kept) -> Result<(), LicashError> {
        let bytes = serde_json::to_vec(kept).map_err(LicashError::failed)?;
        let new = self.dir.join("app.json.new");
        std::fs::write(&new, bytes).map_err(LicashError::failed)?;
        std::fs::rename(&new, kept_file(&self.dir)).map_err(LicashError::failed)
    }

    fn kept(&self) -> Kept {
        // Absent or unreadable, nothing is known: the conservative default.
        std::fs::read(kept_file(&self.dir))
            .ok()
            .and_then(|kept| serde_json::from_slice(&kept).ok())
            .unwrap_or_default()
    }
}

/// Hubs, and what the wallet holds.
#[uniffi::export]
impl Wallet {
    /// Trust the hub at `url`: take its notes, and pay through it. A host
    /// alone is reached over HTTPS, or HTTP for an onion service.
    pub fn add_hub(&self, url: String) -> Result<Hub, LicashError> {
        let _timed = crate::log::timed("add_hub");
        self.learn_hub(&url, false)
    }

    /// The hub at `url` learned: added, or for `relearn` only asked again,
    /// refused unless trusted already.
    fn learn_hub(&self, url: &str, relearn: bool) -> Result<Hub, LicashError> {
        let url = self.hub_url(url)?;
        let url = url.as_str();
        self.keysets_witnessed(url)?;
        let info = match relearn {
            true => self.operation(self.wallet.relearn_hub(url))?,
            false => self.operation(self.wallet.add_hub(url))?,
        };
        self.onions();
        // Its URL as the wallet keeps it.
        let mut kept = self.wallet.hubs()?.into_iter();
        let kept = kept
            .find(|(_, i)| i.address == info.address)
            .map(|(url, _)| url);
        Ok(hub(
            &kept.unwrap_or_else(|| url.to_owned()),
            &info,
            self.wallet.network(),
        ))
    }

    /// Refused if the swap providers announced where the hubs trusted and
    /// the hub at `url` name relays say it showed them other keysets than
    /// it shows this wallet ([`licash_wallet::Witnessed::refusal`]): asked
    /// only of a hub not trusted yet. None asked, or none answering,
    /// refuses nothing.
    fn keysets_witnessed(&self, url: &str) -> Result<(), LicashError> {
        if self.wallet.hubs()?.iter().any(|(kept, _)| kept == url) {
            return Ok(());
        }
        let hub = self.operation(self.wallet.hub_info(url))?;
        let mut relays = hub_relays(&self.wallet)?;
        for relay in hub.mailbox_relays(self.wallet.network()) {
            if !relays.contains(&relay) {
                relays.push(relay);
            }
        }
        if relays.is_empty() {
            return Ok(());
        }
        let asked = licash_nostr::wallet::witnesses(
            &self.wallet,
            &self.announced,
            &relays,
            &self.route,
            &hub,
        );
        match self.operation(asked) {
            Ok(witnessed) => match witnessed.refusal(url) {
                Some(refused) => Err(refused.into()),
                None => Ok(()),
            },
            Err(e) => {
                tracing::warn!(%url, "no swap provider asked of the hub's keysets: {e}");
                Ok(())
            }
        }
    }

    /// What the hub at `url` says of itself now, nothing kept and the hub
    /// not trusted: to tell before adding it whether it has room for a
    /// contract ([`crate::contract_room`]), as it says this minute. Refused
    /// as [`Wallet::add_hub`] refuses it.
    pub fn hub_says(&self, url: String) -> Result<Hub, LicashError> {
        let _timed = crate::log::timed("hub_says");
        let url = self.hub_url(&url)?;
        let info = self.operation(self.wallet.hub_info(&url))?;
        Ok(hub(&url, &info, self.wallet.network()))
    }

    /// [`Wallet::add_hub`] again, for what the hub at `url` serves now,
    /// as the app asks by itself: not while it did not answer lately
    /// ([`Wallet::hub_resting_ms`]), unavailable at once instead. Refused
    /// unless the hub is trusted already: it never adds one, nor trusts
    /// one only visited.
    pub fn relearn_hub(&self, url: String) -> Result<Hub, LicashError> {
        if let Some(ms) = self.hub_resting_ms(url.clone()) {
            return Err(LicashError::Unavailable {
                reason: format!(
                    "it did not answer lately, asked again in {} s",
                    ms.div_ceil(1000)
                ),
            });
        }
        let _timed = crate::log::timed("relearn_hub");
        self.learn_hub(&url, true)
    }

    /// How much longer, in ms, what runs by itself passes over the hub at
    /// `url`, since it did not answer: none if it answered.
    pub fn hub_resting_ms(&self, url: String) -> Option<u64> {
        let rest = self.wallet.transport().resting(&url)?;
        Some(u64::try_from(rest.as_millis()).unwrap_or(u64::MAX))
    }

    /// How fast the hub at `url` answers, in ms: its fastest answer of the
    /// last minutes, a round trip on a circuit already open. None if it
    /// answered none lately.
    pub fn hub_answers_ms(&self, url: String) -> Option<u64> {
        let took = self.wallet.transport().answers_in(&url)?;
        Some(u64::try_from(took.as_millis()).unwrap_or(u64::MAX))
    }

    /// The hubs trusted, by URL.
    pub fn hubs(&self) -> Result<Vec<Hub>, LicashError> {
        let hubs = self.wallet.hubs()?;
        Ok(hubs
            .iter()
            .map(|(url, info)| hub(url, info, self.wallet.network()))
            .collect())
    }

    /// The hubs announced on Nostr, on the relays the hubs trusted name,
    /// that the wallet does not use, with what each says of itself: to add
    /// one without typing its URL. Each is at a URL that answered as the
    /// key announcing it.
    pub fn discover_hubs(&self) -> Result<Vec<FoundHub>, LicashError> {
        let _timed = crate::log::timed("discover_hubs");
        let relays = hub_relays(&self.wallet)?;
        if relays.is_empty() {
            return Err(LicashError::invalid(
                "no hub you use names relays to find other hubs on",
            ));
        }
        let found = hubs_announced(&self.wallet, &relays, &self.route);
        let found = self
            .runtime
            .block_on(found)
            .map_err(|e| LicashError::from_any(e, |reason| LicashError::Unavailable { reason }))?;
        Ok(found
            .iter()
            .map(|h| found_hub(h, self.wallet.network()))
            .collect())
    }

    /// The ways in and out of the hub at `url`, one the wallet uses, for
    /// the reference amount, as the swap providers asked lately say
    /// ([`Wallet::warm_providers`]): asking nothing. None if none was
    /// asked lately, so that nothing is known.
    pub fn hub_ways(&self, url: String) -> Result<Option<HubWays>, LicashError> {
        let same = |a: &str| a.trim_end_matches('/') == url.trim().trim_end_matches('/');
        let hubs = self.wallet.hubs()?;
        let Some((_, info)) = hubs.iter().find(|(u, _)| same(u)) else {
            return Err(LicashError::UnknownHub { url });
        };
        let providers = self.wallet.kept_providers();
        if providers.is_empty() {
            return Ok(None);
        }
        let ways = licash_wallet::hub_ways(&info.address, &providers, REFERENCE_AMOUNT);
        Ok(Some(ways.into()))
    }

    /// Look for the swap providers announced on the relays the hubs
    /// trusted name, and keep them for a while, in memory: a quote then
    /// asks them without waiting on the relays (the providers themselves
    /// are still asked). How many were found: none if no hub names relays.
    /// The app calls it out of sight, every so often.
    pub fn refresh_providers(&self) -> Result<u32, LicashError> {
        let relays = hub_relays(&self.wallet)?;
        if relays.is_empty() {
            return Ok(0);
        }
        let started = Instant::now();
        let network = self.wallet.network().name();
        let found = self.announced.refresh(&relays, &self.route, network);
        let found = self
            .runtime
            .block_on(found)
            .map_err(|e| LicashError::from_any(e, |reason| LicashError::Unavailable { reason }))?;
        tracing::info!(found, took = ?started.elapsed(), "swap providers looked for");
        Ok(u32::try_from(found).unwrap_or(u32::MAX))
    }

    /// Ask each swap provider kept ([`Wallet::refresh_providers`]) what it
    /// says of itself, waiting on each: the next quote then finds their
    /// connections open, kept a few minutes, rather than opening circuits
    /// to onion services for seconds as its owner waits. How many answered:
    /// none if none is kept. The app calls it out of sight, while in sight.
    pub fn warm_providers(&self) -> Result<u32, LicashError> {
        let relays = hub_relays(&self.wallet)?;
        if relays.is_empty() {
            return Ok(0);
        }
        let started = Instant::now();
        let warm = self.announced.warm(&self.wallet, &relays);
        let answered = self.runtime.block_on(warm)?;
        tracing::info!(answered, took = ?started.elapsed(), "swap providers asked ahead");
        Ok(u32::try_from(answered).unwrap_or(u32::MAX))
    }

    /// [`Wallet::discover_hubs`], on `relays` as well as on those the hubs
    /// trusted name, such as [`crate::default_relays`]: a wallet using no
    /// hub yet finds some. Told also how many more were announced that did
    /// not answer.
    pub fn find_hubs(&self, relays: Vec<String>) -> Result<HubsFound, LicashError> {
        let _timed = crate::log::timed("find_hubs");
        let mut asked = hub_relays(&self.wallet)?;
        for relay in relays {
            let relay = relay.trim().to_owned();
            if !relay.is_empty() && !asked.contains(&relay) {
                asked.push(relay);
            }
        }
        if asked.is_empty() {
            return Err(LicashError::invalid("no relays to find hubs on"));
        }
        let found = hubs_found(&self.wallet, &asked, &self.route, REFERENCE_AMOUNT);
        let found = self
            .runtime
            .block_on(found)
            .map_err(|e| LicashError::from_any(e, |reason| LicashError::Unavailable { reason }))?;
        let onion_only = |f: &&licash_nostr::Found| {
            let urls = &f.announcement.urls;
            !urls.is_empty() && urls.iter().all(|u| licash_nostr::onion(u))
        };
        Ok(HubsFound {
            hubs: found
                .hubs
                .iter()
                .map(|h| found_hub(h, self.wallet.network()))
                .collect(),
            silent: found.silent.len() as u32,
            silent_onion: found.silent.iter().filter(onion_only).count() as u32,
        })
    }

    pub fn balance(&self) -> Result<Balance, LicashError> {
        let mut balance = Balance::default();
        let held = self.wallet.balance()?;
        for at in &held {
            balance.notes_msat += at.available.msat();
            balance.notes_pending_msat += at.pending.msat();
        }
        // Of the notes payments under way hold, what they pay out is gone
        // from the start: their change alone is pending.
        let out = self.paying_out()?;
        balance.notes_pending_msat = balance.notes_pending_msat.saturating_sub(out.msat());
        let mut reserved = Vec::new();
        let aside = self.set_aside()?;
        let sent = sending::sent_txids(self.wallet.path());
        let mut kept_aside = 0;
        for coin in self.wallet.silent_coins()? {
            match coin.spending {
                // Sent to an address: gone from the wallet, not moving to
                // notes.
                Some(by) if sent.contains(&by) => {}
                // Held for a challenge's fee: on Bitcoin, kept, not moving.
                Some(by) if aside.contains(&by) => {
                    balance.onchain += coin.value;
                    kept_aside += coin.value;
                }
                Some(by) => {
                    balance.moving += coin.value;
                    reserved.push((by, coin.value));
                }
                None => balance.onchain += coin.value,
            }
        }
        balance.moving += self.confirmed_moves(&reserved)?;
        balance.opening_coins = sending::deposited(&self.wallet, &self.opening_coins()?)?;
        let kept = self.kept_coins()?;
        balance.kept = kept.iter().map(|(_, value)| value).sum();
        balance.kept += kept_aside;
        // Held back for fees, kept as well, once.
        if let Some((coin, value)) = self.fee_coin()? {
            balance.fees = value;
            if !kept.iter().any(|(c, _)| *c == coin) {
                balance.kept += value;
            }
        }
        self.contracted(&mut balance, &held, &reserved)?;
        Ok(balance)
    }

    /// An address on Bitcoin of this wallet's, to cash notes out to: what
    /// the wallet's own payouts pay there stays on Bitcoin, unless moved
    /// into Licash with [`Wallet::move_largest_to_licash`].
    pub fn bitcoin_address(&self) -> Result<String, LicashError> {
        Ok(self.wallet.fallback_address()?.to_string())
    }

    /// The code to be paid at in notes, `amount_msat` if given, at the few
    /// hubs it prefers of those trusted. Nothing on Bitcoin: that is
    /// [`Wallet::bitcoin_code`].
    pub fn payment_code(&self, amount_msat: Option<u64>) -> Result<Code, LicashError> {
        self.code(amount_msat.map(msat), false)
    }

    /// The code to be paid at on Bitcoin, `amount` sat if given: an address
    /// any wallet pays, handed out and watched from then on, the next once
    /// it is paid, and the wallet's silent payment address while a hub's
    /// tweaks find payments to it.
    pub fn bitcoin_code(&self, amount: Option<u64>) -> Result<Code, LicashError> {
        let amount =
            amount.map(|a| Msat::from_sat(a).ok_or_else(|| LicashError::invalid("too much")));
        self.code(amount.transpose()?, true)
    }

    /// The wallet's silent payment address alone, for wallets paying
    /// those only: found paid while a hub's tweaks find payments to it.
    pub fn silent_address(&self) -> String {
        self.wallet.silent_keys().address().to_string()
    }

    /// What `text`, scanned or pasted, is: a code to pay in notes if it
    /// can be, else a Lightning invoice if it is or names one, else an
    /// address on Bitcoin to pay out to if it is or names one.
    pub fn scanned(&self, text: String) -> Result<Scanned, LicashError> {
        use licash_wallet::Target;
        Ok(match self.wallet.target(&text)? {
            Target::Code { code, notes } => Scanned::Code {
                amount_msat: code.amount.map(Msat::msat),
                notes,
                reference: code.reference,
                memo: code.memo,
            },
            Target::Visit { code } => Scanned::Visit {
                amount_msat: code.amount.map(Msat::msat),
                reference: code.reference,
                memo: code.memo,
            },
            Target::Bitcoin { address, amount } => Scanned::Bitcoin { address, amount },
            Target::Payment => Scanned::Payment,
            Target::Invoice(invoice) => Scanned::Invoice {
                amount_msat: invoice.amount.msat(),
                description: invoice.description,
            },
            Target::Lnurl { payee } => Scanned::Lnurl { payee },
            Target::Bearer(note) => return bearers::scanned(&self.wallet, &note),
            Target::Drop(drop) => bearers::drop_scanned(&drop),
        })
    }

    /// What paying the Lightning invoice `text` costs the cheapest way,
    /// with the notes held now: through a swap provider
    /// ([`Wallet::invoice_offers`]).
    pub fn invoice_quote(&self, text: String) -> Result<InvoiceQuote, LicashError> {
        let _timed = crate::log::timed("invoice_quote");
        let offers = self.invoice_offers(text)?;
        let best = offers.into_iter().next();
        best.ok_or_else(|| LicashError::invalid(NO_PAYER))
    }

    /// Ask the swap provider announced that has the wallet paid over
    /// Lightning at a hub trusted for least for an invoice paying the
    /// wallet `amount_msat` in notes, its fee on top for the payer. Followed by
    /// [`Wallet::follow_invoice`] while shown, and by [`Wallet::resume`]:
    /// its notes are taken once it is paid. Saying `memo` to its payer, if
    /// given: which the provider reads too.
    pub fn ask_invoice(
        &self,
        amount_msat: u64,
        memo: Option<String>,
    ) -> Result<LightningInvoice, LicashError> {
        let _timed = crate::log::timed("ask_invoice");
        let memo = said(memo)?;
        let amount = msat(amount_msat);
        match self.provider_invoice(amount, false, memo.as_deref(), None)? {
            Some(asked) => self.invoice_now(asked, None),
            None => Err(LicashError::invalid(format!(
                "no swap provider takes {amount} over Lightning at a hub you trust now"
            ))),
        }
    }

    /// [`Wallet::ask_invoice`], for an invoice asking the payer
    /// `invoiced_msat`, the provider's fee in it, as a shop asks a price:
    /// the wallet gets that less the fee. A msat short, rarely, where no
    /// amount and its fee rounded up come to it exactly.
    pub fn ask_invoice_for(
        &self,
        invoiced_msat: u64,
        memo: Option<String>,
    ) -> Result<LightningInvoice, LicashError> {
        let _timed = crate::log::timed("ask_invoice_for");
        let memo = said(memo)?;
        let invoiced = msat(invoiced_msat);
        match self.provider_invoice(invoiced, true, memo.as_deref(), None)? {
            Some(asked) => self.invoice_now(asked, None),
            None => Err(LicashError::invalid(format!(
                "no swap provider takes an invoice of {invoiced} over Lightning at a hub \
                 you trust now"
            ))),
        }
    }

    /// [`Wallet::ask_invoice_for`], paying extra code `index` instead of
    /// the wallet's own: the provider and the payer's invoice show that
    /// code's address alone, as its payment code does. Its notes are taken
    /// by that code, and paid on to the wallet as what it collects is.
    /// Followed by [`Wallet::follow_code_invoice`].
    pub fn ask_code_invoice_for(
        &self,
        index: u32,
        invoiced_msat: u64,
        memo: Option<String>,
    ) -> Result<LightningInvoice, LicashError> {
        let _timed = crate::log::timed("ask_code_invoice_for");
        let memo = said(memo)?;
        let invoiced = msat(invoiced_msat);
        match self.provider_invoice(invoiced, true, memo.as_deref(), Some(index))? {
            Some(asked) => self.invoice_now(asked, Some(index)),
            None => Err(LicashError::invalid(format!(
                "no swap provider takes an invoice of {invoiced} over Lightning at a hub \
                 you trust now"
            ))),
        }
    }

    /// [`Wallet::follow_invoice`], of an invoice paying extra code `index`
    /// ([`Wallet::ask_code_invoice_for`]).
    pub fn follow_code_invoice(
        &self,
        index: u32,
        hash: String,
    ) -> Result<LightningInvoice, LicashError> {
        let _timed = crate::log::timed("follow_code_invoice");
        let lane = Lane::Of(licash::crypto::tagged_hash(
            "licash/mobile/invoice",
            &[hash.as_bytes()],
        ));
        let followed =
            (self.runtime).block_on(in_lane(lane, self.wallet.follow_code_invoice(index, &hash)));
        self.invoice_now(followed, Some(index))
    }

    /// Take on the invoice of `hash`, as [`Wallet::ask_invoice`] asked for
    /// it: have its hub make it, and take its notes once it is paid. Where
    /// it stands.
    pub fn follow_invoice(&self, hash: String) -> Result<LightningInvoice, LicashError> {
        let _timed = crate::log::timed("follow_invoice");
        // Each poll of one invoice on the same lane: no new circuit each.
        let lane = Lane::Of(licash::crypto::tagged_hash(
            "licash/mobile/invoice",
            &[hash.as_bytes()],
        ));
        let followed = self
            .runtime
            .block_on(in_lane(lane, self.wallet.follow_invoice(&hash)));
        self.invoice_now(followed, None)
    }

    /// What the wallet holds at each hub it trusts.
    pub fn holdings(&self) -> Result<Vec<Holding>, LicashError> {
        crate::holdings::holdings(&self.wallet)
    }

    /// What the wallet holds at hubs it only visited to pay a payee there,
    /// left over from a swap: none of its balance until the owner adds the
    /// hub ([`Wallet::add_hub`]). Hubs holding nothing are left out.
    pub fn visited(&self) -> Result<Vec<Holding>, LicashError> {
        crate::holdings::visited(&self.wallet)
    }

    /// The notes it can pay with, at each hub.
    pub fn notes(&self) -> Result<Vec<Notes>, LicashError> {
        crate::holdings::notes(&self.wallet)
    }

    /// What paying `amount_msat`, or what it asks, to the payment code
    /// `code` costs at a hub it names that the wallet trusts and holds
    /// enough at, in msat: the fee [`Wallet::pay`] pays there as things
    /// stand. None if no such hub, a swap or a visit needed:
    /// [`Wallet::pay_quote`] tells, over the network. Asks nothing of the
    /// network.
    pub fn pay_fee(
        &self,
        code: String,
        amount_msat: Option<u64>,
    ) -> Result<Option<u64>, LicashError> {
        let code: PaymentCode = code.trim().parse().map_err(LicashError::invalid)?;
        code.check(self.wallet.network())?;
        let amount = amount_msat.map(msat);
        let (Some(licash), Some(amount)) = (&code.licash, amount.or(code.amount)) else {
            return Ok(None);
        };
        match self.wallet.hub_to_pay(licash, amount)? {
            Some(hub) => Ok(Some(self.wallet.send_fee(&hub, amount)?.msat())),
            None => Ok(None),
        }
    }

    /// How paying `amount`, or what it asks, to the payment code `code` in
    /// notes goes, and all it costs: at a hub it names that the wallet
    /// trusts, else once a swap from another brings what it lacks there,
    /// else so at a hub the code says where to reach, visited, proving it
    /// is the one the code names. [`Wallet::pay`] pays it so.
    pub fn pay_quote(
        &self,
        code: String,
        amount_msat: Option<u64>,
    ) -> Result<PayQuote, LicashError> {
        let _timed = crate::log::timed("pay_quote");
        let (text, code, mut plans) = self.plans(&code, amount_msat.map(msat))?;
        let plan = plans.remove(0);
        let quote = quoted(&plan, &code);
        *self.planned.lock().unwrap_or_else(PoisonError::into_inner) = Some((text, plan));
        Ok(quote)
    }

    /// How paying all the notes the wallet holds at one hub the payment
    /// code `code` names, the one holding the most, goes: the amount is the
    /// balance less the fee when the notes can be spent together,
    /// otherwise a smaller payment. Never a swap from another
    /// hub. Refused if the code asks for an amount, or names no hub
    /// trusted. [`Wallet::pay`] pays it, with `amount_msat` as quoted: held to
    /// the fee quoted, else refused with nothing paid if the notes or the
    /// hub's terms changed.
    pub fn pay_all_quote(&self, code: String) -> Result<PayQuote, LicashError> {
        let _timed = crate::log::timed("pay_all_quote");
        let text = code.trim().to_owned();
        let parsed: PaymentCode = text.parse().map_err(LicashError::invalid)?;
        let all = crate::sendall::all(&self.wallet, &parsed)?;
        let plan = licash_nostr::wallet::Plan {
            hub: all.hub,
            amount: all.amount,
            fee: all.fee,
            swap: None,
            trusted: true,
        };
        let quote = quoted(&plan, &parsed);
        *self.planned.lock().unwrap_or_else(PoisonError::into_inner) = Some((text, plan));
        Ok(quote)
    }

    /// The ways [`Wallet::pay_quote`] chooses from of paying `code`: the
    /// one it picks first, then those through each other swap provider it
    /// could swap with instead. One, through no provider, when the wallet
    /// holds enough at a hub the code names.
    pub fn pay_offers(
        &self,
        code: String,
        amount_msat: Option<u64>,
    ) -> Result<Vec<PayOffer>, LicashError> {
        let _timed = crate::log::timed("pay_offers");
        let (_, code, plans) = self.plans(&code, amount_msat.map(msat))?;
        Ok(plans
            .iter()
            .map(|plan| {
                let swap = plan.swap.as_ref();
                PayOffer {
                    provider: swap.map(|s| s.provider.url.clone()),
                    provider_name: swap.and_then(|s| s.provider.name.clone()),
                    quote: quoted(plan, &code),
                }
            })
            .collect())
    }

    /// [`Wallet::pay_quote`], swapping through the provider at `provider`,
    /// one of [`Wallet::pay_offers`]: what [`Wallet::pay`] pays next.
    pub fn choose_pay_offer(
        &self,
        code: String,
        amount_msat: Option<u64>,
        provider: String,
    ) -> Result<PayQuote, LicashError> {
        let (text, code, plans) = self.plans(&code, amount_msat.map(msat))?;
        let through = |plan: &licash_nostr::wallet::Plan| {
            let swap = plan.swap.as_ref();
            swap.is_some_and(|s| s.provider.url == provider)
        };
        let Some(plan) = plans.into_iter().find(through) else {
            return Err(LicashError::invalid(format!(
                "{provider} offers no swap for this payment now"
            )));
        };
        let quote = quoted(&plan, &code);
        *self.planned.lock().unwrap_or_else(PoisonError::into_inner) = Some((text, plan));
        Ok(quote)
    }

    /// Pay `amount`, or what it asks, to the payment code `code`, in notes:
    /// as [`Wallet::pay_quote`] quoted it last, else at a hub it names that
    /// the wallet trusts and holds enough at. To the payee's mailbox, or
    /// for them to receive by hand. With `note` for the payee, and a code
    /// of this wallet's if `share` says which (0 its own, else that extra
    /// code's number, [`Wallet::codes`]), sealed for the payee alone: refused,
    /// nothing paid, at a hub that would not keep them with the payment
    /// ([`LicashError::NoteUnkept`]).
    pub fn pay(
        &self,
        code: String,
        amount_msat: Option<u64>,
        note: Option<String>,
        share: Option<u32>,
    ) -> Result<Paid, LicashError> {
        let _timed = crate::log::timed("pay");
        let note = self.outgoing_note(note, share)?;
        self.paying(code, amount_msat.map(msat), &note, true)
    }

    /// [`Wallet::pay`], answered once its hub released the payment, kept
    /// there for the payee if [`Paid::kept`]: one it does not keep is sent
    /// to the payee's mailbox, and what its hub knows refreshed, right after,
    /// in the background. Neither delivered nor to hand over then, on its way
    /// to the mailbox: sent there again later ([`Wallet::resume`]) if no
    /// relay took it. Payments wait for it, as for a payment under way.
    pub fn pay_now(
        self: Arc<Self>,
        code: String,
        amount_msat: Option<u64>,
        note: Option<String>,
        share: Option<u32>,
    ) -> Result<Paid, LicashError> {
        let _timed = crate::log::timed("pay_now");
        let note = self.outgoing_note(note, share)?;
        let paid = self.paying(code, amount_msat.map(msat), &note, false)?;
        let mail = (!paid.kept && paid.handover.is_none()).then(|| paid.id.clone());
        let after = std::thread::Builder::new()
            .name("licash-paid".into())
            .spawn(move || {
                let _delivering = self.delivering();
                let started = Instant::now();
                if let Some(id) = mail {
                    if let Err(why) = self.deliver_now(&id) {
                        tracing::warn!(%why, "a payment to mail again later");
                    }
                }
                self.refresh();
                tracing::info!(took = ?started.elapsed(), "finished delivery work and refreshed after paying");
            });
        if let Err(e) = after {
            // Sent and refreshed on the next resume.
            tracing::warn!(%e, "after paying");
        }
        Ok(paid)
    }

    /// [`Wallet::collect`], answered once the payments are taken: their
    /// notes refreshed right after, in the background, as after
    /// [`Wallet::pay_now`]. Payments wait for it, as for a payment under
    /// way.
    pub fn collect_now(self: Arc<Self>) -> Result<Vec<Activity>, LicashError> {
        let _timed = crate::log::timed("collect_now");
        let _background = licash_wallet::Background::enter();
        let received = self.collecting()?;
        if !received.is_empty() {
            tracing::info!(payments = received.len(), "received");
            let after = std::thread::Builder::new()
                .name("licash-received".into())
                .spawn(move || {
                    let _delivering = self.delivering();
                    let started = Instant::now();
                    self.refresh();
                    tracing::info!(took = ?started.elapsed(), "after receiving, refreshed");
                });
            if let Err(e) = after {
                // Refreshed on the next resume.
                tracing::warn!(%e, "after receiving");
            }
        }
        Ok(received)
    }

    /// Whether the mailbox's relays pushed mail within `seconds`, waiting
    /// until they do: [`Wallet::collect_now`] then takes it. Pushed only
    /// once looked in ([`Wallet::collect_now`]) and kept connected: until
    /// then, `false` after `seconds`. A push since the last wake answers
    /// at once.
    pub fn wait_for_mail(&self, seconds: u32) -> bool {
        let arrivals = (self.mailbox.lock().unwrap_or_else(PoisonError::into_inner))
            .as_ref()
            .map(licash_nostr::mailbox::Mailbox::arrivals);
        let most = Duration::from_secs(seconds.into());
        // Its timer made within the runtime.
        self.runtime.block_on(async move {
            match arrivals {
                Some(arrivals) => tokio::time::timeout(most, arrivals.notified())
                    .await
                    .is_ok(),
                None => {
                    tokio::time::sleep(most).await;
                    false
                }
            }
        })
    }
}

impl Wallet {
    /// The URL a hub is reached at, as typed: a host alone over HTTPS, or
    /// HTTP for an onion service, which needs Tor.
    fn hub_url(&self, url: &str) -> Result<String, LicashError> {
        let url = url.trim();
        let host = url.split("://").nth(1).unwrap_or(url);
        let host = host.split(['/', ':']).next().unwrap_or(host);
        let onion = host.ends_with(".onion");
        if onion && self.tor.is_none() {
            return Err(LicashError::NeedsTor);
        }
        Ok(match url.contains("://") {
            true => url.to_owned(),
            false if onion => format!("http://{url}"),
            false => format!("https://{url}"),
        })
    }

    /// `run` to its end, as an operation the owner asked for: in a lane
    /// of its own, its requests on connections and Tor circuits no other
    /// operation's share ([`Lane::Operation`]). What runs by itself, in
    /// the background, on those of its hubs' instead, as it polls,
    /// [`licash_wallet`] taking each payment in a lane of its own.
    fn operation<F: std::future::Future>(&self, run: F) -> F::Output {
        self.runtime.block_on(in_lane(Lane::Operation, run))
    }

    /// The payments the wallet's hubs keep for it, and those in its
    /// mailbox, taken, each once, their notes as issued. Its hubs
    /// naming no relays, only those they keep.
    fn collecting(&self) -> Result<Vec<Activity>, LicashError> {
        let unavailable =
            |e| LicashError::from_any(e, |reason| LicashError::Unavailable { reason });
        if self
            .wallet
            .hubs()?
            .iter()
            .all(|(_, info)| info.mailbox_relays(self.wallet.network()).is_empty())
        {
            let inboxed = self.runtime.block_on(self.wallet.collect_inbox())?;
            for (hub, reason) in &inboxed.failed {
                tracing::warn!(%hub, %reason, "the payments kept at a hub not looked through");
            }
            return self.received_activities(&inboxed.received, &inboxed.codes);
        }
        let mut kept = self.mailbox.lock().unwrap_or_else(PoisonError::into_inner);
        let collect = licash_nostr::wallet::collect_kept(&self.wallet, &self.route, &mut kept);
        let collected = self.runtime.block_on(collect).map_err(unavailable)?;
        drop(kept);
        for (id, reason) in &collected.skipped {
            tracing::warn!(%id, %reason, "mail not taken");
        }
        for (at, reason) in &collected.failed {
            tracing::warn!(%at, %reason, "payments not looked for");
        }
        self.received_activities(&collected.received, &collected.codes)
    }

    /// The lines of the history of the payments `received`, and of those
    /// the wallet's extra codes took in `codes`, rather than what they paid
    /// on to it.
    fn received_activities(
        &self,
        received: &[licash_wallet::Received],
        codes: &licash_wallet::CodesCollected,
    ) -> Result<Vec<Activity>, LicashError> {
        let notes = self.wallet.payment_notes()?;
        let (at_codes, swept) = match codes.received.is_empty() && codes.swept.is_empty() {
            true => Default::default(),
            false => self.code_lines()?,
        };
        let taken: Vec<&String> = codes.received.iter().map(|(_, r)| &r.id).collect();
        let lines = received
            .iter()
            .filter(|r| !swept.contains(&r.id))
            .map(|r| received_activity(r, notes.get(&r.id)));
        let at_codes = at_codes.into_iter().filter(|a| taken.contains(&&a.id));
        Ok(lines.chain(at_codes).collect())
    }

    /// [`Wallet::pay`], answered once its hub released the payment, kept
    /// there for the payee if it does: one it does not keep mailed to the
    /// payee's mailbox and what its hub knows refreshed `now`, else neither, left
    /// to [`Wallet::deliver`] after.
    fn paying(
        &self,
        code: String,
        amount: Option<Msat>,
        note: &PaymentNote,
        now: bool,
    ) -> Result<Paid, LicashError> {
        let text = code.trim().to_owned();
        let code: PaymentCode = text.parse().map_err(LicashError::invalid)?;
        let planned = self
            .planned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let planned = planned
            .filter(|(quoted, plan)| *quoted == text && Some(plan.amount) == amount.or(code.amount))
            .map(|(_, plan)| plan);
        if planned.is_none() {
            self.enough(&code, amount)?;
        }
        let _delivering = self.delivering();
        let paid = match &planned {
            Some(plan) => self.operation(licash_nostr::wallet::pay_planned(
                &self.wallet,
                &code,
                plan,
                note,
            )),
            None => self.operation(licash_nostr::wallet::pay(&self.wallet, &code, amount, note)),
        };
        let paid =
            paid.map_err(|e| LicashError::from_any(e, |reason| LicashError::Invalid { reason }))?;
        let kept = paid.paid.kept;
        let mailbox = code.licash.as_ref().is_some_and(|c| c.mailbox.is_some());
        // Not kept at its hub: to the payee's mailbox at once if `now`.
        let mailed = (now && mailbox && !kept).then(|| self.deliver_now(&paid.paid.id));
        if now {
            let refreshing = Instant::now();
            self.refresh();
            tracing::info!(took = ?refreshing.elapsed(), "refreshed after paying");
        }
        // No mailbox to reach, or not reached: to hand over, whether its
        // hub keeps it or not.
        let handover = match (mailbox, &mailed) {
            (false, _) | (true, Some(Err(_))) => {
                Some(serde_json::to_string(&paid.paid.payment).map_err(LicashError::failed)?)
            }
            _ => None,
        };
        Ok(Paid {
            id: paid.paid.id,
            amount_msat: paid.amount.msat(),
            hub: paid.hub,
            kept,
            delivered: matches!(mailed, Some(Ok(_))),
            handover,
            undelivered: mailed.and_then(Result::err),
        })
    }

    /// The note of a payment: `text` if any, and the wallet's code `share`
    /// says, if any: 0 its own, as [`Wallet::payment_code`] writes it, else
    /// that extra code.
    fn outgoing_note(
        &self,
        text: Option<String>,
        share: Option<u32>,
    ) -> Result<PaymentNote, LicashError> {
        let from = match share {
            None => None,
            Some(0) => self.wallet.payment_code(&self.code_hubs()?)?.licash,
            Some(index) => self.wallet.extra_code(index, &self.code_hubs()?)?.licash,
        };
        Ok(PaymentNote { text, from })
    }

    /// Mail only the payment just made.
    fn deliver_now(&self, id: &str) -> Result<(), String> {
        self.runtime
            .block_on(licash_nostr::wallet::deliver_now(
                &self.wallet,
                &self.route,
                id,
            ))
            .map(|_| ())
            .map_err(|e| format!("{e:#}"))
    }
}

#[uniffi::export]
impl Wallet {
    /// Take the payment `payment` handed over: under a hub trusted, or any
    /// if `trust`, which it then is.
    pub fn receive(&self, payment: String, trust: bool) -> Result<Activity, LicashError> {
        let payment: licash_api::Payment = serde_json::from_str(payment.trim())
            .map_err(|_| LicashError::invalid("not a payment"))?;
        let received = match self.wallet.receive(&payment) {
            Err(licash_wallet::Error::UnknownHub(url)) if trust => {
                self.operation(self.wallet.add_hub(&url))?;
                self.wallet.receive(&payment)
            }
            received => received,
        };
        let received = match received {
            // Paid to one of its extra codes: taken there, paid on as it is
            // when collected, its line that of the code's.
            Err(licash_wallet::Error::PaysNothing) => {
                let (_, received) = self.operation(self.wallet.receive_at_code(&payment))?;
                let (lines, _) = self.code_lines()?;
                let line = lines.into_iter().find(|a| a.id == received.id);
                return line.ok_or_else(|| LicashError::failed("taken at a code, then gone"));
            }
            received => received?,
        };
        self.refresh();
        let note = self.wallet.payment_note(&received.id)?;
        Ok(received_activity(&received, note.as_ref()))
    }

    /// What making a bearer note of `amount_msat` at `hub` charges (where
    /// the wallet holds most notes if none is named), and what taking it
    /// will cost: exact unless the wallet's notes change before it is made
    /// (another payment) or the hub's agreed fees do. No amount is too
    /// small to make. Asks nothing of the network.
    pub fn quote_bearer(
        &self,
        hub: Option<String>,
        amount_msat: u64,
    ) -> Result<BearerQuote, LicashError> {
        bearers::quote(&self.wallet, hub.as_deref(), amount_msat)
    }

    /// Make a bearer note of `amount_msat`: money in text, taken by whoever
    /// holds it, with no cap and no expiry, and never reclaimed unless the
    /// wallet recovers it ([`Wallet::recover_bearer`]). At `hub`, where the
    /// wallet holds most notes if none is named.
    pub fn make_bearer(
        &self,
        hub: Option<String>,
        amount_msat: u64,
    ) -> Result<BearerItem, LicashError> {
        let _timed = crate::log::timed("make_bearer");
        let _delivering = self.delivering();
        let made = bearers::make(&self.wallet, hub.as_deref(), amount_msat);
        self.operation(made)
    }

    /// Take the bearer note `text`: under a hub trusted, or any if `trust`,
    /// which it then is. [`LicashError::BearerClaimed`] if it was taken.
    pub fn take_bearer(&self, text: String, trust: bool) -> Result<Activity, LicashError> {
        let _timed = crate::log::timed("take_bearer");
        let _delivering = self.delivering();
        let taken = self.operation(bearers::take(&self.wallet, &text, trust))?;
        self.refresh();
        Ok(taken)
    }

    /// Take back the bearer note `id` this wallet made, as asked: never
    /// done by itself. [`LicashError::BearerClaimed`] if it was taken.
    pub fn recover_bearer(&self, id: String) -> Result<Activity, LicashError> {
        let _timed = crate::log::timed("recover_bearer");
        let _delivering = self.delivering();
        let taken = self.operation(bearers::recover(&self.wallet, &id))?;
        self.refresh();
        Ok(taken)
    }

    /// Leave the bearer note `id` this wallet made, still waiting, on the
    /// relays its hub names, encrypted: the code that finds it again, a
    /// small static QR code, never reveals it to them. Left again at each
    /// call; the note stays waiting and its own text works as before.
    pub fn bearer_drop(&self, id: String) -> Result<BearerDropCode, LicashError> {
        let _timed = crate::log::timed("bearer_drop");
        let note = self.wallet.bearer_to_drop(&id)?;
        let hub = self.operation(self.wallet.hub_info(&note.url()))?;
        let relays = hub.mailbox_relays(self.wallet.network());
        if relays.is_empty() {
            return Err(LicashError::invalid(
                "its hub names no relay to leave it on",
            ));
        }
        let (secret, text) = (
            licash_wallet::bearer_drop::drop_mailbox_secret(&note),
            note.to_string(),
        );
        let left = licash_nostr::mailbox::send_drop(&secret, &text, &relays, &self.route);
        let took = self
            .operation(left)
            .map_err(|e| LicashError::from_any(e, |reason| LicashError::Unavailable { reason }))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        bearers::drop_code(
            &note,
            &took,
            now + licash_nostr::mailbox::DROP_KEPT.as_secs(),
        )
    }

    /// The bearer note the bearer drop code `text` finds on its relays, as
    /// scanned ([`Scanned::Bearer`]), to take as any other.
    pub fn open_bearer_drop(&self, text: String) -> Result<Scanned, LicashError> {
        let _timed = crate::log::timed("open_bearer_drop");
        let drop: BearerDrop = text.trim().parse()?;
        drop.check(self.wallet.network())?;
        let secret = drop.mailbox_secret();
        let fetched = licash_nostr::mailbox::fetch_drop(&secret, drop.relays(), &self.route);
        let contents = self
            .operation(fetched)
            .map_err(|e| LicashError::from_any(e, |reason| LicashError::Unavailable { reason }))?;
        bearers::drop_opened(&self.wallet, &drop, &contents)
    }

    /// The bearer notes the wallet made or took, newest first, the ones
    /// made waiting to be taken among them.
    pub fn bearers(&self) -> Result<Vec<BearerItem>, LicashError> {
        bearers::list(&self.wallet)
    }

    /// Ask the hubs whether the bearer notes waiting were taken. Never
    /// takes any back.
    pub fn check_bearers(&self) -> Result<Vec<BearerItem>, LicashError> {
        let _timed = crate::log::timed("check_bearers");
        self.operation(bearers::check(&self.wallet))
    }

    /// The payment `id` the wallet made, once done, as [`Paid::handover`]
    /// has it: to hand its payee again, should they not have it.
    pub fn handover(&self, id: String) -> Result<String, LicashError> {
        let payment = self.wallet.payment(&id)?;
        serde_json::to_string(&payment).map_err(LicashError::failed)
    }

    /// Take the payments in the wallet's mailbox, on the relays its hubs
    /// name: each once. Its relays stay connected, pushing the new mail:
    /// the next looks take what they pushed at once, asking them for all
    /// of it again every 30 s.
    pub fn collect(&self) -> Result<Vec<Activity>, LicashError> {
        let _timed = crate::log::timed("collect");
        let received = self.collecting()?;
        if !received.is_empty() {
            self.refresh();
        }
        Ok(received)
    }

    /// The mailbox relays whose answer to the last look asking them was
    /// all a look asks for, where newer mail, junk anyone may send, may
    /// hide an older payment: none before a look, or with no mailbox kept.
    pub fn mailbox_full(&self) -> Vec<String> {
        let kept = self.mailbox.lock().unwrap_or_else(PoisonError::into_inner);
        kept.as_ref()
            .map(|mailbox| mailbox.full())
            .unwrap_or_default()
    }

    /// How many payments made are still on their way to their payees:
    /// kept at their hubs, not yet collected, or to send to their
    /// mailboxes. While any are, [`Wallet::resume`] is called now and
    /// then, which mails those their payees did not collect in time.
    pub fn on_their_way(&self) -> Result<u32, LicashError> {
        Ok(u32::try_from(self.wallet.delivering()?).unwrap_or(u32::MAX))
    }

    /// Finish what was under way: payments, and moves to notes; and mail
    /// the payments due to their payees.
    pub fn resume(&self) -> Result<(), LicashError> {
        let _timed = crate::log::timed("resume");
        // What is left to do retried each round: a hub not answering
        // lately is not waited on again (as ends, refunds and the like).
        let _background = licash_wallet::Background::enter();
        let delivering = self.delivering();
        // Moves kept before their hub answered, by earlier versions: none
        // paid them, as no address was named, and a move asks anew.
        for deposit in self.wallet.deposits()? {
            if deposit.terms.is_none() && deposit.state == DepositState::Open {
                self.wallet.abandon_deposit(&deposit.hash)?;
            }
        }
        let resumed = self.runtime.block_on(self.wallet.resume())?;
        // Bearer notes left being made or taken, finished: none recovered.
        self.runtime.block_on(bearers::resume(&self.wallet));
        // What the hubs said of themselves since.
        self.onions();
        for (id, reason) in &resumed.abandoned {
            tracing::warn!(%id, %reason, "given up");
        }
        for (id, reason) in &resumed.pending {
            tracing::info!(%id, %reason, "still pending");
        }
        self.refresh();
        self.deliver();
        // Not under it: payments need not wait for the hubs asked.
        drop(delivering);
        self.ask_onions();
        Ok(())
    }
}

/// History, and Bitcoin.
#[uniffi::export]
impl Wallet {
    /// Everything paid and received, coins on Bitcoin not moved yet
    /// first, then the newest first.
    pub fn history(&self) -> Result<Vec<Activity>, LicashError> {
        let times = self
            .times
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let contracts = licash_contracts::holder::list(self.wallet.path()).map_err(|e| {
            LicashError::Failed {
                reason: format!("{e:#}"),
            }
        })?;
        let funded = contracts
            .iter()
            .filter(|c| c.funded_received)
            .map(|c| (c.hub.clone(), c.funded, c.created_at))
            .collect();
        let refund_found = |txid| self.refund_found(txid);
        let parts = HistoryParts {
            times,
            aside: self.set_aside()?,
            returning: self.returning()?,
            contracts: self.contract_activities()?,
            code_lines: self.code_lines()?,
            funded,
            deposits: self.deposit_coins()?,
            refund_found: &refund_found,
        };
        history::history(&self.wallet, parts)
    }

    /// The notes the line of the history of `kind` and `id` spent, and
    /// those it made the wallet's: none for a line on Bitcoin alone, nor
    /// before its notes are locked or taken.
    pub fn notes_of(&self, kind: Kind, id: String) -> Result<NotesOf, LicashError> {
        history::notes_of(&self.wallet, kind, id)
    }

    /// More of the line of the history of `kind` and `id`: what it cost
    /// and where it stands on Bitcoin, as far as the wallet looked. A coin
    /// the wallet does not hold is one on its way, in no block yet.
    pub fn details(&self, kind: Kind, id: String) -> Result<Details, LicashError> {
        let aside = || self.set_aside();
        let contract = |id: &str| self.contract_details(id);
        let parts = DetailsParts {
            tip: self.tip(),
            aside: &aside,
            contract: &contract,
        };
        history::details(&self.wallet, kind, id, parts)
    }

    /// Look for payments on Bitcoin in the next blocks of `chain`, and
    /// broadcast again the wallet's spends not in a block yet once caught
    /// up. Called until `next` passes `height`, once a hub is trusted. With
    /// the tweaks of every hub trusted serving them, of each block those
    /// any of them serves; without, of blocks no hub trusted serves tweaks
    /// of, for the fallback addresses and the coins held only.
    pub fn scan(&self, chain: Arc<dyn ChainSource>) -> Result<Scan, LicashError> {
        self.scan_with(chain, None)
    }

    /// The tweaks [`Wallet::scan_with`] looks in the next blocks with,
    /// asked of the hubs trusted serving them: none if no hub trusted
    /// serves them, or there is no block to look in. Changes nothing the
    /// wallet holds, so called alongside anything else: what makes a scan
    /// wait on the hubs, not holding up the rest while it does.
    pub fn tweaks(&self, chain: Arc<dyn ChainSource>) -> Result<Option<Arc<Tweaks>>, LicashError> {
        let _timed = crate::log::timed("tweaks");
        let _background = licash_wallet::Background::enter();
        let source = Chain(chain, self.wallet.network());
        let fetch = self.wallet.silent_tweaks(&source, SCAN_BATCH);
        let tweaks = self.runtime.block_on(fetch)?;
        Ok(tweaks.map(|t| Arc::new(Tweaks(t))))
    }

    /// [`Wallet::scan`], with the tweaks fetched `ahead` by
    /// [`Wallet::tweaks`]: not fetched again while still of the chain's
    /// blocks.
    pub fn scan_with(
        &self,
        chain: Arc<dyn ChainSource>,
        ahead: Option<Arc<Tweaks>>,
    ) -> Result<Scan, LicashError> {
        let _timed = crate::log::timed("scan");
        let _background = licash_wallet::Background::enter();
        if self.wallet.hubs()?.is_empty() {
            return Err(LicashError::invalid(
                "no hub trusted serves what finds payments on Bitcoin",
            ));
        }
        if self.wallet.silent_next()?.is_none() {
            // Recorded before any block is looked in.
            let from = self.first_block(chain.as_ref())?;
            self.learn_birthday(from)?;
            self.wallet.watch_silent(None, from)?;
            tracing::info!(from, "looking for payments on Bitcoin");
        }
        let source = Chain(chain.clone(), self.wallet.network());
        let ahead = ahead.map(|t| t.0.clone());
        let scan = self.wallet.scan_silent_trusted(&source, SCAN_BATCH, ahead);
        let (scanned, tweaked) = self.runtime.block_on(scan)?;
        self.saw(scanned.height);
        self.learn_times(chain.as_ref())?;
        if scanned.next > scanned.height {
            // The payments of moves through providers, for resuming to
            // tell them of.
            let found = self.wallet.find_deposit_payments(&source);
            match self.runtime.block_on(found) {
                Ok(pending) => {
                    for (hash, why) in pending {
                        tracing::info!(%hash, "a move's payment not looked for: {why}");
                    }
                }
                Err(e) => tracing::info!("the payments of moves: {e}"),
            }
            self.broadcast_again(chain.as_ref());
            self.refund_deposits(chain.as_ref(), scanned.height);
            // A wallet made before its birthday was kept, caught up: its
            // first block, from the time it was made.
            if self.kept().birthday == 0 {
                match self.first_block(chain.as_ref()) {
                    Ok(from) => self.learn_birthday(from)?,
                    Err(e) => tracing::debug!(%e, "the wallet's first block"),
                }
            }
        }
        Ok(Scan {
            from: self.kept().birthday,
            next: scanned.next,
            height: scanned.height,
            tweaks: tweaked,
            found: scanned.found.len() as u32,
            found_value: scanned.found.iter().map(|c| c.value).sum(),
        })
    }

    /// Learn from `chain` the times of the blocks of the coins found whose
    /// time is not known yet, for the history to place them among the rest.
    /// One the light client cannot tell is asked again on the next scan.
    fn learn_times(&self, chain: &dyn ChainSource) -> Result<(), LicashError> {
        let mut heights: Vec<u32> = self
            .wallet
            .silent_coins()?
            .iter()
            .map(|c| c.height)
            .collect();
        // And those of coins sent, which the history still shows.
        heights.extend(sending::coin_heights(self.wallet.path()));
        // And those of coins that paid for contracts' fundings.
        let deposits = self.deposit_coins()?;
        heights.extend(
            history::funding_coins(&self.wallet, &deposits)?
                .into_iter()
                .map(|(.., height)| height),
        );
        heights.sort_unstable();
        heights.dedup();
        let mut times = self.times.lock().unwrap_or_else(PoisonError::into_inner);
        let mut learned = HashMap::new();
        for height in heights {
            if times.contains_key(&height) {
                continue;
            }
            match chain.time(height) {
                Ok(time) => {
                    times.insert(height, time);
                    learned.insert(height, time);
                }
                Err(e) => tracing::debug!(height, "no time of the block: {e}"),
            }
        }
        // Kept for the next start; a cache never fails a scan.
        if let Err(e) = crate::block_times::record(self.wallet.path(), &learned) {
            tracing::warn!("the block times learned are not written down: {e:#}");
        }
        Ok(())
    }

    /// Payments on Bitcoin on their way to the fallback addresses handed
    /// out, as `chain`'s peers relay them: in no block the wallet looked
    /// in yet. Shown, never spent: only a scan finds coins.
    pub fn incoming(&self, chain: Arc<dyn ChainSource>) -> Result<Vec<Activity>, LicashError> {
        let _timed = crate::log::timed("incoming");
        let _background = licash_wallet::Background::enter();
        let mut txs = Vec::new();
        for script in self.wallet.fallback_scripts()? {
            let raw = chain
                .unconfirmed(script.into_bytes())
                .map_err(|e| LicashError::failed(format!("the light client: {e}")))?;
            let mut rest = raw.as_slice();
            while !rest.is_empty() {
                let tx: bitcoin::Transaction =
                    bitcoin::consensus::Decodable::consensus_decode(&mut rest)
                        .map_err(|e| LicashError::failed(format!("a relayed transaction: {e}")))?;
                txs.push(tx);
            }
        }
        let paying = self.wallet.unconfirmed_payments(&txs)?;
        let returning = self.returning()?;
        Ok(paying
            .into_iter()
            .map(|(outpoint, value)| Activity {
                id: outpoint.to_string(),
                kind: match returning.contains_key(&outpoint.txid) {
                    true => Kind::Closed,
                    false => Kind::Onchain,
                },
                state: State::Pending,
                amount_msat: onchain_msat(value),
                fee_msat: 0,
                detail: match returning.get(&outpoint.txid) {
                    Some(hub) => hub.clone(),
                    None => "waiting for a block".into(),
                },
                at: None,
                memo: None,
                from: None,
                code: None,
                to: None,
            })
            .collect())
    }

    /// Move the largest coin paid on Bitcoin, whole and alone, to notes,
    /// at a hub trusted that takes it, broadcasting through `chain`: the
    /// move, under way. The coins the wallet's own payouts paid, cashed
    /// out to it ([`Balance::kept`]), and the one held back for fees
    /// ([`Balance::fees`]), stay on Bitcoin.
    pub fn move_to_licash(&self, chain: Arc<dyn ChainSource>) -> Result<Activity, LicashError> {
        let mut keep: Vec<OutPoint> = self.kept_coins()?.into_iter().map(|(c, _)| c).collect();
        keep.extend(self.opening_coins()?);
        keep.extend(self.fee_coin()?.map(|(coin, _)| coin));
        self.move_keeping(chain, &keep)
    }

    /// [`Wallet::move_to_licash`] of the largest of all the coins, those
    /// cashed out to the wallet too: but those paying for contracts being
    /// opened.
    pub fn move_largest_to_licash(
        &self,
        chain: Arc<dyn ChainSource>,
    ) -> Result<Activity, LicashError> {
        self.move_keeping(chain, &self.opening_coins()?)
    }

    /// [`Wallet::move_to_licash`] of the one coin `coin` (`txid:vout`, of
    /// [`Wallet::sendable_coins`]), whole, the user's choice: so even one
    /// cashed out to the wallet or the one held back for fees
    /// ([`Balance::fees`]), which the user is to be told of before. Refused
    /// as invalid, in a sentence for the user, if it is no coin of the
    /// wallet, or one being spent or set aside for a contract being opened.
    /// With a `hub` (its URL, of [`Wallet::hubs`]), the notes are at that
    /// one: through the swap provider the market ranks first there, else
    /// the hub itself if it takes deposits, else refused as invalid. Without
    /// one, at the hub the market ranks first, as [`Wallet::move_to_licash`].
    pub fn move_coin_to_licash(
        &self,
        chain: Arc<dyn ChainSource>,
        coin: String,
        hub: Option<String>,
    ) -> Result<Activity, LicashError> {
        let opening = self.opening_coins()?;
        let coin = |_| sending::free_coin(&self.wallet, &opening, &coin);
        self.move_chosen(chain, hub.as_deref(), coin)
    }

    /// What moving the coin `coin` (`txid:vout`, of
    /// [`Wallet::sendable_coins`]) whole to notes costs, as the provider
    /// the market ranks first asks now, else the hub itself
    /// ([`Wallet::move_coin_to_licash`], of the same arguments): the sat
    /// that do not come to the notes, those paying the Bitcoin transaction
    /// among them. Nothing is asked of it to be kept, nor paid. None if
    /// no provider takes it there: a move would be refused, so it is not
    /// to be offered.
    pub fn move_coin_fee(
        &self,
        chain: Arc<dyn ChainSource>,
        coin: String,
        hub: Option<String>,
    ) -> Result<Option<u64>, LicashError> {
        let opening = self.opening_coins()?;
        let Some((providers, _, rate)) = self.move_ways(chain, hub.as_deref())? else {
            return Ok(None);
        };
        let coin = sending::free_coin(&self.wallet, &opening, &coin)?;
        let providers = self.ranked_deposits(providers, coin.value)?;
        let Some((at, provider)) = providers.first() else {
            return Ok(None);
        };
        let notes = self.operation(self.wallet.silent_deposit_quote(
            &provider.url,
            at,
            coin.outpoint,
            rate,
        ))?;
        Ok(Some(coin.value.saturating_sub(notes)))
    }

    /// The coins paid on Bitcoin that can be sent whole to an address, the
    /// largest first: those held free, none reserved by a move, a
    /// contract's funding or a challenge's fee, nor to be deposited by a
    /// contract being opened. The way out with no hub nor swap provider
    /// ([`Wallet::send_coin`]). The one held back for a forced close's fees
    /// is flagged `fee_coin`: the user is to be told before it is sent.
    pub fn sendable_coins(&self) -> Result<Vec<SendableCoin>, LicashError> {
        let fee_coin = self.fee_coin()?.map(|(coin, _)| coin);
        sending::sendable(&self.wallet, &self.opening_coins()?, fee_coin)
    }

    /// What sending the coin `coin` (`txid:vout`, of [`Wallet::sendable_coins`])
    /// whole to `to` pays and costs: a Bitcoin address, a silent payment
    /// address, or a `bitcoin:` URI naming either (the silent payment
    /// address first). No change is left: the fee, at what the chain
    /// estimates `chain` confirms within 6 blocks, comes out of the coin.
    /// Refused as invalid, in a sentence for the user, if `to` is no address
    /// of the wallet's network, the coin is not free to send, or it is too
    /// small to pay after the fee.
    pub fn coin_send_quote(
        &self,
        chain: Arc<dyn ChainSource>,
        coin: String,
        to: String,
    ) -> Result<CoinSendQuote, LicashError> {
        let rate = self.send_rate(chain)?;
        sending::quote(&self.wallet, &self.opening_coins()?, &coin, &to, rate)
    }

    /// Send the coin `coin` whole to `to` at `fee_rate` sat/vB, as
    /// [`Wallet::coin_send_quote`] said, broadcasting through `chain`. Never
    /// joined with another coin, and no hub nor swap provider is asked. The
    /// coin is reserved before the broadcast. If the broadcast fails, which
    /// does not show the network never took it, the spend stays recorded and
    /// the scans broadcast it again: the answer is the transaction with
    /// `sent` false, not an error. A coin already being spent is refused.
    pub fn send_coin(
        &self,
        chain: Arc<dyn ChainSource>,
        coin: String,
        to: String,
        fee_rate: f64,
    ) -> Result<CoinSent, LicashError> {
        licash_wallet::progress::stage("Signing the Bitcoin transaction");
        let opening = self.opening_coins()?;
        let tx = sending::spend(&self.wallet, &opening, &coin, &to, fee_rate)?;
        licash_wallet::progress::stage("Broadcasting to Bitcoin");
        let broadcast = chain
            .broadcast(bitcoin::consensus::serialize(&tx))
            .map_err(|e| e.to_string());
        Ok(sending::sent(&tx, broadcast))
    }

    /// What speeding up the activity `id` costs, at what the chain
    /// estimates `chain` confirms within 6 blocks, or at the least that
    /// takes its place if more: a coin sent whole and in no block yet (its
    /// payee given the fee's rise less), or a deposit's refund on its way.
    /// Refused as invalid, in a sentence for the user, for any other.
    /// Nothing is kept: [`Wallet::speed_up`] does it.
    pub fn speed_up_quote(
        &self,
        chain: Arc<dyn ChainSource>,
        id: String,
    ) -> Result<SpeedUpQuote, LicashError> {
        let speeding = self.speeding(chain.as_ref(), &id)?;
        let rate = self.send_rate(chain)?;
        match speeding {
            Some(value) => sending::refund_speed_up_quote(&self.wallet, &id, value, rate),
            None => sending::send_speed_up_quote(&self.wallet, &id, rate),
        }
    }

    /// Speed up the activity `id` at `fee_rate` sat/vB, as
    /// [`Wallet::speed_up_quote`] said, broadcasting through `chain`: made
    /// again, recorded in its place before the broadcast, which, failing,
    /// the scans do again (`sent` false, as [`Wallet::send_coin`]'s). A
    /// send's `txid` is its activity's id from then on.
    pub fn speed_up(
        &self,
        chain: Arc<dyn ChainSource>,
        id: String,
        fee_rate: f64,
    ) -> Result<CoinSent, LicashError> {
        let tx = match self.speeding(chain.as_ref(), &id)? {
            Some(value) => sending::speed_up_refund(&self.wallet, &id, value, fee_rate)?,
            None => sending::speed_up_send(&self.wallet, &id, fee_rate)?,
        };
        licash_wallet::progress::stage("Broadcasting to Bitcoin");
        let broadcast = chain
            .broadcast(bitcoin::consensus::serialize(&tx))
            .map_err(|e| e.to_string());
        Ok(sending::sent(&tx, broadcast))
    }
}

impl Wallet {
    /// What the activity `id` to speed up is: a deposit's refund, the
    /// value of the coin it takes back given, or else a send.
    fn speeding(&self, chain: &dyn ChainSource, id: &str) -> Result<Option<u64>, LicashError> {
        match self.wallet.deposit_of(id) {
            Ok(deposit) => self.refund_to_speed_up(chain, &deposit).map(Some),
            Err(licash_wallet::Error::UnknownPayment(_) | licash_wallet::Error::Invalid(_)) => {
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// What the chain estimates confirms within [`sending::FEE_BLOCKS`], as
    /// [`sending::quoted_rate`] takes it.
    fn send_rate(&self, chain: Arc<dyn ChainSource>) -> Result<FeeRate, LicashError> {
        licash_wallet::progress::stage("Checking Bitcoin fees");
        let source = Chain(chain, self.wallet.network());
        let estimate = licash_contracts::holder::Chain::fee_rate(&source, sending::FEE_BLOCKS);
        let estimate = self
            .runtime
            .block_on(estimate)
            .map_err(|e| LicashError::Unavailable {
                reason: format!("The fee rate could not be read: {e}"),
            })?;
        sending::quoted_rate(estimate)
    }

    /// The rate to pay a deposit at: [`Wallet::send_rate`], [`DEPOSIT_RATE`]
    /// at least. The same for its quote and its payment within a block: the
    /// chain's last blocks are all it reads.
    fn deposit_rate(&self, chain: Arc<dyn ChainSource>) -> Result<FeeRate, LicashError> {
        let least = FeeRate::from_sat_per_vb(DEPOSIT_RATE).expect("a rate");
        Ok(self.send_rate(chain)?.max(least))
    }

    /// The ways of paying `code`, trimmed as it was given, as
    /// [`licash_nostr::wallet::plans`] finds them: never none.
    fn plans(
        &self,
        code: &str,
        amount: Option<Msat>,
    ) -> Result<(String, PaymentCode, Vec<licash_nostr::wallet::Plan>), LicashError> {
        let text = code.trim().to_owned();
        let code: PaymentCode = text.parse().map_err(LicashError::invalid)?;
        code.check(self.wallet.network())?;
        // The owner sees what a swap costs before paying: of any fee, one
        // above the usual said so. How long notes may stay locked, as usual.
        let agreed = |lacks| licash_wallet::SwapLimits {
            fee: Msat::MAX,
            ..licash_wallet::SwapLimits::usual(lacks)
        };
        let (route, announced) = (&self.route, &self.announced);
        let plans = plans_with(&self.wallet, &code, amount, route, announced, agreed);
        match self.operation(plans) {
            Ok(plans) => Ok((text, code, plans)),
            Err(e) => {
                // Lacking notes says the most: what is needed.
                self.enough(&code, amount)?;
                Err(LicashError::from_any(e, |reason| LicashError::Invalid {
                    reason,
                }))
            }
        }
    }

    /// What the wallet's coins held for a challenge's fee are held under,
    /// one for each of its contracts: the txid of no transaction
    /// ([`licash_contracts::holder::recovery::challenge_marker`]).
    fn set_aside(&self) -> Result<Vec<bitcoin::Txid>, LicashError> {
        let all = licash_contracts::holder::list(self.wallet.path()).map_err(|e| {
            LicashError::Failed {
                reason: format!("{e:#}"),
            }
        })?;
        Ok(all
            .iter()
            .map(|c| licash_contracts::holder::recovery::challenge_marker(&c.id))
            .collect())
    }

    /// What payments to others under way pay out, fees included: those to
    /// a payment code and Lightning invoices not settled. A Lightning
    /// payment that failed, its notes coming back once refunded, pays
    /// nothing; nor do moves between the wallet's hubs, nor payouts, which
    /// may be to the wallet itself.
    fn paying_out(&self) -> Result<Msat, LicashError> {
        let me = self.wallet.address();
        let sends = self.wallet.sends()?.into_iter().filter(|s| {
            let under_way = matches!(
                s.state,
                licash_wallet::State::Offered | licash_wallet::State::Signed
            );
            under_way && s.payee != me
        });
        let sent: Msat = sends.map(|s| s.amount.saturating_add(s.fee)).sum();
        let locks = self.wallet.locks()?.into_iter().filter(|l| {
            let under_way = matches!(
                l.state,
                licash_wallet::LockState::Requested | licash_wallet::LockState::Locked
            );
            under_way && l.via.is_some() && l.failure.is_none()
        });
        let locked: Msat = locks.map(|l| l.amount.saturating_add(l.fee)).sum();
        Ok(sent.saturating_add(locked))
    }

    /// The coins not spent that the claims of the wallet's payouts paid,
    /// with their values: cashed out to the wallet itself.
    fn kept_coins(&self) -> Result<Vec<(OutPoint, u64)>, LicashError> {
        let mut paid: Vec<bitcoin::Txid> = self
            .wallet
            .payouts()?
            .into_iter()
            .filter_map(|p| p.claim)
            .collect();
        // A contract's change too: it was paid from a coin kept, as a rule.
        paid.extend(self.fundings()?);
        if paid.is_empty() {
            return Ok(Vec::new());
        }
        let coins = self.wallet.silent_coins()?.into_iter();
        Ok(coins
            .filter(|c| c.spending.is_none() && paid.contains(&c.outpoint.txid))
            .map(|c| (c.outpoint, c.value))
            .collect())
    }

    /// What moves to notes hold once their payment is in a block and
    /// before their notes are received: no longer the wallet's coins, not
    /// yet its notes.
    fn confirmed_moves(&self, reserved: &[(bitcoin::Txid, u64)]) -> Result<u64, LicashError> {
        let mut receipts = None;
        let mut moving = 0;
        for deposit in self.wallet.deposits()? {
            let Some(terms) = deposit.terms.as_ref() else {
                continue;
            };
            if deposit.state != DepositState::Open {
                continue;
            }
            if let Some(lock) = &deposit.lock {
                let receipts = match &receipts {
                    Some(receipts) => receipts,
                    None => receipts.insert(self.wallet.receipts()?),
                };
                if receipts.iter().any(|r| &r.id == lock) {
                    continue;
                }
            }
            let Ok(address) = terms
                .address
                .parse::<bitcoin::Address<bitcoin::address::NetworkUnchecked>>()
            else {
                continue;
            };
            let script = address.assume_checked().script_pubkey();
            let spends = self.wallet.silent_spends_paying(&script)?;
            if seen_paid(&deposit, reserved) || spends.iter().any(|s| s.height.is_some()) {
                moving += deposit.amount;
            }
        }
        Ok(moving)
    }

    /// [`Wallet::move_chosen`] of the largest coin there is but those in
    /// `keep`.
    fn move_keeping(
        &self,
        chain: Arc<dyn ChainSource>,
        keep: &[OutPoint],
    ) -> Result<Activity, LicashError> {
        self.move_chosen(chain, None, |least| {
            // One coin, whole: coins are never joined, nor change left.
            (self.wallet.silent_coins()?.into_iter())
                .filter(|c| c.spending.is_none() && !keep.contains(&c.outpoint))
                .max_by_key(|c| c.value)
                .ok_or(LicashError::Insufficient {
                    needed_msat: onchain_msat(least),
                    available_msat: 0,
                })
        })
    }

    /// Where a move may go, at the hub `at` alone if given: through the
    /// providers announced, as the market ranks them. And the least a coin
    /// deposited by the first of them holds at the rate `chain` calls for
    /// ([`Wallet::deposit_rate`]), and that rate. None if no provider takes
    /// coins there, the chain not asked.
    fn move_ways(
        &self,
        chain: Arc<dyn ChainSource>,
        at: Option<&str>,
    ) -> Result<Option<MoveWays>, LicashError> {
        let mut providers = self.deposit_offers()?;
        if let Some(at) = at {
            providers.retain(|(hub, _)| hub == at);
        }
        let Some((_, first)) = providers.first() else {
            return Ok(None);
        };
        let rate = self.deposit_rate(chain)?;
        let least = licash_wallet::least_deposited_through(&first.offer.terms, rate);
        Ok(Some((providers, least, rate)))
    }

    /// Move the coin `choose` picks, given the least a deposit takes, whole
    /// and alone to notes, through the provider the market ranks first that
    /// takes it: the move, under way. At the hub `at` alone if given.
    fn move_chosen(
        &self,
        chain: Arc<dyn ChainSource>,
        at: Option<&str>,
        choose: impl FnOnce(u64) -> Result<SilentCoin, LicashError>,
    ) -> Result<Activity, LicashError> {
        let Some((providers, least, rate)) = self.move_ways(chain.clone(), at)? else {
            return Err(LicashError::invalid(match at {
                Some(_) => "Coins can't be moved to that hub now.",
                None => "Coins can't be moved to Licash now.",
            }));
        };
        let coin = choose(least)?;
        // Each hub's providers in the order the market ranks them for it.
        let providers = self.ranked_deposits(providers, coin.value)?;
        let mut moved = None;
        for (at, provider) in &providers {
            let asked = self
                .wallet
                .deposit_silent_through(&provider.url, at, coin.outpoint, rate);
            match self.operation(asked) {
                Ok(paying) => {
                    moved = Some(Ok(paying));
                    break;
                }
                Err(e) => {
                    tracing::info!(provider = %provider.url, %at, "not moving through it: {e:?}");
                    moved = Some(Err(e));
                }
            }
        }
        let (deposit, tx) = match moved {
            Some(Ok(paying)) => paying,
            // Why the last provider would not.
            Some(Err(e)) => return Err(e.into()),
            None => unreachable!("a provider, else move_ways returned an error"),
        };
        if let Err(e) = chain.broadcast(bitcoin::consensus::serialize(&tx)) {
            // Relay may have succeeded before the response failed. Keep
            // the signed transaction and inputs; scanning retries it.
            return Err(LicashError::Unavailable {
                reason: format!(
                    "broadcast outcome unknown; transaction {} kept for retry: {e}",
                    tx.compute_txid()
                ),
            });
        }
        tracing::info!(hash = %deposit.hash, txid = %tx.compute_txid(), "moving to notes");
        Ok(moved_activity(&deposit))
    }
}

impl Wallet {
    /// Where an invoice taken on stands, of extra code `code` if given: as
    /// kept, with why, while its hub is yet to answer, which it is asked
    /// again until it does.
    fn invoice_now(
        &self,
        followed: Result<licash_wallet::Invoice, licash_wallet::Error>,
        code: Option<u32>,
    ) -> Result<LightningInvoice, LicashError> {
        match followed {
            Ok(invoice) => Ok(lightning_invoice(&invoice, None)),
            Err(licash_wallet::Error::Pending { id, reason }) => {
                let invoices = match code {
                    Some(index) => self.wallet.code_invoices(index)?,
                    None => self.wallet.invoices()?,
                };
                let mut invoices = invoices.into_iter();
                match invoices.find(|i| i.hash == id) {
                    Some(invoice) => Ok(lightning_invoice(&invoice, Some(reason))),
                    None => Err(LicashError::Pending { reason }),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    fn delivering(&self) -> MutexGuard<'_, ()> {
        self.delivering.try_lock().unwrap_or_else(|_| {
            licash_wallet::progress::stage("Waiting for the wallet");
            let _timed = crate::log::timed("waiting for wallet delivery");
            self.delivering
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        })
    }

    /// Mail the payments due to their payees' mailboxes, again later
    /// those no relay took ([`licash_nostr::wallet::deliver`]).
    fn deliver(&self) {
        let delivered = licash_nostr::wallet::deliver(&self.wallet, || Ok(self.route.clone()));
        match self.runtime.block_on(delivered) {
            Ok(delivered) => {
                for (id, relays) in &delivered.mailed {
                    tracing::info!(%id, relays, "a payment sent to its payee's mailbox");
                }
                for (id, why) in &delivered.failed {
                    tracing::warn!(%id, %why, "a payment to send to its payee's mailbox, again later");
                }
            }
            Err(e) => tracing::warn!(e = %format!("{e:#}"), "the payments due to mailboxes"),
        }
    }

    /// Refused as more than held if the code names hubs trusted, some
    /// holding notes, none enough to pay `amount` or what it asks and the
    /// fee: what is needed and held at the one holding most. Holding none,
    /// paying it says where to pay on Bitcoin instead.
    fn enough(&self, code: &PaymentCode, amount: Option<Msat>) -> Result<(), LicashError> {
        code.check(self.wallet.network())?;
        let (Some(licash), Some(amount)) = (&code.licash, amount.or(code.amount)) else {
            return Ok(());
        };
        if code.amount.is_some_and(|asked| asked != amount)
            || self.wallet.hub_to_pay(licash, amount)?.is_some()
        {
            return Ok(());
        }
        let held = self.wallet.balance()?;
        let mut most: Option<(Msat, Msat)> = None;
        for (url, info) in self.wallet.hubs()? {
            if !licash
                .hubs
                .contains(&licash_wallet::HubId::of(&info.address))
            {
                continue;
            }
            let available = held
                .iter()
                .find(|b| b.hub == url)
                .map_or(Msat::ZERO, |b| b.available);
            let needed = amount.saturating_add(self.wallet.code_spending(&info).due(2));
            if most.is_none_or(|(_, a)| available > a) {
                most = Some((needed, available));
            }
        }
        match most {
            Some((needed, available)) if !available.is_zero() => Err(LicashError::Insufficient {
                needed_msat: needed.msat(),
                available_msat: available.msat(),
            }),
            _ => Ok(()),
        }
    }

    /// Refresh what can be: the notes their hub knows the amounts of stay
    /// as they are until the next try.
    fn refresh(&self) {
        if let Err(e) = self.runtime.block_on(self.wallet.refresh()) {
            tracing::warn!(%e, "some notes stay known to their hub for now");
        }
    }

    /// Keep `from`, the first block looked in, as the wallet's birthday if
    /// it had none: for the recovery words' restore, and the backup file.
    fn learn_birthday(&self, from: u32) -> Result<(), LicashError> {
        if self.kept().birthday != 0 || from == 0 {
            return Ok(());
        }
        self.update_kept(|kept| {
            if kept.birthday == 0 {
                kept.birthday = from;
                tracing::info!(from, "the wallet's first block kept");
            }
        })
    }

    /// The first block to look in for payments on Bitcoin: the chain's
    /// height when the wallet was made, if the app knew it. Else the first
    /// block claiming a time from a day before the wallet file was made
    /// on, a margin for block times and clocks: the app makes new seeds
    /// only, never paid before.
    fn first_block(&self, chain: &dyn ChainSource) -> Result<u32, LicashError> {
        let birthday = self.kept().birthday;
        if birthday > 0 {
            return Ok(birthday);
        }
        let since = self.wallet.created_at()? - DAY;
        let light = |e: ChainError| LicashError::failed(format!("the light client: {e}"));
        let height = chain.height().map_err(light)?;
        let (mut low, mut high) = (1, height + 1);
        while low < high {
            let mid = low + (high - low) / 2;
            if chain.time(mid).map_err(light)? < since {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        Ok(low)
    }

    fn broadcast_again(&self, chain: &dyn ChainSource) {
        let spends = match self.wallet.silent_spends() {
            Ok(spends) => spends,
            Err(e) => return tracing::warn!(%e, "the spends to broadcast again"),
        };
        for tx in spends {
            if let Err(e) = chain.broadcast(bitcoin::consensus::serialize(&tx)) {
                tracing::debug!(txid = %tx.compute_txid(), %e, "broadcasting again");
            }
        }
    }
}

fn found_hub(
    found: &licash_nostr::wallet::AnnouncedHub,
    network: licash::spend::ChainProfile,
) -> FoundHub {
    FoundHub {
        name: found.name.clone(),
        hub: hub(&found.url, &found.info, network),
        ways: found.ways.map(Into::into),
    }
}

fn hub(url: &str, info: &licash_api::Info, network: licash::spend::ChainProfile) -> Hub {
    Hub {
        url: url.to_owned(),
        fee_base_msat: info.fees.spend.base.msat(),
        fee_output_msat: info.fees.output_msat.msat(),
        silent: info.tweaks.is_some(),
        mailbox: !info.mailbox_relays(network).is_empty(),
        lock_fee: flat(info.fees.lock),
        refund_fee: flat(info.fees.refund),
        contracts: info.contracts.map(contract_terms),
        rune: info.rune.clone().map(|r| crate::RuneAsset {
            id: r.id,
            spaced_rune: r.spaced_rune,
            divisibility: r.divisibility,
            symbol: r.symbol,
            unit_subunits: r.unit_subunits,
        }),
    }
}

/// The contracts a hub offers as its info says them: of its least, all of
/// it hers, over the fewest blocks.
fn contract_terms(c: licash_api::Contracts) -> ContractTerms {
    ContractTerms {
        cap: u64::from(c.range.min_cap),
        price: c
            .range
            .price(c.range.min_cap, c.range.min_blocks, c.range.min_cap),
        blocks: c.range.min_blocks,
        mock: c.mock,
        range: Some(c.range.into()),
        funds: c.funds.map(u64::from),
        full: c.full,
        exit_blocks: c.windows.map(|w| w.exit_blocks()),
    }
}

/// A hub's flat fee on notes.
fn flat(fee: licash_api::SpendFee) -> Rate {
    Rate {
        base_msat: fee.base.msat(),
        ppm: 0,
    }
}

/// `memo` as an invoice says it: none if blank.
fn said(memo: Option<String>) -> Result<Option<String>, LicashError> {
    memo.filter(|m| !m.trim().is_empty())
        .map(|m| licash_api::memo(&m).map_err(|p| LicashError::invalid(p.message)))
        .transpose()
}

/// Why no way to pay an invoice was found.
pub(crate) const NO_PAYER: &str =
    "no swap provider pays Lightning invoices from a hub you trust now";

/// Whether `deposit` was paid in a block, as its hub saw, by a
/// transaction spending no coin of the wallet's still shown (`reserved`,
/// as moving or being opened): another's, such as a contract's F paying
/// its change in, or the wallet's own once a scan saw it.
fn seen_paid(deposit: &licash_wallet::Deposit, reserved: &[(bitcoin::Txid, u64)]) -> bool {
    let shown = |paid: &OutPoint| reserved.iter().any(|(by, _)| *by == paid.txid);
    deposit.funding.is_some_and(|(paid, _)| !shown(&paid))
}

/// What paying `code` as `plan` says costs, as quoted.
fn quoted(plan: &licash_nostr::wallet::Plan, code: &PaymentCode) -> PayQuote {
    PayQuote {
        hub: plan.hub.clone(),
        amount_msat: plan.amount.msat(),
        fee_msat: plan.fees().msat(),
        swap_from: plan.swap.as_ref().map(|s| s.from.clone()),
        swapped_msat: (plan.swap.as_ref()).map_or(0, |s| s.provider.quote.amount.msat()),
        swap_fee_msat: (plan.swap.as_ref()).map_or(0, |s| s.provider.quote.fee.msat()),
        trusted: plan.trusted,
        reference: code.reference.clone(),
        memo: code.memo.clone(),
    }
}

/// The most an amount may be for it and `fee` on it to come to `total` at
/// most: none if the fee alone is more.
fn before_fee(fee: &licash_api::Fee, total: Msat) -> Msat {
    let total = total.msat();
    let fits = |n: u64| {
        let n = Msat::from_msat(n);
        n.checked_add(fee.due(n)).is_some_and(|t| t.msat() <= total)
    };
    if !fits(0) {
        return Msat::ZERO;
    }
    // It and its fee only grow with it: the last that fits, found halving.
    let (mut low, mut high) = (0, total);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    Msat::from_msat(low)
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::Hash as _;
    use bitcoin::{OutPoint, Txid};
    use licash_api::Fee;
    use licash_wallet::{Deposit, DepositState, Msat};

    use super::{before_fee, deep, seen_paid};

    #[inline(never)]
    fn descend(depth: usize) -> usize {
        let frame = std::hint::black_box([1u8; 4096]);
        match depth {
            0 => 0,
            _ => descend(depth - 1) + usize::from(frame[depth % 4096]),
        }
    }

    #[test]
    fn a_deep_recursion_runs_where_a_small_stack_would_overflow() {
        let depth = 2000;
        let small = std::thread::Builder::new().stack_size(1 << 20);
        let reached = small
            .spawn(move || deep(|| descend(depth)))
            .unwrap()
            .join()
            .unwrap();
        assert_eq!(reached, depth);
    }

    #[test]
    fn a_deep_operation_gives_back_what_a_future_not_send_gave() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let answered = deep(|| {
            runtime.block_on(async {
                let kept = std::rc::Rc::new(7);
                tokio::task::yield_now().await;
                *kept
            })
        });
        assert_eq!(answered, 7);
    }

    #[test]
    fn a_deep_operation_that_panics_panics_the_caller() {
        let caught = std::panic::catch_unwind(|| deep(|| -> u8 { panic!("deep") }));
        let payload = caught.unwrap_err();
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"deep"));
    }

    #[test]
    fn ways_become_records_that_read_as_the_wallets_json() {
        let way = licash_wallet::Way {
            providers: 2,
            most: Some(Msat::sats(500)),
            fee: None,
        };
        let ways = licash_wallet::HubWays {
            amount: Msat::sats(100),
            into: way,
            out: licash_wallet::Way::default(),
            into_by: licash_wallet::Rails {
                licash: way,
                ..Default::default()
            },
            out_by: licash_wallet::Rails::default(),
        };
        let record: crate::HubWays = ways.into();
        assert_eq!(record.amount_msat, 100_000);
        assert_eq!(record.into.most_msat, Some(500_000));
        assert_eq!(record.into_by.licash.providers, 2);
        let json = serde_json::to_value(record).unwrap();
        assert_eq!(json, serde_json::to_value(ways).unwrap());
        assert_eq!(
            serde_json::from_value::<crate::HubWays>(json).unwrap(),
            record
        );
    }

    /// What the app goes by to gray a hub: open unless the hub says it
    /// is full or lends nothing of a contract, as hubs before any said
    /// either read. Under range-only terms its holder funds what the hub
    /// does not lend, so a loan short of the least cap is still room.
    #[test]
    fn a_hub_has_room_for_a_contract_unless_it_says_otherwise() {
        use crate::{contract_room, ContractRange, ContractTerms, HubRoom};
        let terms = ContractTerms {
            cap: 131_071,
            price: 23_000,
            blocks: 1_000,
            mock: false,
            range: None,
            funds: None,
            full: false,
            exit_blocks: None,
        };
        assert_eq!(contract_room(terms), HubRoom::Open);
        let full = ContractTerms {
            full: true,
            ..terms
        };
        assert_eq!(contract_room(full), HubRoom::Full);
        let funds = |funds| ContractTerms {
            funds: Some(funds),
            ..terms
        };
        assert_eq!(contract_room(funds(0)), HubRoom::Unfunded);
        // Less than rounds her part up to a cap is lending nothing.
        assert_eq!(contract_room(funds(511)), HubRoom::Unfunded);
        assert_eq!(contract_room(funds(512)), HubRoom::Open);
        assert_eq!(contract_room(funds(131_071)), HubRoom::Open);
        // More than fits a hub's 32 bits is still room, not none.
        assert_eq!(contract_room(funds(u64::MAX)), HubRoom::Open);
        // Lending less than the smallest contract it opens: she funds the
        // rest.
        let ranged = ContractTerms {
            range: Some(ContractRange {
                min_cap: 262_143,
                max_cap: 1_048_575,
                min_blocks: 432,
                max_blocks: 52_560,
                per_coin: 2,
                reserve: 20_000,
                fee: 3_000,
                ppm_year: 10_000,
                ppm_year_funded: 0,
                year_blocks: 52_560,
            }),
            ..funds(131_071)
        };
        assert_eq!(contract_room(ranged), HubRoom::Open);
    }

    /// How long a recovery without a hub takes is what its info says, its
    /// windows summed; unknown of a hub that says none, as before any
    /// chose them.
    #[test]
    fn a_hubs_recovery_lasts_as_long_as_its_windows_say() {
        let sent = r#"{"mock":false,"range":{"min_cap":131071,"max_cap":134217727,"min_blocks":432,"max_blocks":26280,"per_coin":4294967295,"reserve":20000,"fee":3000,"ppm_year":10000,"ppm_year_funded":0}}"#;
        let before: licash_api::Contracts = serde_json::from_str(sent).unwrap();
        assert_eq!(super::contract_terms(before).exit_blocks, None);
        let chosen = licash_api::Contracts {
            windows: Some(licash_api::ContractWindows {
                response: 432,
                contest: 144,
                assert: 432,
                challenge: 288,
                answer: 1_008,
            }),
            ..before
        };
        assert_eq!(super::contract_terms(chosen).exit_blocks, Some(2_304));
    }

    #[test]
    fn a_deposit_another_paid_moves_once_no_coin_shows_its_payment() {
        let f = Txid::from_byte_array([7; 32]);
        let mut deposit = Deposit {
            hash: "00".into(),
            hub: "http://hub.test".into(),
            amount: 976_000,
            terms: None,
            funding: None,
            lock: None,
            state: DepositState::Open,
            created_at: 0,
            provider: None,
        };
        // Its payment unseen: nothing moves yet.
        assert!(!seen_paid(&deposit, &[]));
        deposit.funding = Some((OutPoint::new(f, 1), 100));
        // Paid by F, the coin F spends gone: moving.
        assert!(seen_paid(&deposit, &[]));
        let other = Txid::from_byte_array([8; 32]);
        assert!(seen_paid(&deposit, &[(other, 5_000)]));
        // Its coin still shown as being opened: counted there, not twice.
        assert!(!seen_paid(&deposit, &[(f, 1_000_000)]));
    }

    #[test]
    fn an_amount_and_its_fee_come_to_the_total_or_a_msat_short() {
        let m = Msat::from_msat;
        let base = Fee {
            base: Msat::sats(3),
            ppm: 0,
        };
        assert_eq!(before_fee(&base, Msat::sats(503)), Msat::sats(500));
        assert_eq!(before_fee(&base, m(500_500)), m(497_500), "to the msat");
        assert_eq!(before_fee(&base, Msat::sats(3)), Msat::ZERO);
        assert_eq!(before_fee(&base, Msat::sats(2)), Msat::ZERO);
        let rate = Fee {
            base: Msat::ZERO,
            ppm: 10,
        };
        assert_eq!(before_fee(&rate, m(100_001)), m(100_000));
        // No amount and its fee, rounded up, come to 100,002: a msat short.
        assert_eq!(before_fee(&rate, m(100_002)), m(100_000));
        assert_eq!(before_fee(&rate, m(100_003)), m(100_001));
        let half = Fee {
            base: m(1),
            ppm: 1_000_000,
        };
        assert_eq!(before_fee(&half, m(11)), m(5));
        assert_eq!(before_fee(&Fee::default(), Msat::MAX), Msat::MAX);
        let both = Fee {
            base: m(1_000),
            ppm: 2_500,
        };
        for total in [0, 999, 1_000, 1_001, 50_000, 1_000_000, 21_000_000_000] {
            let total = m(total);
            let n = before_fee(&both, total);
            let came = n + both.due(n);
            assert!(came <= total || n.is_zero(), "{total}: {n}");
            assert!(
                n.is_zero() || (total - came).msat() <= 1,
                "{total}: {n} came to {came}"
            );
            assert!(
                m(n.msat() + 1) + both.due(m(n.msat() + 1)) > total,
                "{total}: {n}"
            );
        }
    }
}
