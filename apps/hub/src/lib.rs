//! The hub service: a [`Hub`] behind the v1 HTTP API of [`licash_api`],
//! and the [`Services`] it runs beside it.

pub mod admission;
pub mod announce;
pub mod backups;
pub mod dashboard;
pub mod inbox;
pub mod minting;
pub mod notify;
pub mod payouts;
pub mod tweaks;
pub mod watch;

/// Fixtures of the hub's database for unit tests.
#[cfg(test)]
pub(crate) mod testing {
    /// The hub's database in `dir`: made once, of the hub's kind, holding no
    /// component yet, for a module's tables to be made in.
    pub(crate) fn hub_file(dir: &std::path::Path) -> std::path::PathBuf {
        let file = dir.join("hub.sqlite");
        if !file.exists() {
            drop(licash_store::create(&file, licash_store::Kind::Hub).unwrap());
        }
        file
    }
}

use std::sync::Arc;

pub use admission::PER_SOURCE;
use axum::{
    extract::{
        rejection::{JsonRejection, QueryRejection},
        DefaultBodyLimit, Path, Query, State,
    },
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use backups::Backups;
use inbox::Inbox;
use licash::spend::TimedTerms;
use licash_api::{
    Code, Decided, Evidenced, Info, Inquire, Issued, Lock, LockState, Locked, Offer, Offered,
    Problem, Refund, RefundReleased, Released, Settle, TweaksQuery,
};
use licash_hub::{Error, Hub, Settled};
pub use licash_serve::{AdmissionSource, Ingress};
use tower_http::trace::TraceLayer;
use tweaks::Tweaks;

/// The largest request body: a lock of the most inputs and outputs the
/// protocol allows (`licash::spend::MAX_INPUTS` notes, `MAX_OUTPUTS` on each
/// of its two branches), with its witness, about 1.6 MB in hex, fits within
/// it. What the hub retires notes for is bounded apart, by what a dispute
/// can cite (`licash_hub::MAX_EVIDENCE_BYTES`).
pub const BODY_LIMIT: usize = 4 << 20;

/// `ok`, or 503 once the hub halted: never shed.
pub const HEALTH: &str = licash_serve::HEALTH;

/// The most requests it serves at once, their bodies arrived: those past
/// it are answered unavailable at once, rather than queued for the threads
/// verifying proofs and waiting on fsyncs without bound. Bodies still
/// arriving, slow over Tor, hold none of these places
/// ([`licash_serve::shed`]): [`licash_serve::ARRIVING_PER_SERVED`] times as
/// many may arrive at once.
pub const MAX_SERVING: usize = 256;

/// Blocks below the newest indexed from which tweaks are answered as
/// never changing: no reorganization reaches so deep.
pub const IMMUTABLE_DEPTH: u32 = 144;

/// The most tweak answers ([`licash_api::TWEAKS`]) held at once, from
/// their reading until sent: each is up to [`licash_api::MAX_TWEAK_BLOCKS`]
/// blocks of tweaks, megabytes of JSON on a busy chain, for anyone to ask.
/// Those past it are answered unavailable at once; a cache in front of the
/// hub serves settled ranges without asking it.
pub const TWEAK_ANSWERS: usize = 4;

/// How long a tweak answer holds its place unsent, for a client slow to
/// read it.
const TWEAK_SEND: std::time::Duration = std::time::Duration::from_secs(120);

/// Holders' claims in `openings` answered from `hub`'s ledger: decided
/// against the spends and locks it holds, and the notes of each published
/// claim retired, spent by nobody else, since she may be paid for them on
/// Bitcoin. The notes she funds a contract with are issued there too. The
/// ledger takes no more outputs of a branch than the contracts' graphs read
/// ([`Hub::max_outputs`]).
pub fn answer_from(openings: &licash_contracts::hub::Openings, hub: Arc<Hub>) {
    let reads = openings.read_limit();
    hub.read_with(Arc::new(move || {
        let read = reads();
        licash_hub::Reads {
            outputs: read.outputs,
            tx_lock_bytes: read.tx_lock_bytes,
            point_locks: read.point_locks,
        }
    }));
    let issuer = hub.clone();
    openings.issue_with(Arc::new(move |issue, new| {
        issue_funded(&issuer, issue, new)
    }));
    let ledger = hub.clone();
    openings.evidence_with(Arc::new(move |claim, published_at| {
        let timed =
            claim.parts().sources.iter().any(|s| {
                s.terms().is_some() || s.tx_terms().is_some() || s.point_terms().is_some()
            });
        let top = ledger.scanned()?.map(|(top, _)| top);
        scanned_for(timed, top, published_at)?;
        let found = ledger.found(claim)?;
        Ok(licash_contracts::hub::Found {
            evidence: found.evidence,
            unread: found.unread,
        })
    }));
    let payee = hub.clone();
    openings.pay_setups_with(Arc::new(move |release, sat| {
        pay_setup(&payee, release, sat)
    }));
    let ledger = hub.clone();
    openings.claims_with(Arc::new(move |contract, named, paid| {
        hub.retire_claimed(contract, named.held(), named.locks())?;
        Ok(hub.record_payout(contract, licash_hub::Payout::Claim, paid)?)
    }));
    let reader = ledger.clone();
    openings.folds_with(Arc::new(licash_contracts::hub::FoldLedger {
        claimable: Box::new(move |contract, notes| Ok(reader.fold_claimable(contract, notes)?)),
        retire: Box::new(move |contract, publication, paid| {
            ledger.claim_for_fold(contract, publication)?;
            Ok(ledger.record_payout(contract, licash_hub::Payout::Fold, paid)?)
        }),
    }));
}

/// The spend `release`, released on `hub`'s ledger if it pays the hub `sat`
/// beyond its fee for the spend itself: its proposal's id. Refused, nothing
/// released, if it pays less, or is not a spend the hub offered.
pub fn pay_setup(
    hub: &Hub,
    release: &licash_api::Release,
    sat: u64,
) -> Result<[u8; 32], licash_contracts::hub::Refused> {
    let (signed, witness) = priced(hub, release, licash::Msat::sats(sat))?;
    release_paid(hub, &signed, &witness)
}

fn refused(status: StatusCode, reason: String) -> licash_contracts::hub::Refused {
    licash_contracts::hub::Refused { status, reason }
}

/// The spend `release` decodes to, if it pays the hub `price` beyond its
/// fee for the spend itself. Nothing is released: refused if it pays less,
/// or is not a spend the hub knows the keyset of.
fn priced(
    hub: &Hub,
    release: &licash_api::Release,
    price: licash::Msat,
) -> Result<
    (
        licash::authorization::SignedProposal,
        licash::spend::SpendWitness,
    ),
    licash_contracts::hub::Refused,
> {
    let (signed, witness) = (release.decode(|id| hub.keyset(id)))
        .map_err(|p| refused(StatusCode::BAD_REQUEST, p.to_string()))?;
    let beyond = hub.paid_beyond_fee(signed.proposal()).map_err(|e| {
        tracing::error!("a payment's price: {e:#}");
        refused(
            StatusCode::SERVICE_UNAVAILABLE,
            "the hub cannot serve now".into(),
        )
    })?;
    if beyond < price {
        return Err(refused(
            StatusCode::PAYMENT_REQUIRED,
            format!("the spend pays the hub {beyond} beyond its fee, {price} is asked"),
        ));
    }
    Ok((signed, witness))
}

/// The spend `signed` released on `hub`'s ledger, as the same spend
/// released already: its proposal's id.
fn release_paid(
    hub: &Hub,
    signed: &licash::authorization::SignedProposal,
    witness: &licash::spend::SpendWitness,
) -> Result<[u8; 32], licash_contracts::hub::Refused> {
    match hub.release(signed, witness) {
        Ok(_) => Ok(*signed.proposal().id().as_bytes()),
        Err(e @ (Error::Refused(_) | Error::Invalid(_))) => {
            Err(refused(StatusCode::BAD_REQUEST, e.to_string()))
        }
        Err(e) => {
            tracing::error!("a payment's release: {e:#}");
            Err(refused(
                StatusCode::SERVICE_UNAVAILABLE,
                "the hub cannot serve now".into(),
            ))
        }
    }
}

/// Her funded notes `issue` on `hub`'s ledger, by its own lock under the
/// hash of her issue's preimage, settled at once: the lock's id. Of a lock
/// under that hash already, that one, settled; else none unless `new`.
/// The lock expires as late as the hub admits, though it never waits. Each
/// output's proof is verified at the context of the hash ([`Hub::lock_own`]),
/// so a proof of another context, or one that does not open the commitment
/// at the amount the contract's terms name, is declined and nothing issued.
/// A contract's notes issue once: an ask under another preimage after
/// they did is declined too, as the ledger refuses an output it issued
/// already ([`licash_hub::Refusal::Reissued`]), so no record of contracts
/// is kept here.
pub fn issue_funded(
    hub: &Hub,
    issue: &licash_contracts::hub::FundedIssue,
    new: bool,
) -> anyhow::Result<Option<[u8; 32]>> {
    let hash = licash::spend::lock_hash(&issue.preimage);
    let lock = match hub.own_lock_of(&hash)? {
        Some(lock) => lock,
        None if !new => return Ok(None),
        None => {
            let terms = settled_terms(hub, hash)?;
            let locked = hub.lock_own(&issue.keyset, issue.ephemeral, issue.outputs.clone(), terms);
            match locked {
                Ok(lock) => lock,
                Err(
                    e @ (Error::Invalid(_)
                    | Error::Refused(
                        licash_hub::Refusal::Exists | licash_hub::Refusal::Reissued,
                    )),
                ) => return Err(licash_contracts::hub::Declined(e.to_string()).into()),
                Err(e) => return Err(e.into()),
            }
        }
    };
    let id = lock.proposal.id();
    hub.settle(&id, &issue.preimage)?;
    Ok(Some(*id.as_bytes()))
}

/// The terms of an own lock of `hub` under `hash` it settles at once: on
/// its newest checkpoint, expiring as late as it admits, though it never
/// waits.
pub(crate) fn settled_terms(hub: &Hub, hash: [u8; 32]) -> anyhow::Result<TimedTerms> {
    let (top, _) = hub
        .scanned()?
        .ok_or_else(|| anyhow::anyhow!("the hub follows no chain yet"))?;
    let checkpoint = hub
        .checkpoint()
        .ok_or_else(|| anyhow::anyhow!("the hub has no lock checkpoint yet"))?;
    let t = hub.info().policy.timing;
    let expiry = t
        .window
        .checked_sub(t.min_depth.saturating_add(t.reaction))
        .filter(|left| *left > 0)
        .and_then(|left| top.checked_add(left))
        .ok_or_else(|| anyhow::anyhow!("the hub's window admits no lock"))?;
    Ok(TimedTerms::new(
        checkpoint.profile(),
        checkpoint.commitment(),
        expiry,
        t.min_depth,
        hash,
    )?)
}

/// New contracts in `openings` opened on `hub`'s lock checkpoints: on a
/// block buried as one, kept as its newest if newer. Every lock named
/// after a contract opens is then judged on the chain its statement
/// reads.
pub fn open_on_lock_checkpoints(openings: &licash_contracts::hub::Openings, hub: Arc<Hub>) {
    let bury = hub.info().policy.timing.bury;
    let scan = hub.clone();
    openings.checkpoints_with(licash_contracts::hub::LockCheckpoints {
        height: Box::new(move |tip| {
            let (top, _) = scan
                .scanned()?
                .ok_or_else(|| anyhow::anyhow!("the hub follows no chain yet"))?;
            lock_checkpoint_height(top, tip, bury)
        }),
        keep: Box::new(move |checkpoint| {
            if hub
                .checkpoint()
                .is_some_and(|newest| newest.height() >= checkpoint.height())
            {
                return Ok(());
            }
            Ok(hub.add_checkpoint(checkpoint)?)
        }),
    });
}

/// Whether a ledger scanned to `top`, if it follows a chain, may give its
/// evidence against a claim published at `published_at`, which cites a
/// lock if `timed`. Its evidence is pinned once given, and an activation
/// up to that block gives a preimage that voids her refund: a claim of a
/// lock waits for the scan. One of none needs no chain, nor does a
/// ledger following none, which admitted no lock.
fn scanned_for(timed: bool, top: Option<u32>, published_at: u32) -> anyhow::Result<()> {
    if let (true, Some(top)) = (timed, top) {
        anyhow::ensure!(
            top >= published_at,
            "the ledger has scanned to {top}, not yet the claim's block {published_at}"
        );
    }
    Ok(())
}

/// The height of the newest lock checkpoint of a ledger scanned to `top`,
/// the chain's tip at `tip`: buried `bury` deep in its scan. None while
/// its scan lags the tip by more than `bury` blocks: a contract opened on
/// it would be shortened by as many, or refused by her wallet.
fn lock_checkpoint_height(top: u32, tip: u32, bury: u32) -> anyhow::Result<u32> {
    anyhow::ensure!(
        tip.saturating_sub(top) <= bury,
        "the hub's scan of the chain is at {top}, the tip at {tip}: it opens no contract until it catches up"
    );
    Ok((top.min(tip) + 1).saturating_sub(bury))
}

/// What a hub serves beside its ledger, each if it runs it.
#[derive(Clone, Default)]
pub struct Services {
    pub tweaks: Option<Arc<Tweaks>>,
    /// The payments it keeps for their payees, as their payers ask.
    pub inbox: Option<Arc<Inbox>>,
    /// The backup objects it keeps for wallets, as they pay for them.
    pub backups: Option<Arc<Backups>>,
    /// The Nostr relays of its wallets' mailboxes, named in its info.
    pub relays: Vec<String>,
    /// The recovery contracts it opens, funded by its node's wallet.
    pub contracts: Option<Arc<licash_contracts::hub::Openings>>,
    /// The URLs wallets reach it at, named in its info: those it
    /// announces, and its onion service's once that runs.
    pub urls: Arc<std::sync::RwLock<Vec<String>>>,
    /// The proxies in front of it whose clients it admits by.
    pub ingress: Arc<Ingress>,
    /// The revision it was built of, told in its info's
    /// [`licash_api::Software`] if its operator asks it to: else none, as
    /// a revision tells anyone which hubs a flaw found in it is in.
    pub revision: Option<String>,
}

/// What a hub responding only serves ([`HEALTH`]): nothing a wallet asks
/// of it, as its ledger takes no client's spend, so that a copy of the hub
/// that does not lead forks no ledger of the one that does.
pub fn responding(hub: Arc<Hub>) -> Router {
    Router::new().route(HEALTH, get(health)).with_state(hub)
}

/// The API of `hub`, with the paths of its `services`, readable by wallets
/// in a web page of any origin ([`licash_serve::for_browsers`]).
pub fn router(hub: Arc<Hub>, services: Services) -> Router {
    let Services {
        tweaks,
        inbox,
        backups,
        contracts,
        ingress,
        ..
    } = services.clone();
    let info_of = Router::new()
        .route(licash_api::INFO, get(info))
        .with_state((hub.clone(), services));
    let release_of = Router::new()
        .route(licash_api::RELEASE, post(release))
        .with_state((hub.clone(), inbox.clone()));
    let hub_of_backups = hub.clone();
    let mut api = Router::new()
        .route(licash_api::OFFER, post(offer))
        .route(licash_api::INQUIRE, post(inquire))
        .route(licash_api::LOCK, post(lock))
        .route(licash_api::LOCK_STATE, get(lock_state))
        .route(licash_api::SETTLE, post(settle))
        .route(licash_api::REFUND, post(refund))
        .route(licash_api::LOCK_DECIDE, post(decide))
        .route(licash_api::REFUND_RELEASED, post(refund_released))
        .route(HEALTH, get(health))
        .with_state(hub)
        .merge(info_of)
        .merge(release_of);
    if let Some(inbox) = inbox {
        api = api.merge(
            Router::new()
                .route(licash_api::inbox::INBOX, get(inbox_feed))
                .route(licash_api::inbox::TAKE, post(inbox_take))
                .route(licash_api::inbox::ACK, post(inbox_ack))
                .route(licash_api::inbox::ACKS, post(inbox_acks))
                .with_state(inbox),
        );
    }
    if let Some(backups) = backups {
        api = api.merge(
            Router::new()
                .route(
                    licash_api::backups::BACKUP,
                    get(backup_read).post(backup_write),
                )
                .with_state((hub_of_backups, backups)),
        );
    }
    if let Some(index) = tweaks {
        let answering = Arc::new(tokio::sync::Semaphore::new(TWEAK_ANSWERS));
        api = api.merge(
            Router::new()
                .route(licash_api::TWEAKS, get(chain_tweaks))
                .with_state(index)
                .layer(axum::middleware::from_fn_with_state(answering, few_answers)),
        );
    }
    let api = api.layer(DefaultBodyLimit::max(BODY_LIMIT));
    let mut api = licash_serve::shed(api, MAX_SERVING, BODY_LIMIT, "the hub is too busy now");
    if let Some(openings) = contracts {
        // Its own body limit, budgets and times: an opening's messages are
        // large, and arrive slowly over Tor.
        let contracts =
            licash_contracts::hub::router(openings).layer(axum::middleware::from_fn_with_state(
                Arc::new(admission::InFlight::default()),
                admission::contracts_per_source,
            ));
        api = api.merge(contracts);
    }
    // Each request's source, resolved once, before any handler admits by it;
    // read by wallets in a web page too.
    licash_serve::for_browsers(licash_serve::resolving(api, ingress))
        .layer(TraceLayer::new_for_http())
}

/// A [`Problem`] answered with its status.
#[derive(Debug)]
pub struct Failure(pub Problem);

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        let status =
            StatusCode::from_u16(self.0.code.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(self.0)).into_response()
    }
}

impl From<Problem> for Failure {
    fn from(problem: Problem) -> Self {
        Self(problem)
    }
}

impl From<JsonRejection> for Failure {
    fn from(rejection: JsonRejection) -> Self {
        Self(Problem::invalid(rejection.body_text()))
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::Refused(refusal) => refusal.code(),
            Error::Invalid(_) => Code::Invalid,
            _ => {
                tracing::error!(error = %e, "request failed");
                return Self(Problem::new(Code::Unavailable, "the hub cannot serve now"));
            }
        };
        tracing::debug!(error = %e, "request refused");
        Self(Problem::new(code, e.to_string()))
    }
}

type Answer<T> = Result<Json<T>, Failure>;

/// Run `op` off the async workers: it verifies curve proofs and waits on
/// the ledger's fsync. Told as a diagnostic: how long it waited for a
/// thread and how long it ran, the rest of its request's latency the time
/// its body took to arrive and its answer to be written.
async fn blocking<T: Send + 'static>(
    hub: Arc<Hub>,
    op: impl FnOnce(&Hub) -> Result<T, Failure> + Send + 'static,
) -> Answer<T> {
    let asked = std::time::Instant::now();
    let (answer, queued, ran) = tokio::task::spawn_blocking(move || {
        let started = std::time::Instant::now();
        (op(&hub), started - asked, started.elapsed())
    })
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "request task failed");
        Failure(Problem::new(Code::Unavailable, "the hub cannot serve now"))
    })?;
    tracing::debug!(
        queued_us = queued.as_micros() as u64,
        ran_us = ran.as_micros() as u64,
        "ran off the async workers"
    );
    answer.map(Json)
}

async fn health(State(hub): State<Arc<Hub>>) -> Result<&'static str, Failure> {
    if hub.halted() {
        return Err(Failure(Problem::new(Code::Unavailable, "the hub halted")));
    }
    Ok("ok")
}

async fn info(State((hub, services)): State<(Arc<Hub>, Services)>) -> Answer<Info> {
    let tweaks = services.tweaks.clone();
    let Json(mut info) = blocking(hub, move |hub| {
        let mut info = hub.advertise()?;
        info.tweaks = match tweaks.map(|tweaks| tweaks.first()) {
            Some(Ok(first)) => first,
            Some(Err(e)) => {
                tracing::error!("reading the tweak index: {e:#}");
                None
            }
            None => None,
        };
        Ok(info)
    })
    .await?;
    if let Some(inbox) = &services.inbox {
        info.features.push(licash_api::inbox::FEATURE_NOTE.into());
        info.keeping = Some(inbox.terms());
    }
    info.backups = services.backups.as_ref().map(|backups| backups.terms());
    info.features
        .push(licash_api::FEATURE_REFUND_RELEASED.into());
    if (services.contracts.as_ref()).is_some_and(|openings| openings.disputes_on_request()) {
        info.features
            .push(licash_api::FEATURE_FORCED_DISPUTES.into());
    }
    info.rune = services
        .contracts
        .as_ref()
        .and_then(|openings| openings.rune_asset());
    info.contracts = services.contracts.map(|openings| openings.advertise());
    info.relays = services.relays;
    info.software = Some(licash_api::Software {
        name: "licash-hub".into(),
        version: env!("CARGO_PKG_VERSION_MAJOR").into(),
        revision: services.revision,
    });
    info.urls = (services.urls.read()).map_or_else(|e| e.into_inner().clone(), |urls| urls.clone());
    Ok(Json(info))
}

async fn offer(
    State(hub): State<Arc<Hub>>,
    body: Result<Json<Offer>, JsonRejection>,
) -> Answer<Offered> {
    let Json(body) = body?;
    blocking(hub, move |hub| {
        let (proposal, notes) = body.decode(|id| hub.keyset(id))?;
        let holds = body.holds()?;
        let grant = hub.offer_held(&proposal, &notes, holds.as_deref())?;
        Ok(Offered::new(&grant)?)
    })
    .await
}

/// Released, then kept for its payee if asked, the hub keeps payments and
/// the spend pays it what its inbox asks ([`Inbox::admits`]): the unlock
/// answered even if the inbox fails or does not admit it, the payment then
/// not kept.
async fn release(
    State((hub, inbox)): State<(Arc<Hub>, Option<Arc<Inbox>>)>,
    body: Result<Json<licash_api::inbox::Release>, JsonRejection>,
) -> Answer<licash_api::inbox::Released> {
    let Json(body) = body?;
    blocking(hub, move |hub| {
        let (signed, notes) = body.release.decode(|id| hub.keyset(id))?;
        let keep = match (&inbox, &body.keep) {
            (Some(inbox), Some(keep)) => {
                keep.decode()?;
                Some((inbox, keep))
            }
            _ => None,
        };
        let unlock = hub.release(&signed, &notes)?;
        let kept = keep.is_some_and(|(inbox, keep)| {
            let proposal = signed.proposal();
            let paid = hub.fee_paid(proposal);
            let paid = paid.inspect_err(|e| tracing::error!("a payment's fee: {e:#}"));
            if !paid.is_ok_and(|paid| inbox.admits(paid)) {
                return false;
            }
            let receipt = licash_api::inbox::Receipt {
                keyset: body.release.keyset.clone(),
                signed: body.release.signed.clone(),
                unlock: licash_api::Hex(unlock.to_vec()),
                note: keep.note.clone(),
            };
            let kept = inbox.keep(&proposal.id(), &proposal.ephemeral().0, keep, &receipt);
            kept.inspect_err(|e| tracing::error!("keeping a payment: {e:#}"))
                .is_ok()
        });
        Ok(licash_api::inbox::Released {
            released: Released::new(&unlock),
            kept,
        })
    })
    .await
}

async fn inquire(
    State(hub): State<Arc<Hub>>,
    body: Result<Json<Inquire>, JsonRejection>,
) -> Answer<Evidenced> {
    let Json(body) = body?;
    blocking(hub, move |hub| {
        let (keyset, at, notes) = body.decode()?;
        Ok(Evidenced::new(&hub.inquire(&keyset, at, &notes)?))
    })
    .await
}

async fn lock(
    State(hub): State<Arc<Hub>>,
    body: Result<Json<Lock>, JsonRejection>,
) -> Answer<Locked> {
    let Json(body) = body?;
    blocking(hub, move |hub| {
        let (signed, notes) = body.decode(|id| hub.keyset(id))?;
        Ok(Locked::new(&match body.transaction() {
            Some(transaction) => hub.lock_tx(&signed, &notes, transaction)?,
            None => hub.lock(&signed, &notes)?,
        }))
    })
    .await
}

async fn lock_state(State(hub): State<Arc<Hub>>, Path(id): Path<String>) -> Answer<LockState> {
    blocking(hub, move |hub| {
        let id = licash_api::lock_id(&id)?;
        if let Some(lock) = hub.tx_locked(&id)? {
            let branch = |settled: Settled| match settled {
                Settled::Pay => licash_api::Settled::Pay,
                Settled::Refund => licash_api::Settled::Refund,
            };
            let state = LockState::new(
                &lock.proposal,
                &lock.certificate,
                lock.settled.map(branch),
                None,
            )
            .with_signatures(&hub.lock_signatures(&id)?)
            .of_transaction(lock.decision.map(branch));
            return Ok(match hub.checkpoint_named(lock.terms.checkpoint())? {
                Some(checkpoint) => state.with_checkpoint(&checkpoint),
                None => state,
            });
        }
        let lock = hub.locked(&id)?;
        let signatures = hub.lock_signatures(&id)?;
        let settled = lock.settled.map(|branch| match branch {
            Settled::Pay => licash_api::Settled::Pay,
            Settled::Refund => licash_api::Settled::Refund,
        });
        let checkpoint = hub.checkpoint_named(lock.checkpoint())?;
        let mut state = LockState::new(&lock.proposal, &lock.certificate, settled, lock.preimage)
            .with_signatures(&signatures);
        if lock.lock_terms().point().is_some() {
            state = state.of_point();
        }
        Ok(match checkpoint {
            Some(checkpoint) => state.with_checkpoint(&checkpoint),
            None => state,
        })
    })
    .await
}

async fn settle(
    State(hub): State<Arc<Hub>>,
    body: Result<Json<Settle>, JsonRejection>,
) -> Answer<Issued> {
    let Json(body) = body?;
    blocking(hub, move |hub| {
        let (id, preimage) = body.decode()?;
        Ok(Issued::new(&hub.settle(&id, &preimage)?))
    })
    .await
}

async fn refund(
    State(hub): State<Arc<Hub>>,
    body: Result<Json<Refund>, JsonRejection>,
) -> Answer<Issued> {
    let Json(body) = body?;
    blocking(hub, move |hub| {
        Ok(Issued::new(&hub.refund(&body.decode()?)?))
    })
    .await
}

async fn decide(State(hub): State<Arc<Hub>>, Path(id): Path<String>) -> Answer<Decided> {
    blocking(hub, move |hub| {
        let decision = hub.decide(&licash_api::lock_id(&id)?)?;
        Ok(Decided {
            branch: match decision.branch {
                Settled::Pay => licash_api::Settled::Pay,
                Settled::Refund => licash_api::Settled::Refund,
            },
            issuances: Issued::new(&decision.issued).issuances,
        })
    })
    .await
}

async fn refund_released(
    State(hub): State<Arc<Hub>>,
    body: Result<Json<RefundReleased>, JsonRejection>,
) -> Answer<Issued> {
    let Json(body) = body?;
    blocking(hub, move |hub| {
        let (id, releases) = body.decode()?;
        Ok(Issued::new(&hub.refund_released(&id, &releases)?))
    })
    .await
}

/// The tweaks of the blocks asked for, answered as never changing once
/// [`IMMUTABLE_DEPTH`] below the newest indexed, so that a cache in front
/// of the hub serves the same ranges to every wallet.
async fn chain_tweaks(
    State(tweaks): State<Arc<Tweaks>>,
    query: Result<Query<TweaksQuery>, QueryRejection>,
) -> Result<Response, Failure> {
    let Query(TweaksQuery { from, count }) = query.map_err(|e| Problem::invalid(e.body_text()))?;
    if !(1..=licash_api::MAX_TWEAK_BLOCKS).contains(&count) {
        return Err(Problem::invalid(format!(
            "count: 1 to {} blocks",
            licash_api::MAX_TWEAK_BLOCKS
        ))
        .into());
    }
    let unavailable = |e: anyhow::Error| {
        tracing::error!("reading the tweak index: {e:#}");
        Failure(Problem::new(Code::Unavailable, "the hub cannot serve now"))
    };
    let read = tokio::task::spawn_blocking(move || {
        let first = tweaks.first()?;
        let top = tweaks.top()?.map(|(height, _)| height);
        anyhow::Ok((first, top, tweaks.blocks(from, count)?))
    });
    let (first, top, blocks) = read
        .await
        .map_err(|e| unavailable(e.into()))?
        .map_err(unavailable)?;
    match first {
        None => {
            return Err(Problem::new(Code::Unavailable, "no tweaks indexed yet").into());
        }
        Some(first) if from < first => {
            return Err(
                Problem::invalid(format!("tweaks are served from block {first} on")).into(),
            );
        }
        Some(_) => {}
    }
    let last = from.saturating_add(count - 1);
    let settled = top.is_some_and(|top| last.saturating_add(IMMUTABLE_DEPTH) <= top);
    let cache = match settled && blocks.len() == count as usize {
        true => "public, max-age=31536000, immutable",
        false => "no-cache",
    };
    Ok(([(header::CACHE_CONTROL, cache)], Json(blocks)).into_response())
}

/// A request answered only while `answering` has a place free (else
/// unavailable at once), held from its reading until its answer is sent,
/// or [`TWEAK_SEND`] passed: what is held in memory is bounded however
/// slowly clients read.
async fn few_answers(
    State(answering): State<Arc<tokio::sync::Semaphore>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Ok(permit) = answering.try_acquire_owned() else {
        let busy = Problem::new(Code::Unavailable, "too many tweak requests now: later");
        return Failure(busy).into_response();
    };
    let response = next.run(request).await;
    held_until_sent(response, permit, tokio::time::Instant::now() + TWEAK_SEND)
}

/// `response`, `permit` held until it is sent (its body dropped) or until
/// `until`, whichever is first.
fn held_until_sent(
    response: Response,
    permit: tokio::sync::OwnedSemaphorePermit,
    until: tokio::time::Instant,
) -> Response {
    use futures_util::StreamExt as _;
    use std::sync::{Mutex, PoisonError};
    /// The permit, given back once its answer is dropped or its time is up.
    struct Held {
        permit: Arc<Mutex<Option<tokio::sync::OwnedSemaphorePermit>>>,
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
    let permit = Arc::new(Mutex::new(Some(permit)));
    let (sent, dropped) = tokio::sync::oneshot::channel::<()>();
    let timed = permit.clone();
    tokio::spawn(async move {
        let _ = tokio::time::timeout_at(until, dropped).await;
        timed.lock().unwrap_or_else(PoisonError::into_inner).take();
    });
    let held = Held {
        permit,
        _sent: sent,
    };
    response.map(|body| {
        axum::body::Body::from_stream(body.into_data_stream().map(move |chunk| {
            let _held = &held;
            chunk
        }))
    })
}

/// Run `op` on the inbox, off the async workers: it waits on its fsync.
async fn inboxed<T: Send + 'static>(
    inbox: Arc<Inbox>,
    op: impl FnOnce(&Inbox) -> Result<T, Failure> + Send + 'static,
) -> Answer<T> {
    let unavailable = || Failure(Problem::new(Code::Unavailable, "the hub cannot serve now"));
    tokio::task::spawn_blocking(move || op(&inbox))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "inbox task failed");
            unavailable()
        })?
        .map(Json)
}

fn inbox_failed(e: anyhow::Error) -> Failure {
    tracing::error!("the inbox: {e:#}");
    Failure(Problem::new(Code::Unavailable, "the hub cannot serve now"))
}

async fn inbox_feed(
    State(inbox): State<Arc<Inbox>>,
    query: Result<Query<licash_api::inbox::Query>, QueryRejection>,
) -> Answer<licash_api::inbox::Feed> {
    let Query(query) = query.map_err(|e| Problem::invalid(e.body_text()))?;
    inboxed(inbox, move |inbox| {
        inbox.feed(query.after).map_err(inbox_failed)
    })
    .await
}

async fn inbox_take(
    State(inbox): State<Arc<Inbox>>,
    body: Result<Json<licash_api::inbox::Take>, JsonRejection>,
) -> Answer<licash_api::inbox::Taken> {
    let Json(body) = body?;
    let keys = body.payments.iter().map(|p| &p.key);
    let keys = licash_api::inbox::arrays::<32>(keys, "key")?;
    let asked: Vec<(u64, [u8; 32])> = body.payments.iter().map(|p| p.seq).zip(keys).collect();
    inboxed(inbox, move |inbox| {
        let payments = inbox.take(&asked).map_err(inbox_failed)?;
        Ok(licash_api::inbox::Taken { payments })
    })
    .await
}

async fn inbox_ack(
    State(inbox): State<Arc<Inbox>>,
    body: Result<Json<licash_api::inbox::Acknowledge>, JsonRejection>,
) -> Answer<licash_api::inbox::Acknowledged> {
    let Json(body) = body?;
    let keys = licash_api::inbox::arrays::<32>(body.acks.iter().map(|a| &a.key), "key")?;
    let acks = licash_api::inbox::arrays::<32>(body.acks.iter().map(|a| &a.ack), "ack")?;
    let told: Vec<_> = keys.into_iter().zip(acks).collect();
    inboxed(inbox, move |inbox| {
        let acked = inbox.acknowledge(&told).map_err(inbox_failed)?;
        Ok(licash_api::inbox::Acknowledged { acked })
    })
    .await
}

async fn inbox_acks(
    State(inbox): State<Arc<Inbox>>,
    body: Result<Json<licash_api::inbox::AskAcks>, JsonRejection>,
) -> Answer<licash_api::inbox::Acks> {
    let Json(body) = body?;
    let keys = licash_api::inbox::arrays::<32>(body.keys.iter(), "key")?;
    inboxed(inbox, move |inbox| {
        let acks = inbox.acks(&keys).map_err(inbox_failed)?;
        let acks = acks
            .into_iter()
            .map(|ack| ack.map(|ack| licash_api::Hex(ack.to_vec())))
            .collect();
        Ok(licash_api::inbox::Acks { acks })
    })
    .await
}

/// A refusal of a payment, answered as the [`Problem`] its status says.
fn payment_refused(refused: licash_contracts::hub::Refused) -> Failure {
    let code = match refused.status {
        StatusCode::BAD_REQUEST => Code::Invalid,
        StatusCode::PAYMENT_REQUIRED => Code::Unpaid,
        _ => Code::Unavailable,
    };
    Failure(Problem::new(code, refused.reason))
}

/// Run `op` on the backups off the async workers: it waits on fsyncs.
async fn backed_up<T: Send + 'static>(
    backups: Arc<Backups>,
    op: impl FnOnce(&Backups) -> Result<T, Failure> + Send + 'static,
) -> Answer<T> {
    tokio::task::spawn_blocking(move || op(&backups))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "backups task failed");
            Failure(Problem::new(Code::Unavailable, "the hub cannot serve now"))
        })?
        .map(Json)
}

fn backups_failed(e: anyhow::Error) -> Failure {
    tracing::error!("the backups: {e:#}");
    Failure(Problem::new(Code::Unavailable, "the hub cannot serve now"))
}

async fn backup_read(
    State((_, backups)): State<(Arc<Hub>, Arc<Backups>)>,
    Path(id): Path<String>,
) -> Answer<licash_api::backups::Stored> {
    let id = licash_api::backups::id(&id)?;
    backed_up(backups, move |backups| {
        match backups.get(&id).map_err(backups_failed)? {
            Some((object, kept_until)) => Ok(licash_api::backups::Stored {
                object: licash_api::Hex(object),
                kept_until,
            }),
            None => Err(Problem::new(Code::UnknownObject, "no such object").into()),
        }
    })
    .await
}

/// An object written under `id`, kept if the spend paying for it pays the
/// price beyond its fee: that spend is released only once the object is
/// certain to be kept ([`Backups::put`]), and never recorded against it.
async fn backup_write(
    State((hub, backups)): State<(Arc<Hub>, Arc<Backups>)>,
    Path(id): Path<String>,
    body: Result<Json<licash_api::backups::Put>, JsonRejection>,
) -> Answer<licash_api::backups::Kept> {
    use crate::backups::Put;
    let Json(body) = body?;
    let id = licash_api::backups::id(&id)?;
    body.object()?;
    backed_up(backups, move |backups| {
        let licash_api::backups::Payment::Spend(release) = &body.payment;
        let (signed, witness) =
            priced(&hub, release, backups.terms().price).map_err(payment_refused)?;
        let proposal = *signed.proposal().id().as_bytes();
        let pay = || release_paid(&hub, &signed, &witness).map(|_| ());
        match backups
            .put(&id, &proposal, &body.object.0, pay)
            .map_err(backups_failed)?
        {
            Put::Kept(kept_until) => Ok(licash_api::backups::Kept { kept_until }),
            Put::Unpaid(refused) => Err(payment_refused(refused)),
            Put::Taken => Err(Problem::new(
                Code::Taken,
                "the id holds another object, or the spend paid for another",
            )
            .into()),
            Put::Full => {
                Err(Problem::new(Code::Full, "the hub keeps all the objects it will").into())
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tweak answers are held from their reading until sent: those past
    /// [`TWEAK_ANSWERS`] unsent are refused at once, and one sent, or
    /// unsent past its time, gives its place back.
    #[tokio::test(start_paused = true)]
    async fn tweak_answers_are_few_at_once_until_sent() {
        use tower::ServiceExt;
        let answering = Arc::new(tokio::sync::Semaphore::new(TWEAK_ANSWERS));
        let app = Router::new().route("/", get(|| async { "tweaks" })).layer(
            axum::middleware::from_fn_with_state(answering.clone(), few_answers),
        );
        let ask = || {
            let request = axum::http::Request::get("/").body(axum::body::Body::empty());
            app.clone().oneshot(request.unwrap())
        };
        let mut unsent = Vec::new();
        for _ in 0..TWEAK_ANSWERS {
            let answer = ask().await.unwrap();
            assert_eq!(answer.status(), StatusCode::OK);
            unsent.push(answer);
        }
        let refused = ask().await.unwrap();
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        drop(unsent.pop());
        assert_eq!(answering.available_permits(), 1);
        assert_eq!(ask().await.unwrap().status(), StatusCode::OK);
        tokio::time::sleep(TWEAK_SEND + std::time::Duration::from_secs(1)).await;
        assert_eq!(answering.available_permits(), TWEAK_ANSWERS);
    }

    #[test]
    fn a_claim_of_a_lock_waits_for_the_scan_of_its_block() {
        assert!(scanned_for(true, Some(99), 100).is_err());
        assert!(scanned_for(true, Some(100), 100).is_ok());
        // Of no lock, or following no chain: at once.
        assert!(scanned_for(false, Some(10), 100).is_ok());
        assert!(scanned_for(true, None, 100).is_ok());
    }

    #[test]
    fn contracts_open_buried_in_a_scan_that_keeps_up_with_the_tip() {
        assert_eq!(lock_checkpoint_height(100, 100, 6).unwrap(), 95);
        assert_eq!(lock_checkpoint_height(100, 106, 6).unwrap(), 95);
        // A tip behind the scan (a node of another view): from the tip.
        assert_eq!(lock_checkpoint_height(100, 98, 6).unwrap(), 93);
        assert!(lock_checkpoint_height(100, 107, 6).is_err());
        assert_eq!(lock_checkpoint_height(3, 3, 6).unwrap(), 0);
    }
}
