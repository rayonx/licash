//! Closing a contract early with its hub, cooperatively, and being paid
//! her claim in the same transaction: its fold, the contract output spent
//! on its key path by both, paying her what her notes at the hub come to,
//! up to its cap, and her reserve back, to her wallet, and the rest to the
//! hub, the fee from the hub's share ([`crate::FOLD_CLAIM`]).
//!
//! Her claim is the one a forced close would file, of settled notes, and
//! it is pinned as her recovery ([`Stage::Folding`](super::recovery::Stage))
//! before anything leaves her: her notes are taken from her balance and
//! the claim's filing kept, but no hold authorization is sent to the hub
//! until she signs. First she asks whether the hub would retire the notes
//! (her nonce, the amount, the notes' identifiers); its offer taken, her
//! close is made past giving up and the fold's txid is kept, then her
//! partial signature and the filing leave together. From then on the hub
//! may sign and broadcast the fold whatever it answers, so the contract
//! counts as closed for good. A fold that did not happen is asked again
//! ([`close`] once more, a fresh nonce, the same claim), or the contract
//! forced closed on that claim, which her recovery does by itself where the
//! hub is silent past the block a forced close is planned for: any fold she
//! signed may confirm still, and pays the same.
//!
//! A contract holding no notes of hers has none to claim: its fold pays her
//! reserve back, as it always did.

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use bitcoin::consensus::deserialize;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1};
use bitcoin::{Amount, Transaction, Txid};
use licash_contract::keys::HolderKeys;
use licash_contract::opening::{Context, Holder};
use licash_wallet::{Transport, Wallet};
use lichen_btc::musig::PubNonce;

use super::driver::{failed, Refusal};
use super::recovery::{self, Stage};
use super::store::{RequestGuard, Store};
use super::{activation, Chain, Fate};
use crate::{FoldAsk, FoldOffer, FOLD, FOLD_CLAIM, FOLD_SIGN};

/// Close contract `id` early with its hub, in `wallet_file`, its fold paying her
/// notes there (up to its cap) as well as her reserve: its fold's txid,
/// broadcast by the hub and by her. Asked again of one closed already,
/// another fold paying her the same. Refused once forced closed, before F
/// is buried, while the notes she funded it with are not received, from
/// its close on, when the default pays her reserve, and near the end of its
/// protection, when only a forced close leaves time to file her claim
/// should the hub not fold; and where locks owed to her depend on it, which
/// a forced close claims.
///
/// Notes the hub refuses to retire, as spent or claimed elsewhere, are asked
/// about at its ledger: what it proves of them she drops and her claim is
/// made again without them, and with the change those spends paid her; what
/// it only says, she keeps, and the close stops for her to force the
/// contract closed on the claim of them all.
pub async fn close<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &std::path::Path,
    id: &[u8; 32],
) -> Result<Txid> {
    for _ in 0..RETRIES {
        let e = match close_once(wallet, chain, wallet_file, id).await {
            Ok(txid) => return Ok(txid),
            Err(e) => e,
        };
        let Some(refused) = e.downcast_ref::<NotesRefused>() else {
            return Err(e);
        };
        // Her notes are back in her balance: a claim signed past here
        // could not be made again, the hub holding her authorizations.
        let found = wallet.check_notes(&refused.notes).await?;
        ensure!(
            !(found.dropped + found.recovered).is_zero(),
            "{}: it shows no proof that her notes are spent. Her claim of them all is a forced close's: force the contract closed",
            refused.reason
        );
        tracing::info!(
            id = %crate::hex_id(id), dropped = %found.dropped, recovered = %found.recovered,
            "notes the hub proved spent dropped: her close asked again"
        );
    }
    bail!("the hub kept refusing notes of hers: force the contract closed")
}

/// Why a close of a contract holding notes of hers is refused near the end
/// of its protection, when only a forced close leaves time to file her
/// claim (none is left once it ended). The apps match this sentence to say
/// it in their words.
const TOO_NEAR_THE_END: &str = "too near the end of this contract to close it with the hub";

/// Most times a close is made again, her claim made anew each time.
const RETRIES: usize = 4;

/// The hub refused notes of a fresh claim ([`crate::NOTES_REFUSED`]): which
/// it names, her claim not signed and her notes back in her balance.
#[derive(Debug)]
struct NotesRefused {
    reason: String,
    notes: Vec<[u8; 64]>,
}

impl std::fmt::Display for NotesRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for NotesRefused {}

/// `error` of the hub's answer to `claim`'s ask, as [`NotesRefused`] where
/// it refused the notes of a claim made afresh.
fn notes_refused(error: anyhow::Error, claim: &recovery::FoldClaim) -> anyhow::Error {
    let refused = claim.fresh
        && error
            .downcast_ref::<Refusal>()
            .is_some_and(|r| r.0.contains(crate::NOTES_REFUSED));
    if !refused {
        return error;
    }
    anyhow::Error::new(NotesRefused {
        reason: format!("{error:#}"),
        notes: claim.notes.clone(),
    })
}

async fn close_once<T: Transport, C: Chain>(
    wallet: &Wallet<T>,
    chain: &C,
    wallet_file: &std::path::Path,
    id: &[u8; 32],
) -> Result<Txid> {
    let store = Store::existing(wallet_file)?.context("no contracts")?;
    let contract = store
        .list()?
        .into_iter()
        .find(|c| &c.id == id)
        .context("no such contract")?;
    ensure!(
        store.request_guard(id)? != Some(RequestGuard::Restored),
        recovery::RESTORED_CLOSE
    );
    let resuming = match store.recovery(id)? {
        Some(row) => {
            ensure!(
                row.stage == Stage::Folding.as_str(),
                "forced closed already: its recovery goes on"
            );
            // One signed before, asked again; else one that never signed,
            // which [`recovery::fold_claim`] gives back and starts anew.
            row.irrevocable
        }
        None => false,
    };
    let tip = chain.height().await.map_err(|e| anyhow!(e))?;
    ensure!(
        tip < contract.close_height,
        "past its close: the hub's default pays her reserve"
    );
    if !resuming {
        let stake = activation::at_stake(wallet, &store, wallet_file, tip)?;
        ensure!(
            stake.get(id).copied().unwrap_or(0) == 0,
            "locks owed to her depend on this contract, which only a forced close claims: force it closed"
        );
    }
    let (state, since) = store.state(id)?;
    let secrets = wallet.contract_secrets();
    let context = Context {
        tip,
        trust: crate::trust(wallet.network())?,
    };
    let holder = Holder::load(&state, &secrets.seed, &context)?;
    // As the chain says now, not as last seen: buried since, say.
    let mut fate = contract.fate;
    if fate != Some(Fate::Live) {
        if let Some((now, block)) = super::chain::fate(&holder, chain, since).await? {
            store.settle_fate(id, now, block)?;
            fate = Some(now);
        }
    }
    ensure!(
        fate == Some(Fate::Live),
        "its F is not buried in the chain yet"
    );
    // Her funded notes, while owed, are hers only through the contract:
    // a fold would give them up.
    if contract.funded > 0 && !contract.funded_received {
        let base = holder.base().context("its terms are not signed")?;
        let owed = super::funded::unreceived(
            wallet,
            &store,
            id,
            &base.parts().keyset,
            holder.funded_notes(),
        )?;
        ensure!(
            owed.is_empty(),
            "the notes she funded it with are not received yet: closed early, they would be lost"
        );
        store.funded_received(id)?;
    }

    // Time to file her claim should the hub take it and not fold.
    let near_end = !resuming
        && tip.saturating_add(1)
            >= recovery::fold_by(&secrets.seed, wallet.network(), wallet_file, id, tip)?;

    // Her claim: her notes there, taken now or by a close before. None if
    // she holds none: the fold then pays her reserve back, and no more (from
    // the slim graph on she has none, and the fold pays her nothing).
    let mut claim = recovery::fold_claim(wallet, chain, wallet_file, id).await?;
    if claim.as_ref().is_some_and(|c| c.fresh) {
        // Her notes back before she is told why not: nothing is spent.
        let why = if near_end {
            Some(TOO_NEAR_THE_END)
        } else if contract.folded.is_some() {
            // A fold signed before, of no claim, may still confirm: it pays
            // none, and would end her contract with her notes retired.
            Some("an earlier fold of this contract, which pays no claim, may still confirm: wait for it, or force the contract closed")
        } else {
            None
        };
        if let Some(why) = why {
            recovery::give_up(wallet, wallet_file, id)?;
            anyhow::bail!(why);
        }
    }

    let fresh = claim.as_ref().is_some_and(|c| c.fresh);
    // A claim too small for an output of hers, in a contract with no reserve
    // of hers to join it, cannot be paid on Bitcoin: the fold goes without
    // it, and her notes, given back, stay hers at the hub as they were.
    if let Some(c) = claim.as_ref().filter(|_| fresh) {
        let o = holder.signed()?;
        let sats = Amount::from_sat(u64::from(c.amount) * o.base.parts().graph.unit_sats);
        if let Some(dust) = unpayable(&o.babe, sats) {
            tracing::warn!(
                id = %crate::hex_id(id), claimed = %sats, %dust,
                "her claim is below the dust limit, which no fold pays on Bitcoin: \
                 folded without it, her notes stay hers as notes at the hub"
            );
            recovery::give_up(wallet, wallet_file, id)?;
            claim = None;
        }
    }
    let fresh = claim.as_ref().is_some_and(|c| c.fresh);
    let before_the_offer = || -> Result<_> {
        let o = holder.signed()?;
        let key = HolderKeys::derive(&secrets.seed, &o.base.parts().nonce)
            .party
            .payment;
        let paid = claim.as_ref().map_or(Amount::ZERO, |c| {
            Amount::from_sat(u64::from(c.amount) * o.base.parts().graph.unit_sats)
        });
        // Her nonce, of the key both sign with: neither the fee nor the claim
        // changes it.
        let (sec, mine) = crate::fold(&o.babe, &o.funding, paid, Amount::ZERO)?.nonce(&key, id)?;
        Ok((o, key, paid, sec, mine))
    };
    let (o, key, paid, sec, mine) = match before_the_offer() {
        Ok(ready) => ready,
        Err(e) => {
            if fresh {
                let _ = recovery::give_up(wallet, wallet_file, id);
            }
            return Err(e);
        }
    };
    let hub = contract.hub.trim_end_matches('/');
    let url = |route: &str| format!("{hub}{}", route.replace("{id}", &crate::hex_id(id)));

    // Nothing irrevocable happens before the hub has offered.
    // Signed with the same key, so the hub offers the fold to her alone.
    let signed = |route: &str, mut body: Vec<u8>| {
        let digest = crate::fold_ask_digest(id, route, &body);
        let signature =
            Secp256k1::signing_only().sign_schnorr_no_aux_rand(&Message::from_digest(digest), &key);
        body.extend(signature.as_ref());
        body
    };
    let prepared = async {
        let offer = match &claim {
            None => post(wallet, hub, &url(FOLD), signed(FOLD, mine.0.to_vec())).await?,
            Some(c) => {
                let ask = FoldAsk {
                    nonce: mine.0,
                    amount: c.amount,
                    notes: c.notes.clone(),
                };
                post(
                    wallet,
                    hub,
                    &url(FOLD_CLAIM),
                    signed(FOLD_CLAIM, ask.encode()),
                )
                .await
                .map_err(|e| notes_refused(e, c))?
            }
        };
        let offer = FoldOffer::decode(&offer).context("the hub's fold offer")?;
        // Her output is her claim and her reserve (none from the slim graph
        // on), to her wallet, whatever the fee: the hub pays it from its own. At 1 sat/vB at least, for
        // a node to relay it.
        let fold = crate::fold(&o.babe, &o.funding, paid, Amount::from_sat(offer.fee))?;
        ensure!(
            offer.fee >= crate::signed_vsize(&fold),
            "the hub's fee for the fold, {} sat, is under 1 sat/vB",
            offer.fee
        );
        let nonces = [mine, PubNonce::from_slice(&offer.nonce)?];
        let partial = fold.sign(&key, sec, &nonces)?;
        Ok::<_, anyhow::Error>((offer, fold, partial))
    }
    .await;
    let (offer, fold, partial) = match prepared {
        Ok(prepared) => prepared,
        Err(e) => {
            // Not signed: nothing of hers is spent, and her notes come back.
            if claim.as_ref().is_some_and(|c| c.fresh) {
                let _ = recovery::give_up(wallet, wallet_file, id);
            }
            return Err(e);
        }
    };
    let txid = fold.tx.compute_txid();
    match &claim {
        Some(_) => recovery::fold_signing(&store, id, &txid)?,
        None => store.fold(id, &txid)?,
    }
    // Whatever the hub answers, it may have signed: the fold stands.
    let mut body = partial.to_vec();
    if let Some(c) = &claim {
        body.extend(c.filing.to_bytes(licash::recovery::Format::of(&o.base)));
    }
    let answer = post(wallet, hub, &url(FOLD_SIGN), body).await;
    let answer = answer.context("the fold may be signed: it counts as closed, ask again")?;
    let signed: Transaction = deserialize(&answer).context("the hub's fold")?;
    ensure!(
        signed.compute_txid() == txid,
        "the hub answered another transaction"
    );
    let signature = signed.input[0].witness.nth(0).context("an unsigned fold")?;
    let signature = schnorr::Signature::from_slice(signature).context("the fold's signature")?;
    Secp256k1::verification_only()
        .verify_schnorr(
            &signature,
            &Message::from_digest(fold.sighash()?),
            &fold.key.output_key(),
        )
        .context("the fold's signature")?;
    if claim.is_some() {
        if let Err(e) = recovery::fold_signed(&store, id, &signed) {
            tracing::warn!(%txid, "the signed fold not kept: {e:#}");
        }
    }
    if let Err(e) = chain.broadcast(&signed).await {
        tracing::warn!(%txid, "broadcasting the fold: {e}");
    }
    tracing::info!(
        id = %crate::hex_id(id), %txid, fee = offer.fee,
        claimed = claim.as_ref().map(|c| c.amount),
        "contract folded"
    );
    Ok(txid)
}

/// The dust limit, if a fold of a contract (its `babe`) paying `claim` could not carry
/// it: with her reserve (none from the slim graph on) it is more than
/// nothing and below dust, which Lichen's fold refuses ("for Alice is dust").
/// Before the slim graph her reserve is above dust, so none is.
fn unpayable(babe: &licash_contract::graph::HubProves, claim: Amount) -> Option<Amount> {
    if babe.rune().is_some() {
        // Runes folds always pay Alice via a 330-sat carrier output + Runestone,
        // so any positive unit count (>= 1) is payable.
        return None;
    }
    let core = babe.core();
    let hers = claim + core.terms.reserve_alice;
    (hers > Amount::ZERO && hers < core.params.dust).then_some(core.params.dust)
}

/// POST `body` to `url` at `hub`: its answer.
pub(super) async fn post<T: Transport>(
    wallet: &Wallet<T>,
    hub: &str,
    url: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>> {
    let response = wallet.transport().request(url, Some(body)).await;
    let response = response.map_err(|e| anyhow!("{hub}: {e}"))?;
    match response.status {
        200 => Ok(response.body),
        status => Err(failed(hub, status, &response.body)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use licash_contract::opening::{Context, Hub, Trust};

    fn contract(saved: &crate::testing::Opened) -> licash_contract::opening::HubOpening {
        let ctx = Context {
            tip: 0,
            trust: Trust::mock(),
        };
        Hub::load(&saved.hub, &ctx).unwrap().signed().unwrap()
    }

    /// With no reserve of hers (the slim graph), a claim of less than dust
    /// cannot be an output of the fold, which Lichen refuses: it is the one
    /// the holder folds without. Dust itself, and nothing, are folded as asked.
    #[test]
    fn a_claim_below_dust_is_unpayable_without_a_reserve_and_dust_itself_is_not() {
        let o = contract(crate::testing::opened_slim());
        let dust = o.babe.core().params.dust;
        assert_eq!(o.babe.core().terms.reserve_alice, Amount::ZERO);
        assert_eq!(dust, Amount::from_sat(330));
        assert_eq!(unpayable(&o.babe, Amount::ZERO), None);
        assert_eq!(unpayable(&o.babe, Amount::from_sat(1)), Some(dust));
        assert_eq!(unpayable(&o.babe, dust - Amount::from_sat(1)), Some(dust));
        assert_eq!(unpayable(&o.babe, dust), None);
        // What it decides is what the fold itself refuses.
        let fold = |b| crate::fold(&o.babe, &o.funding, b, Amount::ZERO);
        assert!(fold(dust - Amount::from_sat(1)).is_err());
        let at = fold(dust).unwrap();
        assert_eq!(at.tx.output.len(), 2);
        assert_eq!(at.tx.output[0].value, dust);
    }

    /// Before the slim graph her reserve is hers in the fold whatever her
    /// claim, above dust: none is unpayable, as it was.
    #[test]
    fn no_claim_is_unpayable_with_a_reserve_of_hers() {
        let o = contract(crate::testing::opened());
        assert!(o.babe.core().terms.reserve_alice >= o.babe.core().params.dust);
        for sats in [0, 1, 329, 330, 100_000] {
            assert_eq!(unpayable(&o.babe, Amount::from_sat(sats)), None, "{sats}");
            assert!(crate::fold(&o.babe, &o.funding, Amount::from_sat(sats), Amount::ZERO).is_ok());
        }
    }
}
