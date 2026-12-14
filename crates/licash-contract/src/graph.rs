//! The graph both parties build: Lichen's BABE graph (`lichen_babe::graph`)
//! behind Licash's front, the exit where only the hub proves, of Base's
//! terms and parties, the holder's one-time keys and the hub's prover
//! keys, and the kept instances' hashlocks:
//!
//! ```text
//! request (the holder: b, E; her claim published by spending its slot;
//!  │         her purse, of her reserve, for her fees)
//!  ├─ request_timeout (after w_H)          → the holder: b
//!  └─ respond (the hub: b′; its disclose slot)
//!      ├─ respond_timeout (after w_X)      → the holder: b′, the rest the hub's
//!      └─ contest (the holder: she does not accept b′)
//!          ├─ contest_timeout (after w_A)  → the holder: b
//!          └─ assert (the hub: π1, Lamport or Winternitz)
//!              ├─ success (after Δ2)       → the holder: b′, the rest the hub's
//!              └─ challenge_assert (the holder)
//!                  ├─ wrongly_challenged_k → as success (the proof was valid)
//!                  └─ failure (after Δ1)   → the holder: b
//! ```
//!
//! A response she leaves alone pays what it says, and nobody proves
//! anything: she contests only a response her own check of the hub's
//! evidence does not bear out, and the hub then proves it or pays her `b`.
//!
//! Paying `b`, the hub forfeits its reserve, but on `request_timeout` of
//! graphs from id [`RETURNING`] on, where the hub only kept silent, it
//! gets its reserve back less her request's fees (her purse); paying `b′`,
//! each party keeps its own. Each value is read from the chain, signed under a one-time key
//! in a link's witness: `b` under the holder's in `request`'s, `b′` under
//! the hub's in `respond`'s, so the statement reads `b′` from Bitcoin as it
//! reads the claim (`licash_statement`).
//!
//! The contract output (F's output [`FUNDING_VOUT`]) depends only on
//! Base and the one-time keys for `b` and `E`, not on the hub's prover
//! keys or the hashlocks: F can be funded before the instances are in.
//!
//! The statement is fixed by Base alone ([`journal`], [`kind`]): the
//! holder garbles for it as soon as she has Base.

use anyhow::{bail, ensure, Context, Result};
use ark_bn254::Bn254;
use ark_groth16::Proof;
use licash::base::{Base, GraphTerms, Parts, Party};
use licash_statement::{script_digit, JOURNAL_LEN, SLOT_VOUT};
use lichen_babe::graph::{link_leaf, verify_drop, Front, FrontLink, Graph, Payout, Pi1, Tail};
use lichen_babe::reveal::{
    complete, read_wots, reveal_args, reveal_args_wots, wots_digits, LamportPub, Preimage,
};
use lichen_babe::setup::{Hash, Secret, DIGITS, VALUES};
use lichen_babe::statement::Kind;
use lichen_btc::adaptor::AdaptorSig;
use lichen_btc::bitcoin::key::Keypair;
use lichen_btc::bitcoin::opcodes::all::OP_CHECKSIG;
use lichen_btc::bitcoin::script::Builder;
use lichen_btc::bitcoin::secp256k1::{Message, XOnlyPublicKey};
use lichen_btc::bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use lichen_btc::script::BuilderExt;
use lichen_btc::sighash::sign_tapscript_acp;
use lichen_btc::taptree::{Leaf, TapTree};
use lichen_btc::tx::{build_spend, Timelock};
use lichen_btc::witness::tapscript_witness;
use lichen_contract::payout::Word;
use licash::rune::{Artifact, Edict, RuneTerms, Runestone};
use lichen_contract::{
    anchor_tree, payout_bit_tree, payout_less_signed, wots_shape, ContractParams, Core,
    PartyPubKeys, Presign, Role, Terms, POST_CSV,
};
use lichen_wots::{WotsParams, WotsPublic, WotsSig};
use std::sync::Arc;

pub use lichen_babe::graph::link_args;

/// F's output the graph spends, as the statement reads it.
pub const FUNDING_VOUT: u32 = 0;

/// A standard, non-dust P2TR publication slot.
pub const SLOT: Amount = Amount::from_sat(330);

/// What `success` pays: `b′`, read from the hub's signature in `respond`.
const REDUCED: Payout = Payout::Other("reduced");

/// What `request_timeout` pays from graph id [`RETURNING`] on: `b`, read
/// from the holder's signature in `request`, all her reserve (her purse
/// refunded of the hub's), and the hub's reserve back to the hub less what
/// the links took, her purse among it.
const RETURNED: Payout = Payout::Other("returned");

/// The first graph id whose `request_timeout` returns the hub its reserve
/// ([`RETURNED`]): a hub that never responds pays `b` and the fees of her
/// request, but forfeits no more of its reserve to a holder who may have
/// asked only to tie it up. Graphs of
/// earlier ids (contracts opened before) pay her both reserves, as they
/// were signed.
pub const RETURNING: u32 = 8;

/// The purse of a graph with these reserves ([`Spec::purse`]): her reserve
/// less the dust limit, half of the hub's at most; none if it would be dust.
pub fn purse(reserve_alice: Amount, reserve_hub: Amount, dust: Amount) -> Option<Amount> {
    let purse = (reserve_alice.checked_sub(dust)?).min(reserve_hub / 2);
    (purse >= dust).then_some(purse)
}

/// Where `request` pays the holder her purse ([`Spec::purse`]), after its
/// slot.
pub const PURSE_VOUT: u32 = SLOT_VOUT + 1;

/// The holder's one-time keys: for `b`, which her payout's bits read,
/// and for `E`, her claim's digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HolderPub {
    pub b_key: WotsPublic,
    pub e_key: WotsPublic,
}

/// The hub's keys as the prover: its one-time key for `b′`, its key for π1
/// and its adaptor keys for her challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubPub {
    pub b_key: WotsPublic,
    pub pi1: HubPi1,
    pub adaptor: Vec<[XOnlyPublicKey; VALUES]>,
}

/// The hub's public key for π1: a Winternitz key in a graph from
/// [`licash::recovery::SLIM_FROM`], a Lamport key before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HubPi1 {
    Lamport(LamportPub),
    Wots(WotsPublic),
}

/// What the hub signed π1 with ([`crate::keys::Pi1Key::sign`]): a preimage
/// a digit, or a Winternitz signature in its witness items (consumption
/// order).
pub enum Pi1Signed {
    Lamport(Vec<Preimage>),
    Wots(Vec<Vec<u8>>),
}

fn wots_of(key: &WotsPublic, bytes: u32, what: &str) -> Result<()> {
    let params = WotsParams::for_bytes(bytes);
    ensure!(
        key.params == params && key.digits.len() == params.total_digits() as usize,
        "{what} of other parameters"
    );
    Ok(())
}

impl HolderPub {
    pub fn check(&self) -> Result<()> {
        wots_of(&self.b_key, 4, "a key for b")?;
        wots_of(&self.e_key, 32, "a key for E")
    }

    /// Her request's keys as the hub's statement checks her request
    /// against them; a v4 Base binds their digest.
    pub fn request_keys(&self) -> Result<licash_hp::RequestKeys> {
        self.check()?;
        licash_hp::RequestKeys::new(self.b_key.digits.clone(), self.e_key.digits.clone())
            .context("her request's keys")
    }
}

impl HubPub {
    /// Whether the keys are well formed, and the key for π1 the kind a
    /// graph of id `graph` verifies ([`licash::recovery::pi1_wots`]).
    pub fn check(&self, graph: u32) -> Result<()> {
        wots_of(&self.b_key, 4, "a key for b′")?;
        ensure!(
            self.adaptor.len() == DIGITS,
            "an adaptor key set per digit of π1"
        );
        match (&self.pi1, licash::recovery::pi1_wots(graph)) {
            (HubPi1::Lamport(key), false) => {
                ensure!(key.0.len() == DIGITS, "a Lamport key set per digit of π1")
            }
            (HubPi1::Wots(key), true) => {
                wots_of(key, lichen_babe::reveal::WOTS_BYTES, "a key for π1")?
            }
            (HubPi1::Lamport(_), true) => {
                bail!("a Lamport key for π1 in a graph of id {graph}, which asks a Winternitz one")
            }
            (HubPi1::Wots(_), false) => {
                bail!("a Winternitz key for π1 in a graph of id {graph}, which asks a Lamport one")
            }
        }
        Ok(())
    }
}

/// What the instances are garbled for: a genuine SP1 proof by Base's
/// program (the hub's statement's), under SP1's public Groth16 setup or
/// her own key (`own`, the one Base names), or, under mock trust, anyone's.
/// A Base naming another setup (RISC Zero's, of an earlier release, or
/// another SP1 release's) is refused: this build's key would not verify its
/// proofs.
pub fn kind(base: &Base, mock: bool, own: Option<&Arc<lichen_babe::sp1::Key>>) -> Result<Kind> {
    if mock {
        ensure!(own.is_none(), "a key of her own under mock trust");
        return Ok(Kind::Mock);
    }
    let r = &base.parts().recipe;
    match own {
        None => {
            ensure!(
                r.setup == lichen_babe::sp1::setup_digest(),
                "the contract's proofs verify under a Groth16 setup this build does not have"
            );
            Ok(Kind::Sp1(r.program))
        }
        Some(key) => {
            ensure!(
                r.setup == key.digest(),
                "the contract's proofs verify under another Groth16 setup than her key's"
            );
            Ok(Kind::Sp1Own(r.program, key.clone()))
        }
    }
}

/// The statement's journal, fixed by Base.
pub fn journal(base: &Base) -> [u8; JOURNAL_LEN] {
    licash_hp::contract(base).journal()
}

pub fn party(keys: &PartyPubKeys) -> Party {
    Party {
        funding: keys.funding.serialize(),
        payment: keys.payment.serialize(),
        delayed: keys.delayed.serialize(),
        payout_script: keys.payout_spk.to_bytes(),
    }
}

pub fn party_pub(p: &Party) -> Result<PartyPubKeys> {
    Ok(PartyPubKeys {
        funding: XOnlyPublicKey::from_slice(&p.funding)?,
        payment: XOnlyPublicKey::from_slice(&p.payment)?,
        delayed: XOnlyPublicKey::from_slice(&p.delayed)?,
        payout_spk: ScriptBuf::from_bytes(p.payout_script.clone()),
    })
}

/// Base's graph terms as Lichen's payout reads them: its rest that of the
/// cap past the binary outputs ([`Parts::rest`]).
pub fn terms(p: &Parts) -> Result<Terms> {
    let g = &p.graph;
    // For Runes contracts, `V_max` lives in the Runes ledger while the contract
    // UTXO locks only BTC reserves (for link floors and 330-sat bit carriers).
    let unit = match p.rune {
        Some(_) => Amount::ZERO,
        None => Amount::from_sat(g.unit_sats),
    };
    Ok(Terms {
        id: g.id,
        unit,
        bits: g.bits.into(),
        low_bits: g.low_bits.into(),
        deposit: g.deposit_units,
        t_close: g.close_height,
        reserve_alice: Amount::from_sat(g.reserve_alice),
        reserve_hub: Amount::from_sat(g.reserve_hub),
        rest: p.rest()?,
        no_equiv: licash::recovery::no_equiv(g.id),
    })
}

/// `request`'s `b`, as the payout of `base` counts the word she signed
/// (the statement's [`licash_hp::payout`],
/// [`count`](lichen_contract::payout::Payout::count)), and `E`.
pub fn requested(base: &Base, request: &Transaction) -> Result<(u32, [u8; 32])> {
    let (word, e) = HubProves::requested_word(request)?;
    Ok((counted(base, word)?, e))
}

/// `respond`'s `b′`, as the payout of `base` counts the word the hub
/// signed ([`count`](lichen_contract::payout::Payout::count)). A word
/// beyond the outputs counts too, so that a response of one is read and
/// played, not refused here: it counts more than the payout's cap, at
/// least her `b` if she signed a word of the payout, so `bears_out`
/// refuses it as conceded (and she challenges it), as the statement
/// refuses it outright
/// ([`amount`](lichen_contract::payout::Payout::amount)).
pub fn responded(base: &Base, respond: &Transaction) -> Result<u32> {
    let (word, _) = HubProves::responded_word(respond)?;
    counted(base, word)
}

/// What `word` counts on the payout of `base`, within a `u32` as any word
/// of a checked payout does.
fn counted(base: &Base, word: Word) -> Result<u32> {
    let units = licash_hp::payout(base).count(word);
    u32::try_from(units).with_context(|| format!("a word counting {units} units"))
}

/// The word that signs `amount` units of the payout of `terms`: what both
/// parties sign, the same of the same amount after any restart
/// ([`word`](lichen_contract::payout::Payout::word)).
pub fn word(terms: &Terms, amount: u32) -> Result<Word> {
    Ok(terms.payout().word(u64::from(amount))?)
}

/// The dispute's windows, relative, in blocks: `w_H` for the hub's
/// response, `k` for her claim's publication (after it the hub may reclaim
/// an unspent slot), `w_X` for her contest of the response, `w_A` for the
/// hub's assertion after her contest; and BABE's tail's, `Δ2` her
/// challenge, `Δ1` its answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Windows {
    pub w_h: u16,
    pub k: u16,
    pub w_x: u16,
    pub w_a: u16,
    pub tail: lichen_babe::graph::Windows,
}

/// The windows of Base's terms.
pub fn windows(g: &GraphTerms) -> Windows {
    Windows {
        w_h: g.response_window,
        k: g.publication_window,
        w_x: g.contest_window,
        w_a: g.assert_window,
        tail: lichen_babe::graph::Windows {
            delta2: g.challenge_window,
            delta1: g.answer_window,
        },
    }
}

#[cfg(test)]
thread_local! {
    /// How many statements [`build`] compiled on this thread, for tests of
    /// what does not compile one.
    pub(crate) static BUILDS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The graph of `base` with the holder's and the hub's keys and the kept
/// instances' hashlocks, in the order of the instances kept.
pub fn build(base: &Base, holder: &HolderPub, hub: &HubPub, hmsg: Vec<Hash>) -> Result<HubProves> {
    #[cfg(test)]
    BUILDS.with(|b| b.set(b.get() + 1));
    let p = base.parts();
    let g = &p.graph;
    ensure!(
        licash::recovery::supported(g.id),
        "a graph of id {} carries π2 and π3 on chain, which is no longer built ({} on is)",
        g.id,
        licash::recovery::PI1_ALONE_FROM
    );
    let windows = windows(g);
    let pubs = [party_pub(&p.parties[0])?, party_pub(&p.parties[1])?];
    hub.check(g.id)?;
    let pi1 = match &hub.pi1 {
        HubPi1::Lamport(key) => Pi1::Lamport(key.clone()),
        HubPi1::Wots(key) => Pi1::Wots(key.clone()),
    };
    HubProves::new(
        Spec {
            terms: terms(p)?,
            // The default returns her reserve to the script her Base names,
            // not her payout script.
            close_spk: ScriptBuf::from_bytes(p.close.script.clone()),
            // The graph reads neither the contract's funding amount nor its
            // deadline margin (Base's, for the request's latest height).
            params: ContractParams {
                funding_amount: Amount::ZERO,
                to_self_delay: g.to_self_delay,
                commit_fee: Amount::from_sat(g.commit_fee),
                presign_fee: Amount::from_sat(g.presign_fee),
                dust: Amount::from_sat(g.dust),
                delta: g.delta,
                delta_prime: g.delta_prime,
                deadline_margin: 0,
            },
            pubs,
            b_key: holder.b_key.clone(),
            e_key: holder.e_key.clone(),
            claim_key: XOnlyPublicKey::from_slice(&p.claim_key)?,
            hub_b: hub.b_key.clone(),
            windows,
            rune: p.rune,
        },
        Tail {
            pi1,
            adaptor: hub.adaptor.clone(),
            hmsg,
            windows: windows.tail,
        },
    )
}

/// Hashlocks for a graph built before the instances are kept, one per
/// kept instance (the leaves must differ): its contract output is the
/// graph's.
pub fn draft_hmsg(kept: u16) -> Vec<Hash> {
    (0..kept).map(|i| [i as u8 ^ 0xa5; 32]).collect()
}

/// F's output the graph spends.
pub fn contract_output(graph: &HubProves) -> Result<TxOut> {
    Ok(TxOut {
        value: graph.value(),
        script_pubkey: graph.tree()?.script_pubkey(),
    })
}

/// What Licash's front is built from, besides BABE's tail.
#[derive(Clone, Debug)]
pub struct Spec {
    pub terms: Terms,
    pub params: ContractParams,
    /// The holder's keys, then the hub's.
    pub pubs: [PartyPubKeys; 2],
    /// Where the default returns the holder's reserve.
    pub close_spk: ScriptBuf,
    /// The holder's one-time keys for `b` (the payout's bit outputs read
    /// it) and for `E`.
    pub b_key: WotsPublic,
    pub e_key: WotsPublic,
    /// The holder's key authorizing the complete claim publication.
    pub claim_key: XOnlyPublicKey,
    /// The hub's one-time key for `b′` (the reduced payout's bit outputs
    /// read it).
    pub hub_b: WotsPublic,
    pub windows: Windows,
    /// Optional Runes collateral terms (`None` for native BTC).
    pub rune: Option<RuneTerms>,
}

impl Spec {
    fn view(&self) -> Core<'_> {
        Core {
            terms: &self.terms,
            params: &self.params,
            pubs: &self.pubs,
            close_spk: &self.close_spk,
        }
    }

    fn hub_key(&self) -> XOnlyPublicKey {
        self.pubs[Role::Hub.idx()].payment
    }

    /// What `request` pays the holder of her reserve at once, to her
    /// anchor's script, for the fees of her forced close: all of it but
    /// the dust limit, so that she needs no coin of her own on Bitcoin to
    /// force it (her reserve has no other use on that path). Taken in
    /// `request`, it is short of her reserve wherever it is paid after
    /// ([`Front::pay`]): each party ends with what it would have. Where
    /// her claim stands and the hub forfeits its reserve it counts among
    /// the floors that reserve pays, so at most half of it, the other half
    /// for the links' floors (on [`RETURNED`] too, which refunds it of the
    /// hub's reserve). None if it would be dust.
    fn purse(&self) -> Option<Amount> {
        purse(
            self.terms.reserve_alice,
            self.terms.reserve_hub,
            self.params.dust,
        )
    }

    /// `request`'s slot: the holder's `publish`, any time, a transaction
    /// whose outputs carry her claim under her signature; or, after `k`,
    /// the hub's `reclaim` of a slot she left unspent (then her claim
    /// reads as malformed).
    fn slot(&self) -> Result<TapTree> {
        let publish = Builder::new()
            .push_x_only_key(&self.claim_key)
            .push_opcode(OP_CHECKSIG);
        let k = self.windows.k;
        let reclaim = Builder::new()
            .csv(k)
            .push_x_only_key(&self.hub_key())
            .push_opcode(OP_CHECKSIG);
        TapTree::new(vec![
            Leaf::new("publish", publish.into_script(), Timelock::NONE),
            Leaf::new("reclaim", reclaim.into_script(), Timelock::csv(k)),
        ])
    }

    /// `respond`'s disclose slot: the hub's, any time, to publish what its
    /// proof cites; or never.
    fn disclose(&self) -> Result<TapTree> {
        let disclose = Builder::new()
            .push_x_only_key(&self.hub_key())
            .push_opcode(OP_CHECKSIG);
        TapTree::new(vec![Leaf::new(
            "disclose",
            disclose.into_script(),
            Timelock::NONE,
        )])
    }
}

impl Spec {
    /// Build terminal payout outputs for a Runes contract:
    /// - `vout 0..N-1`: `dust` (330 sat) P2TR bit outputs carrying `unit_subunits * bit_units(i)` Runes
    /// - `vout N`: Hub BTC remainder output (`pointer = Some(N)` catches any unallocated Runes)
    /// - `vout N+1`: `0 sat` `OP_RETURN OP_13 <Runestone>` verified cenotaph-free via `Runestone::decipher`.
    fn pay_runes(
        &self,
        rune: RuneTerms,
        b_key: &WotsPublic,
        signer: Role,
        available: Amount,
    ) -> Result<Vec<TxOut>> {
        let payout = self.terms.payout();
        payout.check()?;
        let ctx = self.view().ctx();
        let dust = self.params.dust;
        let paid_bits: Vec<u32> = payout.paid_bits().collect();
        let bits_btc = dust
            .checked_mul(paid_bits.len() as u64)
            .context("runes bit carrier BTC overflow")?;
        let remainder = available
            .checked_sub(bits_btc)
            .context("available BTC below runes bit carriers")?;
        ensure!(
            remainder >= dust,
            "hub remainder BTC {remainder} is below dust {dust}"
        );

        let mut outs: Vec<TxOut> = paid_bits
            .iter()
            .map(|&i| {
                Ok(TxOut {
                    value: dust,
                    script_pubkey: payout_bit_tree(&ctx, &self.terms, i, b_key, signer)?
                        .script_pubkey(),
                })
            })
            .collect::<Result<_>>()?;

        let hub_vout = outs.len() as u32;
        outs.push(TxOut {
            value: remainder,
            script_pubkey: ctx.key(Role::Hub).payout_spk.clone(),
        });

        let mut edicts = Vec::with_capacity(paid_bits.len());
        for (vout, &bit) in paid_bits.iter().enumerate() {
            let amount = u128::from(payout.bit_units(bit))
                .checked_mul(rune.unit_subunits)
                .context("runes bit edict overflow")?;
            edicts.push(Edict {
                id: rune.id,
                amount,
                output: vout as u32,
            });
        }
        let rs = Runestone {
            edicts,
            pointer: Some(hub_vout),
        };
        outs.push(rs.to_txout());

        let check_tx = Transaction {
            version: lichen_btc::bitcoin::transaction::Version::TWO,
            lock_time: lichen_btc::bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: outs.clone(),
        };
        match Runestone::decipher(&check_tx) {
            Some(Artifact::Runestone(decoded)) => {
                ensure!(decoded == rs, "payout runestone roundtrip mismatch");
            }
            other => bail!("payout runestone failed verification: {other:?}"),
        }
        Ok(outs)
    }
}

impl Front for Spec {
    fn core(&self) -> Core<'_> {
        self.view()
    }

    /// `request` (the holder's script-checked signatures on `b` and `E`;
    /// her claim's slot) and `respond` (the hub's on `b′`; its disclose
    /// slot), each slot at the statement's `SLOT_VOUT`.
    fn links(&self) -> Result<Vec<FrontLink>> {
        let ctx = self.view().ctx();
        let slot = |tree: TapTree| TxOut {
            value: SLOT,
            script_pubkey: tree.script_pubkey(),
        };
        let mut request = vec![slot(self.slot()?)];
        if let Some(value) = self.purse() {
            request.push(TxOut {
                value,
                script_pubkey: anchor_tree(&ctx, Role::User)?.script_pubkey(),
            });
        }
        Ok(vec![
            FrontLink {
                name: "request",
                poster: Role::User,
                leaf: link_leaf(&ctx, "request", true, |b| {
                    verify_drop(verify_drop(b, &self.b_key), &self.e_key)
                }),
                shape: wots_shape([&self.e_key, &self.b_key]),
                extra: request,
                terminal: "request_timeout",
                window: self.windows.w_h,
                pays: match self.terms.id >= RETURNING {
                    true => RETURNED,
                    false => Payout::User,
                },
            },
            FrontLink {
                name: "respond",
                poster: Role::Hub,
                leaf: link_leaf(&ctx, "respond", false, |b| verify_drop(b, &self.hub_b)),
                shape: wots_shape([&self.hub_b]),
                extra: vec![slot(self.disclose()?)],
                terminal: "respond_timeout",
                window: self.windows.w_x,
                pays: REDUCED,
            },
            FrontLink {
                name: "contest",
                poster: Role::User,
                leaf: link_leaf(&ctx, "contest", false, |b| b),
                shape: vec![],
                extra: vec![],
                terminal: "contest_timeout",
                window: self.windows.w_a,
                pays: Payout::User,
            },
        ])
    }

    fn pay(&self, which: Payout, available: Amount) -> Result<Vec<TxOut>> {
        if let Some(rune) = self.rune {
            return match which {
                Payout::Hub => Ok(self.view().pay_hub(available)),
                Payout::User | RETURNED => {
                    self.pay_runes(rune, &self.b_key, Role::User, available)
                }
                REDUCED => self.pay_runes(rune, &self.hub_b, Role::Hub, available),
                Payout::Other(other) => bail!("no payout {other}"),
            };
        }
        match which {
            Payout::User => self.view().pay_alice(&self.b_key, available),
            Payout::Hub => Ok(self.view().pay_hub(available)),
            // Her purse paid already (`request`'s): of her reserve, not
            // of the hub's, which counts it among its floors.
            REDUCED => {
                let purse = self.purse().unwrap_or(Amount::ZERO);
                let terms = Terms {
                    reserve_alice: self.terms.reserve_alice - purse,
                    reserve_hub: self.terms.reserve_hub + purse,
                    ..self.terms
                };
                let core = Core {
                    terms: &terms,
                    ..self.view()
                };
                core.pay_reduced(&self.hub_b, available)
            }
            // Her claim stands, the hub silent: all her reserve, her purse
            // refunded (a reserve output of the holder's, as
            // `Payout::User`'s); the rest, the hub's reserve less what the
            // links took, her purse, floors and anchors, the hub's.
            RETURNED => {
                let terms = Terms {
                    reserve_hub: Amount::ZERO,
                    ..self.terms
                };
                let ctx = self.view().ctx();
                payout_less_signed(
                    &ctx,
                    &terms,
                    &self.b_key,
                    Role::User,
                    available,
                    Amount::ZERO,
                    Amount::ZERO,
                )
            }
            Payout::Other(other) => bail!("no payout {other}"),
        }
    }

    fn success(&self) -> Payout {
        REDUCED
    }

    /// A valid proof challenged pays as `success` does, not everything to
    /// the hub (Lichen's default): a holder's challenge may be her
    /// wallet's mistake (a proof it failed to check, a stale view of the
    /// chain), which shouldn't cost her her balance. Every contract open
    /// was signed so: another choice is another graph version.
    fn wrongly_challenged(&self) -> Payout {
        REDUCED
    }
}

/// A contract's graph: Licash's front ([`Spec`]), then BABE's tail.
pub struct HubProves {
    pub spec: Spec,
    graph: Graph,
}

impl HubProves {
    pub fn new(spec: Spec, tail: Tail) -> Result<HubProves> {
        ensure!(
            spec.b_key.params == WotsParams::for_bytes(4),
            "the key for b signs a 4-byte word"
        );
        ensure!(
            spec.hub_b.params == WotsParams::for_bytes(4),
            "the key for b′ signs a 4-byte word"
        );
        ensure!(
            spec.e_key.params == WotsParams::for_bytes(32),
            "the key for E signs 32 bytes"
        );
        let w = spec.windows;
        ensure!(
            w.k > POST_CSV && u32::from(w.w_h) > u32::from(w.k) + u32::from(POST_CSV),
            "publication must precede reclaim and the response deadline"
        );
        ensure!(
            w.w_x > POST_CSV,
            "her contest window must outlast a link's lock"
        );
        let graph = Graph::new(Box::new(spec.clone()), tail)?;
        Ok(HubProves { spec, graph })
    }
    pub fn core(&self) -> Core<'_> {
        self.spec.view()
    }
    pub fn value(&self) -> Amount {
        self.graph.value()
    }
    pub fn rune(&self) -> Option<licash::rune::RuneTerms> {
        self.spec.rune
    }
    /// The kept instances' hashlocks, the holder's.
    pub fn hmsg(&self) -> &[Hash] {
        &self.graph.tail.hmsg
    }
    /// The contract output's tree: the parties' MuSig2 key, `default`, and
    /// `request`.
    pub fn tree(&self) -> Result<TapTree> {
        self.graph.tree()
    }
    /// `request`'s slot output's tree ([`SLOT`], at `SLOT_VOUT`).
    pub fn slot(&self) -> Result<TapTree> {
        self.spec.slot()
    }
    /// What `request` pays the holder at [`PURSE_VOUT`] for her forced
    /// close's fees, to her anchor's script ([`Spec::purse`]): none if it
    /// would be dust.
    pub fn purse(&self) -> Option<Amount> {
        self.spec.purse()
    }
    /// `respond`'s disclose slot output's tree ([`SLOT`], at `SLOT_VOUT`).
    pub fn disclose(&self) -> Result<TapTree> {
        self.spec.disclose()
    }
    /// The outputs paying `b` in bits and the reserves to the holder.
    pub fn pay_alice(&self, available: Amount) -> Result<Vec<TxOut>> {
        self.spec.pay(Payout::User, available)
    }
    /// The outputs paying `b′` in bits, each party its reserve.
    pub fn pay_reduced(&self, available: Amount) -> Result<Vec<TxOut>> {
        self.spec.pay(REDUCED, available)
    }
    /// The outputs paying `b` in bits and her reserve to the holder, the
    /// hub's reserve less what the links took back to the hub
    /// ([`RETURNING`]).
    pub fn pay_returned(&self, available: Amount) -> Result<Vec<TxOut>> {
        self.spec.pay(RETURNED, available)
    }

    /// Every transaction the parties pre-sign, the contract output at
    /// `funding` ([`Graph::presign`]).
    pub fn presign(&self, funding: OutPoint) -> Result<Vec<Presign>> {
        let set = self.graph.presign(funding)?;
        for name in ["request", "respond"] {
            let link = set
                .iter()
                .find(|p| p.name == name)
                .with_context(|| format!("no {name}"))?;
            ensure!(
                link.tx
                    .output
                    .get(SLOT_VOUT as usize)
                    .is_some_and(|o| o.value == SLOT),
                "{name}'s slot at the statement's vout"
            );
        }
        if self.spec.rune.is_some() {
            for p in &set {
                let intermediate = matches!(
                    p.name.as_str(),
                    "default" | "request" | "respond" | "contest" | "assert" | "challenge_assert"
                );
                if intermediate {
                    ensure!(
                        Runestone::decipher(&p.tx).is_none(),
                        "{} must not carry a Runestone",
                        p.name
                    );
                    ensure!(
                        p.tx.output
                            .first()
                            .is_some_and(|o| !o.script_pubkey.is_op_return()),
                        "{}: vout 0 must be a non-OP_RETURN output for Runes pass-through",
                        p.name
                    );
                } else {
                    ensure!(
                        !matches!(Runestone::decipher(&p.tx), Some(Artifact::Cenotaph(_))),
                        "{} produced a cenotaph Runestone",
                        p.name
                    );
                }
            }
        }
        Ok(set)
    }

    /// Who posts link `name`.
    pub fn poster(name: &str) -> Role {
        match name {
            "request" | "contest" | "challenge_assert" => Role::User,
            _ => Role::Hub,
        }
    }
    /// Whether the hub keeps its signature on `name` from the holder.
    pub fn withheld(name: &str) -> bool {
        Graph::withheld(name)
    }
    /// `challenge_assert`'s sighash in `set`, which the hub's adaptor
    /// pre-signatures sign.
    pub fn challenge_sighash(set: &[Presign]) -> Result<Message> {
        Graph::link_sighash(set, "challenge_assert")
    }

    // ----- the links' witnesses, below both signatures -----

    /// `request`'s script-checked signatures on `E` and on `b`.
    pub fn request_wire(b: &WotsSig, e: &WotsSig) -> Vec<Vec<u8>> {
        e.consumption_order()
            .into_iter()
            .rev()
            .chain(b.consumption_order().into_iter().rev())
            .collect()
    }
    /// Read `request`'s arguments (consumption order, below both
    /// signatures): her signatures on `b` and `E`.
    pub fn read_request(args: &[Vec<u8>]) -> Result<(WotsSig, WotsSig)> {
        let (bp, ep) = (WotsParams::for_bytes(4), WotsParams::for_bytes(32));
        let (nb, ne) = (
            2 * bp.total_digits() as usize,
            2 * ep.total_digits() as usize,
        );
        ensure!(
            args.len() == nb + ne,
            "a request of {} arguments",
            args.len()
        );
        let b = script_signature(bp, &args[..nb])?;
        let e = script_signature(ep, &args[nb..])?;
        Ok((b, e))
    }
    /// A signature on `b` or `b′` as the payout's leaves take it (bottom
    /// first: each digit's hash, then the digit).
    pub fn b_wire(b: &WotsSig) -> Vec<Vec<u8>> {
        b.consumption_order().into_iter().rev().collect()
    }
    /// `respond`'s: the hub's script-checked signature on `b′`.
    pub fn respond_wire(b: &WotsSig) -> Vec<Vec<u8>> {
        Self::b_wire(b)
    }
    /// Read `respond`'s arguments (consumption order, below both
    /// signatures): the hub's signature on `b′`.
    pub fn read_respond(args: &[Vec<u8>]) -> Result<WotsSig> {
        let params = WotsParams::for_bytes(4);
        let n = 2 * params.total_digits() as usize;
        ensure!(args.len() == n, "a respond of {} arguments", args.len());
        script_signature(params, args)
    }
    /// `assert`'s: π1's digits as the hub signed them, alone: π2 and π3 are
    /// the hub's to hand over off chain. Refused if `signed` is of the other
    /// kind of key than the graph's.
    pub fn assert_wire(&self, signed: &Pi1Signed) -> Result<Vec<Vec<u8>>> {
        Ok(match (&self.graph.tail.pi1, signed) {
            (Pi1::Lamport(_), Pi1Signed::Lamport(preimages)) => Graph::assert_wire(preimages),
            (Pi1::Wots(_), Pi1Signed::Wots(sig)) => Graph::assert_wire_wots(sig),
            _ => bail!("π1 signed with another kind of key than the graph's"),
        })
    }
    /// `challenge_assert`'s: the reveal.
    pub fn challenge_wire(args: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        Graph::challenge_wire(args)
    }
    /// `wrongly_challenged`'s: `msg`.
    pub fn wrongly_wire(msg: &[u8; 32]) -> Vec<Vec<u8>> {
        Graph::wrongly_wire(msg)
    }

    // ----- the links as the chain shows them -----

    /// `request`'s script-checked `b` and `E`, `b` the word she signed:
    /// what the payout pays her is that word ([`requested`] reads what
    /// it counts).
    pub fn requested_word(request: &Transaction) -> Result<(Word, [u8; 32])> {
        let (b, e) = Self::read_request(&link_args(request))?;
        let b = Word::new(u32::from_be_bytes(
            b.message()
                .try_into()
                .map_err(|_| anyhow::anyhow!("b's signature signs 4 bytes"))?,
        ));
        let e = e
            .message()
            .try_into()
            .map_err(|_| anyhow::anyhow!("E's signature signs 32 bytes"))?;
        Ok((b, e))
    }
    /// `respond`'s script-checked `b′`, the word the hub signed, and its
    /// signature on it as the payout's leaves take it ([`responded`] reads
    /// what the word counts).
    pub fn responded_word(respond: &Transaction) -> Result<(Word, Vec<Vec<u8>>)> {
        let sig = Self::read_respond(&link_args(respond))?;
        let b = Word::new(u32::from_be_bytes(
            sig.message()
                .try_into()
                .map_err(|_| anyhow::anyhow!("b′'s signature signs 4 bytes"))?,
        ));
        Ok((b, Self::b_wire(&sig)))
    }
    /// What `assert` put on chain.
    pub fn assertion(&self, assert: &Transaction) -> Result<Assertion> {
        let args = link_args(assert);
        let lamport = match &self.graph.tail.pi1 {
            Pi1::Lamport(key) => key,
            // Read as the script does, a digit re-encoded as itself.
            Pi1::Wots(pk) => {
                let sig = read_wots(pk, &args).context("assert's π1 signature")?;
                let digits = wots_digits(&sig);
                return Ok(Assertion {
                    bits: bits_of(&digits),
                    digits,
                    preimages: vec![],
                    wots: Some(sig),
                });
            }
        };
        let signed = Graph::read_assert(&args).context("assert's arguments")?;
        let preimages: Vec<Preimage> = signed
            .iter()
            .map(|a| a[..].try_into().context("a preimage's length"))
            .collect::<Result<_>>()?;
        let digits: Vec<u8> = preimages
            .iter()
            .enumerate()
            .map(|(d, p)| lamport.read(d, p).context("a preimage of no digit"))
            .collect::<Result<_>>()?;
        let bits = bits_of(&digits);
        Ok(Assertion {
            digits,
            bits,
            preimages,
            wots: None,
        })
    }
    /// Her publication of the claim `posted`: the spend of `request`'s
    /// slot (`slot`, paying `out`) by its `publish` leaf, one nulldata
    /// output carrying it, signed `ALL|ANYONECANPAY` with her claim key
    /// (its outputs committed) so that a fee input can be added.
    pub fn publication(
        &self,
        key: &Keypair,
        slot: OutPoint,
        out: &TxOut,
        posted: &[u8],
    ) -> Result<Transaction> {
        let script =
            licash_statement::claim_script(posted).context("the claim is too large to publish")?;
        nulldata_spend(&self.slot()?, "publish", key, slot, out, script)
    }
    /// The hub's disclosure of `bytes` (what its proof cites): the spend
    /// of `respond`'s disclose slot (`slot`, paying `out`), one nulldata
    /// output carrying them, signed `ALL|ANYONECANPAY` with its payment
    /// key so that a fee input can be added.
    pub fn disclosure(
        &self,
        key: &Keypair,
        slot: OutPoint,
        out: &TxOut,
        bytes: &[u8],
    ) -> Result<Transaction> {
        let script = licash_statement::claim_script(bytes)
            .context("the disclosure is too large to publish")?;
        nulldata_spend(&self.disclose()?, "disclose", key, slot, out, script)
    }
}

/// A slot's spend by its leaf `name`, one nulldata output carrying
/// `script`, signed `ALL|ANYONECANPAY` (a fee input can be added).
fn nulldata_spend(
    tree: &TapTree,
    name: &str,
    key: &Keypair,
    slot: OutPoint,
    out: &TxOut,
    script: Vec<u8>,
) -> Result<Transaction> {
    let leaf = tree.leaf(name)?;
    let carrier = TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(script),
    };
    let mut tx = build_spend(slot, &leaf.timelock, vec![carrier]);
    let sig = sign_tapscript_acp(key, &tx, 0, out, &leaf.script)?;
    tx.input[0].witness = tapscript_witness(&[sig], &leaf.script, &tree.control_block(name)?);
    Ok(tx)
}

/// π1's digits as the bits the statement's public input is made of.
fn bits_of(digits: &[u8]) -> Vec<bool> {
    digits
        .iter()
        .flat_map(|v| [v & 1 == 1, v & 2 == 2])
        .collect()
}

/// What `assert` put on chain: π1's digits (read under the hub's key for
/// them) and their signature (`preimages` under a Lamport key, `wots` under
/// a Winternitz one, as the script read it). π2 and π3 are not on chain: the
/// hub hands them over.
pub struct Assertion {
    pub digits: Vec<u8>,
    pub bits: Vec<bool>,
    pub preimages: Vec<Preimage>,
    pub wots: Option<WotsSig>,
}

impl Assertion {
    /// The whole proof, π1 the chain's and π2 and π3 `pair` (96 bytes, as
    /// the hub hands them over), if they are points.
    pub fn proof_with(&self, pair: &[u8]) -> Option<Proof<Bn254>> {
        (pair.len() == 96).then_some(())?;
        let (pi2, pi3) = pair.split_at(64);
        lichen_babe::statement::proof_of(&self.bits, pi2, pi3)
    }
    /// The proof the hub answers a challenge on: `own`, the one it made and
    /// asserted, if it is of the π1 on chain.
    pub fn answered_on(&self, own: Option<Proof<Bn254>>) -> Option<Proof<Bn254>> {
        own.filter(|p| lichen_babe::gadget::input(&p.a) == self.bits)
    }
    /// `challenge_assert`'s witness: each digit's preimage and the hub's
    /// pre-signature on it completed by its `revealed` secret (hers,
    /// `lichen_babe::opening::Garbler::reveal`).
    pub fn challenge_wire(
        &self,
        presigs: &[[AdaptorSig; VALUES]],
        revealed: &[Secret],
    ) -> Vec<Vec<u8>> {
        let completed = complete(presigs, &self.digits, revealed);
        HubProves::challenge_wire(match &self.wots {
            Some(sig) => reveal_args_wots(sig, &completed),
            None => reveal_args(&self.preimages, &completed),
        })
    }
}

/// A one-time signature from a link's arguments (consumption order: each
/// digit, then its hash), each digit read as the verifying script reads it
/// (`licash_statement::script_digit`): Bitcoin accepts a 15 written as 16,
/// so the hub and holder must read it as the statement does.
fn script_signature(params: WotsParams, args: &[Vec<u8>]) -> Result<WotsSig> {
    let items = args
        .iter()
        .enumerate()
        .map(|(k, item)| match k % 2 {
            0 => script_digit(item)
                .map(|d| vec![d])
                .context("a digit the script refuses"),
            _ => Ok(item.clone()),
        })
        .collect::<Result<Vec<_>>>()?;
    WotsSig::from_consumption_order(params, &items)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The words both parties sign ([`word`], of the payout the terms
    /// build, which the statement reads them by) are read by it as what
    /// they sign. A word it refuses of the hub ([`Payout::amount`]) counts
    /// natively ([`responded`]) above the cap, so above any `b` she signs:
    /// conceded, as `bears_out` reads it.
    ///
    /// [`Payout::amount`]: lichen_contract::payout::Payout::amount
    #[test]
    fn the_statement_counts_a_word_as_the_payout_does() {
        for bits in 1..=8u32 {
            for low_bits in [0, 1, 3].into_iter().filter(|l| *l < bits) {
                for rest in std::iter::once(0).chain((1u32 << low_bits)..(1 << bits)) {
                    let terms = Terms {
                        id: 1,
                        unit: Amount::from_sat(1),
                        bits,
                        low_bits,
                        deposit: 0,
                        t_close: 0,
                        reserve_alice: Amount::ZERO,
                        reserve_hub: Amount::ZERO,
                        rest,
                        no_equiv: false,
                    };
                    let payout = terms.payout();
                    for amount in 0..=terms.v_max_units() as u32 {
                        let w = word(&terms, amount).unwrap();
                        assert_eq!(payout.amount(w), Some(u64::from(amount)));
                    }
                    assert!(word(&terms, terms.v_max_units() as u32 + 1).is_err());
                    for w in (0..(4u32 << bits)).map(Word::new) {
                        match payout.amount(w) {
                            Some(a) => assert_eq!(a, payout.count(w), "{terms:?}: {w:?}"),
                            None => {
                                assert!(payout.count(w) > terms.v_max_units(), "{terms:?}: {w:?}")
                            }
                        }
                    }
                }
            }
        }
        // the extremes of the word
        let payout = licash_statement::Payout {
            bits: 31,
            low_bits: 0,
            rest: (1 << 31) - 1,
        };
        assert_eq!(payout.count(Word::new(u32::MAX)), u64::from(u32::MAX - 1));
        let wide = licash_statement::Payout {
            bits: 32,
            low_bits: 0,
            rest: 0,
        };
        assert_eq!(wide.amount(Word::new(u32::MAX)), Some(u64::from(u32::MAX)));
    }
    use crate::keys::{HolderKeys, HubKeys};

    /// F's output stands before the instances are in: neither the hub's
    /// prover keys nor the hashlocks change it.
    #[test]
    fn the_contract_output_is_of_base_and_her_one_time_keys_only() {
        let base = crate::opening::testing::base(&[3; 32]);
        let holder = HolderKeys::derive(&[1; 32], &[3; 32]).public();
        let hub = HubKeys::from_secret(&[2; 32]).public();
        let other = HubKeys::from_secret(&[9; 32]).public();
        let out = |hub: &HubPub, hmsg| {
            contract_output(&build(&base, &holder, hub, hmsg).unwrap()).unwrap()
        };
        let draft = out(&hub, draft_hmsg(2));
        assert_eq!(draft, out(&other, vec![[7; 32], [8; 32]]));
        assert_eq!(draft.value.to_sat(), base.parts().graph_value().unwrap());
        let mut theirs = holder.clone();
        theirs.b_key = HolderKeys::derive(&[1; 32], &[4; 32]).public().b_key;
        assert_ne!(
            draft,
            contract_output(&build(&base, &theirs, &hub, draft_hmsg(2)).unwrap()).unwrap()
        );
    }

    /// The least reserve of the hub's a graph is built with: its links'
    /// floors and anchors, and the holder's purse, which that reserve pays
    /// whichever way the exit goes. Of the instances a hub keeps on signet
    /// (10) and a holder's reserve of 25,000 sat, 58,252 sat. Only what
    /// the hub's reserve has above that repays a holder the fee of a
    /// `challenge_assert` above its floor of 1 sat/vB: at the least,
    /// `failure` pays the holder no more than the holder's own reserve.
    #[test]
    fn the_hub_reserve_is_at_least_its_links_floors_and_the_purse() {
        const LEAST: u64 = 58_252;
        let holder = HolderKeys::derive(&[1; 32], &[3; 32]).public();
        let hub = HubKeys::from_secret(&[2; 32]).public();
        let set_of = |reserve_hub: u64, bits: u8, challenge_window: u16| {
            let mut p = crate::opening::testing::base(&[3; 32]).parts().clone();
            p.graph.id = licash::recovery::PI1_ALONE_FROM;
            p.graph.reserve_alice = 25_000;
            p.graph.reserve_hub = reserve_hub;
            p.graph.bits = bits;
            p.cap = ((1u64 << bits) - 1) as u32;
            p.graph.challenge_window = challenge_window;
            p.recipe.instances = 78;
            p.recipe.kept = 10;
            build(&Base::new(p)?, &holder, &hub, draft_hmsg(10))?.presign(OutPoint::null())
        };
        let set = |reserve_hub: u64| set_of(reserve_hub, 12, 12);
        let named = |set: &[Presign], name: &str| set.iter().find(|p| p.name == name).cloned();
        // What the links take of the contract before `failure`: each its
        // floor and its outputs but the next link's (anchors, slots, the
        // purse).
        let taken = |set: &[Presign]| {
            let funded = named(set, "request").unwrap().prevout.value;
            (funded - named(set, "failure").unwrap().prevout.value).to_sat()
        };
        // What `failure` pays the holder of the reserves: the output
        // before the rest's.
        let paid = |set: &[Presign]| {
            let failure = named(set, "failure").unwrap();
            failure.tx.output[failure.tx.output.len() - 2]
                .value
                .to_sat()
        };
        let ample = set(100_000).unwrap();
        assert_eq!(taken(&ample), LEAST);
        // Whatever the contract's cap and the holder's window to challenge
        // in, the hub's on Bitcoin's network among them (60,000 sat, 288
        // blocks).
        for (bits, challenge_window) in [(17, 144), (27, 288), (31, 288)] {
            let wide = set_of(LEAST, bits, challenge_window).unwrap();
            assert_eq!(taken(&wide), LEAST, "{bits} bits");
            let error = set_of(LEAST - 1, bits, challenge_window).unwrap_err();
            assert!(error.to_string().contains("exceed the hub's reserve"));
            assert!(set_of(60_000, bits, challenge_window).is_ok());
        }
        assert_eq!(paid(&ample), 25_000 + 100_000 - LEAST);
        let least = set(LEAST).unwrap();
        assert_eq!(taken(&least), LEAST);
        assert_eq!(paid(&least), 25_000);
        // Below it, none is built: not by a smaller purse either, which
        // half the hub's reserve bounds.
        for reserve_hub in [LEAST - 1, 50_000, 40_000, 20_000] {
            let error = set(reserve_hub).unwrap_err().to_string();
            assert!(
                error.contains("exceed the hub's reserve"),
                "{reserve_hub}: {error}"
            );
        }
    }

    /// A valid proof challenged pays as `success` does (Lichen's default
    /// would pay the hub everything): the graph every open contract
    /// signed. Only the hub's reserve is less, by what `challenge_assert`
    /// took (its floor and anchor).
    #[test]
    fn wrongly_challenged_pays_as_success() {
        let base = crate::opening::testing::base(&[3; 32]);
        let holder = HolderKeys::derive(&[1; 32], &[3; 32]).public();
        let hub = HubKeys::from_secret(&[2; 32]).public();
        let set = build(&base, &holder, &hub, draft_hmsg(2))
            .unwrap()
            .presign(OutPoint::null())
            .unwrap();
        let named = |name: &str| set.iter().find(|p| p.name == name).unwrap();
        let success = named("success");
        for k in 0..2 {
            let w = named(&format!("wrongly_challenged_{k}"));
            let (wo, so) = (&w.tx.output, &success.tx.output);
            let scripts = |o: &[TxOut]| {
                o.iter()
                    .map(|o| o.script_pubkey.clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(scripts(wo), scripts(so));
            // her bits and reserve, and the rest, as success; the hub's
            // reserve less what the challenge took
            let differ: Vec<usize> = (0..so.len())
                .filter(|i| wo[*i].value != so[*i].value)
                .collect();
            assert_eq!(differ, [so.len() - 2]);
            let i = differ[0];
            assert_eq!(
                so[i].value - wo[i].value,
                success.prevout.value - w.prevout.value
            );
        }
    }

    /// A Runes contract locks only reserves in BTC (zero BTC pool), emits
    /// 330-sat bit carrier outputs plus a valid non-cenotaph Runestone on every
    /// payout terminal, routes 100% of Runes along vout 0 on every intermediate
    /// link and `default`, and consolidates Alice's 1-bit Runes outputs via
    /// `sweep_owned_runes` without dropping 330-sat outputs.
    #[test]
    fn runes_graph_presigns_simulates_and_sweeps_without_burn() {
        use std::collections::BTreeMap;
        use licash::rune::{Artifact, RuneId, RuneTerms, Runestone};
        use lichen_contract::{payout::Word, Role};

        let id = [9u8; 32];
        let mut parts = crate::opening::testing::base_at(&id, licash::recovery::RUNES_FROM)
            .parts()
            .clone();
        let rune = RuneTerms {
            id: RuneId::new(194, 2).unwrap(),
            unit_subunits: 100, // 1 unit = 100 subunits (e.g. 2 divisibility)
        };
        parts.cap = 1000;
        parts.graph.bits = 10;
        parts.graph.low_bits = 0; // Runes allows bit-level precision down to 2^0 = 1 unit
        parts.graph.deposit_units = 12;
        parts.graph.reserve_alice = 0;
        parts.graph.reserve_hub = 100_000;
        parts.rune = Some(rune);
        let base = licash::base::Base::new(parts).unwrap();

        let holder_keys = HolderKeys::derive(&[1; 32], &id);
        let hub_keys = HubKeys::for_graph(&[2; 32], licash::recovery::RUNES_FROM);
        let babe = build(&base, &holder_keys.public(), &hub_keys.public(), draft_hmsg(2)).unwrap();

        // Contract output locks ONLY reserves in BTC (no BTC pool lockup!).
        assert_eq!(babe.core().value(), Amount::from_sat(100_000));
        assert_eq!(babe.rune(), Some(rune));

        let set = babe.presign(OutPoint::null()).unwrap();
        let named = |name: &str| set.iter().find(|p| p.name == name).unwrap();

        // Every intermediate link and `default` has no Runestone (100% Runes -> vout 0).
        for link_name in ["default", "request", "respond", "contest", "assert", "challenge_assert"] {
            let p = named(link_name);
            assert!(Runestone::decipher(&p.tx).is_none(), "{link_name} had unexpected runestone");
            assert!(!p.tx.output[0].script_pubkey.is_op_return(), "{link_name} vout 0 is OP_RETURN");
        }

        // Simulate Runestone on `request_timeout` (10 bits -> 10 bit outputs + hub BTC remainder + OP_RETURN).
        let cap_subunits = rune.subunits(base.parts().pool().unwrap()).unwrap();
        let mut input_runes = BTreeMap::new();
        input_runes.insert(rune.id, cap_subunits);

        for term_name in ["request_timeout", "respond_timeout", "contest_timeout", "success", "failure"] {
            let p = named(term_name);
            let _rs = match Runestone::decipher(&p.tx) {
                Some(Artifact::Runestone(rs)) => rs,
                other => panic!("{term_name} expected Runestone, got {other:?}"),
            };
            let out_alloc = Runestone::simulate(&p.tx, &input_runes).unwrap();
            // Zero burn: sum across all outputs equals exact input_runes!
            let total_out: u128 = out_alloc
                .iter()
                .filter_map(|m| m.get(&rune.id).copied())
                .sum();
            assert_eq!(total_out, cap_subunits, "{term_name} burned or created runes");
            // Each bit i in 0..10 gets 2^i * unit_subunits at vout i (330 sat carrier).
            for bit in 0u32..10 {
                assert_eq!(p.tx.output[bit as usize].value, Amount::from_sat(330));
                assert_eq!(
                    out_alloc.get(bit as usize).and_then(|m| m.get(&rune.id).copied()),
                    Some((1u128 << bit) * rune.unit_subunits),
                    "{term_name} bit {bit}"
                );
            }
        }

        // Test `Core::owned` + `sweep_owned_runes` for Alice claiming b = 373 units (0b01_0111_0101 = 6 set bits).
        let rt = named("request_timeout");
        let b_val: u32 = 373;
        let word = Word::new(b_val);
        let owned = babe
            .core()
            .owned(&rt.tx, &holder_keys.public().b_key, Role::User, word, Role::User)
            .unwrap();
        assert_eq!(owned.len(), b_val.count_ones() as usize);
        let wire = HubProves::b_wire(&holder_keys.b.sign(&b_val.to_be_bytes()).unwrap());
        let to = holder_keys.party.public().payout_spk.clone();
        // Fund sweep with a BTC-only fee coin owned by Alice's payment key.
        let fee_spk = crate::dispute::fee_script(&holder_keys.party.payment).unwrap();
        let fee_coin = (
            OutPoint { txid: <lichen_btc::bitcoin::Txid as lichen_btc::bitcoin::hashes::Hash>::from_byte_array([7; 32]), vout: 1 },
            TxOut { value: Amount::from_sat(10_000), script_pubkey: fee_spk },
        );
        let sweep = crate::dispute::sweep_owned_runes(
            &owned,
            &[fee_coin],
            &holder_keys.party.payment,
            &wire,
            to.clone(),
            lichen_btc::bitcoin::FeeRate::from_sat_per_vb_u32(2),
        )
        .unwrap()
        .expect("runes sweep must succeed");
        // All 6 bit outputs + 1 fee coin are spent, consolidated into 1 output at vout 0 (no Runestone needed!).
        assert_eq!(sweep.input.len(), 6 + 1);
        assert_eq!(sweep.output.len(), 1);
        assert_eq!(sweep.output[0].script_pubkey, to);
        assert!(Runestone::decipher(&sweep).is_none());
    }
    /// Extreme game-theory Runes payout & sweep boundaries across a full 17-bit
    /// slim graph (`cap = 131_071`, `unit_subunits = 100_000`):
    /// - `b = 0`: Alice owns 0 bits; Hub sweeps ALL 17 bits + wallet BTC fee coin (18 inputs)
    ///   via `build_runes_sweep_unsigned` into 330-sat Runes carrier (`vout 0`) + clean BTC change (`vout 1`).
    /// - `b = 1`: sub-dust single-bit claim succeeds (1 unit Alice, 131_070 units Hub).
    /// - `b = cap = 131_071` (max Hamming weight, all 17 bits): Alice sweeps 18 inputs with zero burn.
    /// - Contested `success` (`b' = 5_001`): Alice sweeps 5_001 units + Hub sweeps 126_070 units = exact cap.
    #[test]
    fn runes_extreme_claims_and_bidirectional_sweeps() {
        use std::collections::BTreeMap;
        use licash::rune::{RuneId, RuneTerms, Runestone};
        use lichen_contract::{payout::Word, Role};

        let id = [0x42u8; 32];
        let mut parts = crate::opening::testing::base_at(&id, licash::recovery::RUNES_FROM)
            .parts()
            .clone();
        let rune = RuneTerms {
            id: RuneId::new(194, 2).unwrap(),
            unit_subunits: 100_000,
        };
        let cap: u32 = 131_071;
        parts.cap = cap;
        parts.graph.bits = 17;
        parts.graph.low_bits = 0;
        parts.graph.deposit_units = 12;
        parts.graph.reserve_alice = 0;
        parts.graph.reserve_hub = 100_000;
        parts.rune = Some(rune);
        let base = licash::base::Base::new(parts).unwrap();

        let holder_keys = HolderKeys::derive(&[3; 32], &id);
        let hub_keys = HubKeys::for_graph(&[4; 32], licash::recovery::RUNES_FROM);
        let babe = build(&base, &holder_keys.public(), &hub_keys.public(), draft_hmsg(2)).unwrap();
        let set = babe.presign(OutPoint::null()).unwrap();
        let rt = &set.iter().find(|p| p.name == "request_timeout").unwrap().tx;
        let success = &set.iter().find(|p| p.name == "success").unwrap().tx;

        let cap_subunits = rune.subunits(cap).unwrap();
        let payout_alloc = |tx: &lichen_btc::bitcoin::Transaction| {
            Runestone::simulate(tx, &BTreeMap::from([(rune.id, cap_subunits)])).unwrap()
        };
        let sum_owned_subunits = |alloc: &[BTreeMap<RuneId, u128>], owned: &[lichen_contract::Owned]| -> u128 {
            owned
                .iter()
                .filter_map(|o| alloc.get(o.op.vout as usize).and_then(|m| m.get(&rune.id).copied()))
                .sum()
        };

        let alice_fee_coin = (
            OutPoint { txid: <lichen_btc::bitcoin::Txid as lichen_btc::bitcoin::hashes::Hash>::from_byte_array([0xA1; 32]), vout: 0 },
            TxOut { value: Amount::from_sat(100_000), script_pubkey: crate::dispute::fee_script(&holder_keys.party.payment).unwrap() },
        );
        let hub_extra_coin = (
            OutPoint { txid: <lichen_btc::bitcoin::Txid as lichen_btc::bitcoin::hashes::Hash>::from_byte_array([0xB2; 32]), vout: 0 },
            TxOut { value: Amount::from_sat(100_000), script_pubkey: hub_keys.party.public().payout_spk.clone() },
        );
        let rate = lichen_btc::bitcoin::FeeRate::from_sat_per_vb_u32(2);

        // 1. b = 0 -> Alice owns 0 bits; Hub sweeps ALL 17 bits + 1 wallet fee coin (18 inputs -> 2 outputs)
        let alloc_rt = payout_alloc(rt);
        let alice_0 = babe.core().owned(rt, &holder_keys.public().b_key, Role::User, Word::new(0), Role::User).unwrap();
        let hub_0 = babe.core().owned(rt, &holder_keys.public().b_key, Role::User, Word::new(0), Role::Hub).unwrap();
        assert_eq!(alice_0.len(), 0);
        assert_eq!(hub_0.len(), 17);
        assert_eq!(sum_owned_subunits(&alloc_rt, &hub_0), cap_subunits);
        let wire_0 = HubProves::b_wire(&holder_keys.b.sign(&0u32.to_be_bytes()).unwrap());
        let (hub_tx0, _, extra_start0) = crate::dispute::build_runes_sweep_unsigned(
            &hub_0,
            &[],
            &[hub_extra_coin.clone()],
            &hub_keys.party.payment,
            &wire_0,
            hub_keys.party.public().payout_spk.clone(),
            rate,
        )
        .unwrap()
        .expect("hub 17-bit sweep must succeed");
        assert_eq!(extra_start0, 17);
        assert_eq!(hub_tx0.input.len(), 18);
        assert_eq!(hub_tx0.output.len(), 2);
        assert_eq!(hub_tx0.output[0].value, Amount::from_sat(330));
        assert!(Runestone::decipher(&hub_tx0).is_none());
        let sim_hub0 = Runestone::simulate(&hub_tx0, &BTreeMap::from([(rune.id, cap_subunits)])).unwrap();
        assert_eq!(sim_hub0[0].get(&rune.id), Some(&cap_subunits));
        assert!(sim_hub0[1].is_empty(), "hub BTC change vout 1 must carry 0 runes");

        // 2. b = 1 (sub-dust single bit) -> Alice 1 bit (1 unit), Hub 16 bits (131_070 units)
        let alice_1 = babe.core().owned(rt, &holder_keys.public().b_key, Role::User, Word::new(1), Role::User).unwrap();
        let hub_1 = babe.core().owned(rt, &holder_keys.public().b_key, Role::User, Word::new(1), Role::Hub).unwrap();
        assert_eq!((alice_1.len(), hub_1.len()), (1, 16));
        assert_eq!(sum_owned_subunits(&alloc_rt, &alice_1), rune.subunits(1).unwrap());
        assert_eq!(sum_owned_subunits(&alloc_rt, &hub_1), rune.subunits(cap - 1).unwrap());

        // 3. b = cap = 131_071 (max Hamming weight, ALL 17 bits!) -> Alice sweeps 18 inputs, Hub owns 0
        let alice_max = babe.core().owned(rt, &holder_keys.public().b_key, Role::User, Word::new(cap), Role::User).unwrap();
        let hub_max = babe.core().owned(rt, &holder_keys.public().b_key, Role::User, Word::new(cap), Role::Hub).unwrap();
        assert_eq!((alice_max.len(), hub_max.len()), (17, 0));
        let wire_max = HubProves::b_wire(&holder_keys.b.sign(&cap.to_be_bytes()).unwrap());
        let alice_tx_max = crate::dispute::sweep_owned_runes(
            &alice_max,
            &[alice_fee_coin.clone()],
            &holder_keys.party.payment,
            &wire_max,
            holder_keys.party.public().payout_spk.clone(),
            rate,
        )
        .unwrap()
        .expect("alice 17-bit max-cap sweep must succeed");
        assert_eq!(alice_tx_max.input.len(), 18);
        assert!(Runestone::decipher(&alice_tx_max).is_none());
        let sim_amax = Runestone::simulate(&alice_tx_max, &BTreeMap::from([(rune.id, cap_subunits)])).unwrap();
        assert_eq!(sim_amax[0].get(&rune.id), Some(&cap_subunits));

        // 4. Contested `success` payout (Hub proves b' = 5_001 against cheating Alice):
        // Alice sweeps 5_001 units + Hub sweeps 126_070 units -> exact cap, zero burn.
        let alloc_succ = payout_alloc(success);
        let b_prime: u32 = 5_001;
        let alice_s = babe.core().owned(success, &hub_keys.public().b_key, Role::Hub, Word::new(b_prime), Role::User).unwrap();
        let hub_s = babe.core().owned(success, &hub_keys.public().b_key, Role::Hub, Word::new(b_prime), Role::Hub).unwrap();
        let a_sub = sum_owned_subunits(&alloc_succ, &alice_s);
        let h_sub = sum_owned_subunits(&alloc_succ, &hub_s);
        assert_eq!(a_sub, rune.subunits(b_prime).unwrap());
        assert_eq!(h_sub, rune.subunits(cap - b_prime).unwrap());
        assert_eq!(a_sub + h_sub, cap_subunits);
        let wire_bp = HubProves::b_wire(&hub_keys.b.sign(&b_prime.to_be_bytes()).unwrap());
        let (hub_tx_s, _, _) = crate::dispute::build_runes_sweep_unsigned(
            &hub_s,
            &[],
            &[hub_extra_coin],
            &hub_keys.party.payment,
            &wire_bp,
            hub_keys.party.public().payout_spk.clone(),
            rate,
        )
        .unwrap()
        .expect("hub contested sweep must succeed");
        assert_eq!(hub_tx_s.input.len(), hub_s.len() + 1);
        assert_eq!(hub_tx_s.output.len(), 2);
        assert_eq!(hub_tx_s.output[0].value, Amount::from_sat(330));
    }
}
