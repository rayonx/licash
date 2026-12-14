//! The holder garbles, the hub chooses and proves. A driver first persists
//! every `Keep` artifact, then state, then sends, signatures, or broadcasts.
use anyhow::{bail, ensure, Context as _, Result};
use licash::{
    base::{Base, ChainTerms, Close, Fees, GraphTerms, Limits, Parts, Recipe},
    chain::Checkpoint,
    note::Keyset,
    rune::{Artifact, RuneTerms, Runestone},
    spend::ChainProfile,
};
use lichen_babe::{
    opening::{self as cut, Garbler},
    reveal::{check_presigs, points},
    setup::{Hash, Instance},
};
use lichen_btc::bitcoin::{
    consensus::serialize,
    hashes::Hash as _,
    secp256k1::{Message, Secp256k1, XOnlyPublicKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot, OutPoint, ScriptBuf, Transaction, TxOut, Txid, Witness,
};
use lichen_contract::{sig_name, sign_all, PartyPubKeys, Presign};
use rand_core::{OsRng, RngCore};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use crate::{
    graph::{self, contract_output, HolderPub, HubProves, HubPub, FUNDING_VOUT},
    keys::{HolderKeys, HubKeys},
    wire::{self, Envelope, Kind},
    MAX_INSTANCES,
};

mod fate;
mod state;
pub use crate::garbling::{GarbleSpec, Mismatch};

/// `f` on `0..n`, across the machine's cores; one after another where
/// there are no threads (a browser's worker).
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
use lichen_babe::setup::par;
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
fn par<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    (0..n).map(f).collect()
}
pub use fate::{Fate, Funding, Spent};
pub use graph::journal;
pub use state::{risc_zero, Peek};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust {
    pub program: [u8; 32],
    /// The digest of the Groth16 setup its proofs verify under
    /// ([`licash::base::Recipe::setup`]): SP1's public one
    /// (`lichen_babe::sp1::setup_digest`), or [`MOCK_SETUP`].
    pub setup: [u8; 32],
    pub mock: bool,
    /// Whether its program decides the compact filing
    /// ([`licash::recovery::Format`]), which a contract of graph id
    /// [`licash::recovery::COMPACT_FROM`] on files: under one that doesn't,
    /// her claim would decode to nothing, and be owed nothing.
    pub compact: bool,
    /// Whether its program decides the lean filing
    /// ([`licash::recovery::Format::Lean`]), which a contract of graph id
    /// [`licash::recovery::LEAN_FROM`] on files, and judges item by item: one
    /// that doesn't would owe her claim nothing, or the Hub could not prove
    /// it owed less. A program that does decides the compact one too.
    pub lean: bool,
    /// The chain program whose receipts its statement verifies, if it reads
    /// a contract's exit through the hub's header chain
    /// ([`licash::recovery::chained`]), which a contract of graph id
    /// [`licash::recovery::CHAINED_FROM`] on does: under one that doesn't, it
    /// would read no exit, and the hub could not prove her claim owed less.
    /// A program that does decides the lean filing too.
    pub chained: Option<[u8; 32]>,
    /// Whether its statement leaves a claim of the same contract no
    /// evidence against another ([`licash::recovery::own_claims_void`]),
    /// which a contract of graph id [`licash::recovery::OWN_CLAIMS_FROM`] on
    /// does: under one that doesn't, her claim made again in place of one
    /// before would be owed less by the notes both hold. A program that
    /// does reads the exit on the header chain too.
    pub own_claims: bool,
    /// Whether its statement reads her claim and the hub's disclosure from
    /// envelopes in their spends' witnesses ([`licash::recovery::leaf_carried`]),
    /// which a contract of graph id [`licash::recovery::LEAF_FROM`] on
    /// carries them in: under one that doesn't, it would read no claim of
    /// hers. A program that does decides what [`Self::own_claims`] says too.
    pub leaf: bool,
    /// Whether its statement owes her claim nothing by her signature on
    /// another `E` under her request's one-time key
    /// ([`licash::recovery::two_claims_void`]), which a contract of graph id
    /// [`licash::recovery::PI1_ALONE_FROM`] on does: under one that doesn't,
    /// it would refuse the hub's input of one, and the hub could not prove
    /// what it answered her other request. A program that does reads the
    /// leaf envelopes too.
    pub two_claims: bool,
    /// Whether its statement counts the hub's disclosure only within the
    /// publication window after its response
    /// ([`licash::recovery::disclose_by`]), which a contract of graph id
    /// [`licash::recovery::DISCLOSE_BY_FROM`] on does: under one that
    /// doesn't, the hub could void her refund disclosing until its assert
    /// window ends, past what a party forcing a preimage out of it waits.
    /// A program that does owes nothing to a claim signed twice too.
    pub disclose_by: bool,
    /// Whether its program reads a Base of the slim graph
    /// ([`licash::recovery::reserve_free`]): of no reserve of hers and no
    /// default close, which a contract of graph id
    /// [`licash::recovery::SLIM_FROM`] on has. One that doesn't would refuse
    /// its Base as without a reserve, and could prove nothing of it. The
    /// hub signs π1 with a Winternitz key and the payouts have no `equiv_b`
    /// leaf there too, which the program does not see. A program that does
    /// decides what [`Self::disclose_by`] says too.
    pub slim: bool,
    /// Whether its program reads spends of up to 64 outputs a branch and
    /// the transaction locks ([`licash::recovery::tx_locks`]) of a contract
    /// of graph id [`licash::recovery::TX_LOCK_FROM`] on: one that doesn't
    /// would refuse their Base's claims, or owe a conflicting claim of a
    /// lock all it asks. A program that does decides what [`Self::slim`]
    /// says too.
    pub tx_locks: bool,
    /// Whether its program reads point locks
    /// ([`licash::recovery::point_locks`]), paid by the scalar of a point, of
    /// a contract of graph id [`licash::recovery::POINT_LOCKS_FROM`] on: one
    /// that doesn't would refuse their Base's claims, or owe a lock of a
    /// point nothing it all. A program that does decides what
    /// [`Self::tx_locks`] says too.
    pub point_locks: bool,
    /// The program of the graphs before [`licash::recovery::TX_LOCK_FROM`],
    /// where it is not [`Self::program`]: contracts open under the program
    /// they opened under, so a party that opens contracts of both holds
    /// both ([`Trust::program_for`]).
    pub before: Option<[u8; 32]>,
    /// The program of the graphs from [`licash::recovery::TX_LOCK_FROM`]
    /// before [`licash::recovery::POINT_LOCKS_FROM`], where it is not
    /// [`Self::program`], as [`Self::before`] says of the graphs before.
    pub before_points: Option<[u8; 32]>,
}
/// The chain program a mock statement reads the exit through: none runs,
/// the hub makes each receipt's journal itself and a mock proof binds it.
pub const MOCK_CHAIN: [u8; 32] = [12; 32];
/// The setup a mock statement's Base names: no Groth16 key, a mock proof
/// is anyone's ([`lichen_babe::statement::Kind::Mock`]).
pub const MOCK_SETUP: [u8; 32] = [13; 32];

impl Trust {
    /// Regtest's: decides every graph signet's program does, proven by
    /// mock proofs alone.
    pub fn mock() -> Self {
        Self {
            program: [11; 32],
            setup: MOCK_SETUP,
            mock: true,
            compact: true,
            lean: true,
            chained: Some(MOCK_CHAIN),
            own_claims: true,
            leaf: true,
            two_claims: true,
            disclose_by: true,
            slim: true,
            tx_locks: true,
            point_locks: true,
            before: None,
            before_points: None,
        }
    }

    /// The program a contract of graph id `graph` opens under and is
    /// proven with: [`Self::before`] below [`licash::recovery::TX_LOCK_FROM`]
    /// and [`Self::before_points`] below
    /// [`licash::recovery::POINT_LOCKS_FROM`] where there is one, else
    /// [`Self::program`].
    pub fn program_for(&self, graph: u32) -> [u8; 32] {
        let earlier = if !licash::recovery::tx_locks(graph) {
            self.before
        } else if !licash::recovery::point_locks(graph) {
            self.before_points
        } else {
            None
        };
        earlier.unwrap_or(self.program)
    }
}
#[derive(Clone, Copy)]
pub struct Context {
    pub tip: u32,
    pub trust: Trust,
}

impl Context {
    /// That `base` names the program this party trusts for its graph and
    /// the setup its `open` chose ([`Base::check`]).
    fn check_base(&self, base: &Base, open: &wire::Open) -> Result<()> {
        let program = self.trust.program_for(base.parts().graph.id);
        Ok(base.check(&program, &setup_of(open, &self.trust), self.tip)?)
    }
}

pub enum Input {
    Message(Vec<u8>),
    Funded {
        funding: Transaction,
        prevouts: Vec<TxOut>,
    },
    Signed(Transaction),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    Send(Vec<u8>),
    Serve {
        i: u32,
    },
    Keep {
        i: u32,
        bytes: Vec<u8>,
    },
    Fund {
        deposit: OutPoint,
        coin: TxOut,
        outputs: Vec<TxOut>,
    },
    Sign {
        funding: Transaction,
        prevouts: Vec<TxOut>,
        inputs: Vec<usize>,
    },
    Broadcast(Transaction),
}
fn send(graph: u32, id: [u8; 32], kind: Kind, body: Vec<u8>) -> Out {
    Out::Send(Envelope { id, kind, body }.to_bytes_for(graph))
}
fn same_kind(mock: bool, ctx: &Context) -> Result<()> {
    ensure!(
        mock == ctx.trust.mock,
        "mock and genuine proof trust differ"
    );
    Ok(())
}

#[derive(Clone, Debug)]
pub struct Quote {
    pub keyset: Keyset,
    pub cap: u32,
    pub graph: GraphTerms,
    pub recipe: Recipe,
    pub chain: ChainTerms,
    pub limits: Limits,
    pub fees: Fees,
    pub rune: Option<RuneTerms>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floors {
    pub challenge_window: u16,
    /// Her window to contest a response: as long as she has to challenge
    /// a false assertion, for it is the same duty to be online.
    pub contest_window: u16,
    pub publication_window: u16,
    pub to_self_delay: u16,
    pub funding_depth: u32,
    pub work_depth: u32,
    /// The rate in sat per 1,000 vB her reserve must afford a forced close
    /// of the most notes a claim files ([`crate::reserve`]); none asked on
    /// the test networks, whose fees are what they are.
    pub reserve_rate: u64,
}
impl Floors {
    pub fn of(profile: ChainProfile) -> Self {
        let (challenge_window, publication_window, to_self_delay, funding_depth, work_depth) =
            match profile {
                ChainProfile::Core30DefaultRegtest => (6, 6, 6, 1, 1),
                // Mainnet's hub decides on her request and publication 6
                // deep: a reorganization deeper may mine her other request
                // (its txid the same, signing another b or E) under a
                // response the hub signed for the first, whose proof then
                // fails.
                ChainProfile::Core30Mainnet => (144, 6, 144, 6, 6),
                // Counted in blocks, the same on every network that is not
                // regtest: Mutinynet's blocks are 20 times as quick, which
                // is for its tests to meet reorganizations with.
                ChainProfile::Core30Signet | ChainProfile::Mutinynet => (144, 6, 144, 3, 6),
            };
        // Mainnet: 3 sat/vB, so that a forced close of the filing at its
        // widest gets confirmed in a fee market short of a spike: of a
        // contract carrying it in leaf envelopes, some 25,000 sat of hers
        // (`crate::reserve::reserve_for`). A bug or a wrong estimate can
        // spend no more than the reserve in any case.
        let reserve_rate = match profile {
            ChainProfile::Core30Mainnet => 3_000,
            _ => 0,
        };
        Self {
            challenge_window,
            contest_window: challenge_window,
            publication_window,
            to_self_delay,
            funding_depth,
            work_depth,
            reserve_rate,
        }
    }
}
/// A week of Bitcoin's blocks: the longest any window or delay of a
/// contract may be ([`Ceilings`]).
pub const WEEK: u16 = 1_008;

/// The most blocks of work a contract's statement may read beyond its
/// network's floor, which lengthen its assertion window as much: a day's.
pub const MAX_EXTRA_WORK: u16 = 144;

/// The longest the windows and delays of a quote may be, in blocks. Each
/// hub chooses its own, at least its network's [`Floors`]: a hub that may
/// be down a while asks longer ones to be sure to respond and prove in,
/// one always up shorter ones, which recover her sooner. Past these, a
/// recovery without the hub would keep her waiting too long whatever it
/// asks, and she refuses the quote.
///
/// [`Quote::check`] holds an opening to them as its state loads too,
/// before it is funded (the holder's, and the hub's before it signs): never
/// lower them past what a released hub quotes, or openings under way on
/// its terms would be stranded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ceilings {
    /// Every window and delay but the assertion's: a week, on every
    /// network, as all of them are counted in blocks.
    pub window: u16,
    /// The assertion window: a week of the network's time to prove in,
    /// the one window counted in time (Mutinynet's blocks are 20 times as
    /// quick), and the work buried on the response, up to its floor and
    /// [`MAX_EXTRA_WORK`] more.
    pub assert_window: u16,
}
impl Ceilings {
    pub fn of(profile: ChainProfile) -> Self {
        let quicker = profile.blocks_a_day() / ChainProfile::Core30Mainnet.blocks_a_day();
        let work = Floors::of(profile).work_depth + u32::from(MAX_EXTRA_WORK);
        let assert_window = u32::from(WEEK) * quicker.max(1) + work;
        Self {
            window: WEEK,
            assert_window: u16::try_from(assert_window).unwrap_or(u16::MAX),
        }
    }
}
impl Quote {
    pub fn from_base(base: &Base) -> Self {
        let p = base.parts();
        Self {
            keyset: p.keyset.clone(),
            cap: p.cap,
            graph: p.graph.clone(),
            recipe: p.recipe.clone(),
            chain: p.chain.clone(),
            limits: p.limits.clone(),
            fees: p.fees.clone(),
            rune: p.rune,
        }
    }
    pub fn check(&self, profile: ChainProfile) -> Result<()> {
        let f = Floors::of(profile);
        ensure!(
            self.graph.challenge_window >= f.challenge_window,
            "challenge window below floor"
        );
        ensure!(
            self.graph.contest_window >= f.contest_window,
            "contest window below floor"
        );
        ensure!(
            self.graph.publication_window >= f.publication_window,
            "publication window below floor"
        );
        ensure!(
            self.graph.to_self_delay >= f.to_self_delay,
            "funding delay below floor"
        );
        ensure!(
            self.chain.funding_depth >= f.funding_depth,
            "funding depth below floor"
        );
        ensure!(
            self.chain.work_depth >= f.work_depth,
            "work depth below floor"
        );
        let c = Ceilings::of(profile);
        let g = &self.graph;
        for (what, blocks) in [
            ("response window", g.response_window),
            ("publication window", g.publication_window),
            ("contest window", g.contest_window),
            ("challenge window", g.challenge_window),
            ("answer window", g.answer_window),
            ("funding delay", g.to_self_delay),
            ("delay", g.delta),
            ("delay", g.delta_prime),
        ] {
            ensure!(
                blocks <= c.window,
                "a {what} of {blocks} blocks, longer than {} at most",
                c.window
            );
        }
        ensure!(
            g.assert_window <= c.assert_window,
            "an assert window of {} blocks, longer than {} at most",
            g.assert_window,
            c.assert_window
        );
        ensure!(
            self.recipe.instances <= MAX_INSTANCES,
            "too many garbled instances"
        );
        // None of hers to afford it from the slim graph on: her forced close
        // is paid from coins of her own ([`licash::recovery::reserve_free`]).
        ensure!(
            !licash::recovery::reserve_free(g.id) || g.reserve_alice == 0,
            "a reserve of hers of {} sat in a graph of id {}, which has none",
            g.reserve_alice,
            g.id
        );
        let afforded = crate::reserve::affordable_rate_at_most(&self.graph);
        ensure!(
            licash::recovery::reserve_free(g.id) || afforded >= f.reserve_rate,
            "her reserve affords a forced close {:.1} sat/vB, not {:.1} at least",
            afforded as f64 / 1_000.0,
            f.reserve_rate as f64 / 1_000.0
        );
        if let Some(rune) = self.rune {
            ensure!(
                licash::recovery::runes(g.id),
                "runes quote requires graph id >= {}, got {}",
                licash::recovery::RUNES_FROM,
                g.id
            );
            rune.validate()?;
            rune.subunits(self.cap)?;
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub lock: u32,
    pub response_window: u16,
}
impl Bounds {
    pub fn check(&self, wanted: &wire::Wanted, tip: u32) -> Result<()> {
        let lock = wanted.close_height.saturating_sub(tip);
        ensure!(
            lock <= self.lock,
            "collateral locked {lock} blocks, not {} at most",
            self.lock
        );
        ensure!(
            wanted.response_window >= self.response_window,
            "a response window of {} blocks, not {} at least",
            wanted.response_window,
            self.response_window
        );
        Ok(())
    }
}
fn offer(
    quote: &Quote,
    id: [u8; 32],
    open: &wire::Open,
    trust: &Trust,
    checkpoint: &Checkpoint,
    hub: licash::base::Party,
) -> Result<Base> {
    let mut graph = quote.graph.clone();
    graph.request_height = open.wanted.request_height;
    graph.close_height = open.wanted.close_height;
    graph.response_window = open.wanted.response_window;
    let mut recipe = quote.recipe.clone();
    recipe.program = trust.program_for(graph.id);
    recipe.setup = setup_of(open, trust);
    let mut chain = quote.chain.clone();
    chain.checkpoint = checkpoint.clone();
    ensure!(
        graph.deposit_units > 0,
        "her part of the contract is funded: a quote of none opens nothing"
    );
    check_funded(&open.funded.outputs, &quote.limits, graph.deposit_units)?;
    Ok(Base::new(Parts {
        nonce: id,
        holder_wots: open.request_keys,
        funded: licash::spend::funded_root(&open.funded.outputs)?,
        claim_key: open.claim_key.serialize(),
        keyset: quote.keyset.clone(),
        deposit: serialize(&open.deposit).try_into().expect("outpoint"),
        cap: quote.cap,
        parties: [graph::party(&open.party), hub],
        graph,
        recipe,
        chain,
        limits: quote.limits.clone(),
        fees: quote.fees.clone(),
        close: Close {
            script: open.close.script.to_bytes(),
            fee: open.close.fee,
        },
        rune: quote.rune,
    })?)
}

/// The outputs she funds her part with: commitments to notes of the
/// keyset, each naming its amount, at most as many as one claim can hold,
/// worth exactly her part, `units` whole satoshis.
fn check_funded(
    outputs: &[licash::spend::FundedOutput],
    limits: &licash::base::Limits,
    units: u32,
) -> Result<()> {
    let most = licash::claim::MAX_ITEMS.min(limits.max_authorizations as usize);
    ensure!(
        !outputs.is_empty() && outputs.len() <= most,
        "{} funded outputs, not 1 to {most}",
        outputs.len()
    );
    let mut worth = licash::amount::Msat::ZERO;
    for output in outputs {
        worth = worth
            .checked_add(output.amount())
            .context("funded outputs overflow")?;
    }
    ensure!(
        licash::amount::Msat::from_sat(u64::from(units)) == Some(worth),
        "funded outputs worth {worth}, not her part of {units} sat"
    );
    Ok(())
}

fn segwit(script: &ScriptBuf) -> bool {
    script.is_p2wpkh() || script.is_p2wsh() || script.is_p2tr()
}
/// What her deposit pays: her reserve, the fee, and her part of the
/// contract, which the Hub issues back to her as notes. Her coin pays no
/// more: it is spent whole, and what is left of it is below dust.
fn price(g: &GraphTerms, f: &Fees) -> Result<u64> {
    g.reserve_alice
        .checked_add(f.opening_fee_quote)
        .and_then(|p| p.checked_add(u64::from(g.deposit_units)))
        .context("price overflow")
}
fn price_for(g: &GraphTerms, f: &Fees, rune: Option<RuneTerms>) -> Result<u64> {
    if rune.is_some() {
        g.reserve_alice
            .checked_add(f.opening_fee_quote.max(g.dust))
            .context("price overflow")
    } else {
        price(g, f)
    }
}
#[cfg(test)]
fn check_deposit(open: &wire::Open, g: &GraphTerms, f: &Fees) -> Result<()> {
    check_deposit_for(open, g, f, None)
}
fn check_deposit_for(
    open: &wire::Open,
    g: &GraphTerms,
    f: &Fees,
    rune: Option<RuneTerms>,
) -> Result<()> {
    ensure!(open.coin.script_pubkey.is_p2tr(), "deposit must be taproot");
    ensure!(
        segwit(&open.party.payout_spk),
        "the holder's payout must be native segwit"
    );
    let left = open
        .coin
        .value
        .to_sat()
        .checked_sub(price_for(g, f, rune)?)
        .context("deposit below price")?;
    // No change comes back to her: the coin pays the price and, in her part
    // of the contract, all it can, so that what is left is no output's worth.
    ensure!(
        left < g.dust,
        "deposit cannot be absorbed by this contract: {left} sat of it beyond the price, \
         not below dust"
    );
    Ok(())
}
fn at(funding: &Transaction, deposit: OutPoint) -> usize {
    funding
        .input
        .iter()
        .position(|i| i.previous_output == deposit)
        .expect("checked deposit")
}
fn unsigned(tx: &Transaction) -> Result<()> {
    ensure!(
        !tx.input.is_empty()
            && tx
                .input
                .iter()
                .all(|i| i.script_sig.is_empty() && i.witness.is_empty()),
        "F must be unsigned"
    );
    Ok(())
}
fn whole(funding: &Transaction, signed: &Transaction) -> Result<()> {
    ensure!(
        funding.compute_txid() == signed.compute_txid()
            && funding.input.len() == signed.input.len(),
        "another F signed"
    );
    ensure!(
        signed
            .input
            .iter()
            .all(|i| i.script_sig.is_empty() && !i.witness.is_empty()),
        "F not wholly signed"
    );
    Ok(())
}
/// Whether every input of `tx` is signed.
fn wholly_signed(tx: &Transaction) -> bool {
    tx.input.iter().all(|i| !i.witness.is_empty())
}
/// `funding` with her deposit's input, at `deposit`, signed by `witness`,
/// checked; the hub's inputs as they are in `funding`.
fn with_deposit(
    funding: &Transaction,
    witness: &Witness,
    deposit: usize,
    prevouts: &[TxOut],
) -> Result<Transaction> {
    ensure!(!witness.is_empty(), "her deposit unsigned");
    let mut f = funding.clone();
    f.input[deposit].witness = witness.clone();
    check_key_spend(&f, deposit, prevouts)?;
    Ok(f)
}
/// Whether `tx` is F with the hub's inputs signed and her deposit's, at
/// `deposit`, not.
fn hub_signed(funding: &Transaction, tx: &Transaction, deposit: usize) -> Result<()> {
    ensure!(tx.compute_txid() == funding.compute_txid(), "another F");
    ensure!(
        tx.input[deposit].witness.is_empty()
            && tx
                .input
                .iter()
                .enumerate()
                .all(|(i, input)| input.script_sig.is_empty()
                    && (i == deposit || !input.witness.is_empty())),
        "hub inputs not signed"
    );
    Ok(())
}
fn complete_deposit(
    signed: &Transaction,
    supplied: &Transaction,
    deposit: usize,
    prevouts: &[TxOut],
) -> Result<Transaction> {
    ensure!(
        signed.compute_txid() == supplied.compute_txid(),
        "another F"
    );
    let mut complete = signed.clone();
    complete.input[deposit].witness = supplied.input[deposit].witness.clone();
    whole(signed, &complete)?;
    check_key_spend(&complete, deposit, prevouts)?;
    Ok(complete)
}
fn check_funds(
    base: &Base,
    open: &wire::Open,
    funding: &Transaction,
    prevouts: &[TxOut],
    output: &TxOut,
) -> Result<()> {
    unsigned(funding)?;
    ensure!(
        prevouts.len() == funding.input.len(),
        "prevout count differs"
    );
    let mut seen = HashSet::new();
    for (input, coin) in funding.input.iter().zip(prevouts) {
        ensure!(
            seen.insert(input.previous_output),
            "duplicate funding input"
        );
        ensure!(segwit(&coin.script_pubkey), "non-segwit funding input");
        ensure!(
            input.previous_output != open.deposit || *coin == open.coin,
            "another deposit coin"
        );
    }
    ensure!(seen.contains(&open.deposit), "F omits deposit");
    ensure!(
        funding.output.first() == Some(output),
        "contract must be F:0"
    );
    ensure!(
        funding
            .output
            .iter()
            .filter(|o| o.script_pubkey == output.script_pubkey)
            .count()
            == 1,
        "contract paid more than once"
    );
    let sum = |outputs: &[TxOut]| {
        outputs.iter().try_fold(0u64, |s, o| {
            s.checked_add(o.value.to_sat()).context("value overflow")
        })
    };
    let fee = sum(prevouts)?
        .checked_sub(sum(&funding.output)?)
        .context("F creates money")?;
    // Unsigned virtual size is a conservative lower bound. The driver can
    // select a lower fee, never charge more than this bound.
    let max = base
        .parts()
        .fees
        .max_rate_sat_per_kvb
        .checked_mul(funding.vsize() as u64)
        .context("fee overflow")?
        / 1000;
    ensure!(fee <= max, "F exceeds fee ceiling");
    if let Some(rt) = base.parts().rune {
        let cap_subunits = rt.subunits(base.parts().pool()?)?;
        match Runestone::decipher(funding) {
            Some(Artifact::Runestone(rs)) => {
                let allocated: u128 = rs
                    .edicts
                    .iter()
                    .filter(|e| e.id == rt.id && e.output == FUNDING_VOUT)
                    .try_fold(0u128, |acc, e| acc.checked_add(e.amount))
                    .context("funding runestone edict overflow")?;
                let sends_all_to_contract = rs
                    .edicts
                    .iter()
                    .any(|e| e.id == rt.id && e.amount == 0 && e.output == FUNDING_VOUT)
                    || (allocated == 0 && rs.pointer == Some(FUNDING_VOUT));
                ensure!(
                    allocated == cap_subunits || sends_all_to_contract,
                    "funding runestone allocates {allocated} subunits of {} to F:0, expected {cap_subunits}",
                    rt.id
                );
            }
            Some(Artifact::Cenotaph(flaws)) => {
                bail!("funding transaction is a Runes cenotaph: {flaws:?}");
            }
            None => {
                bail!("runes funding transaction is missing a Runestone");
            }
        }
    }
    Ok(())
}
fn check_key_spend(funding: &Transaction, index: usize, prevouts: &[TxOut]) -> Result<()> {
    let script = prevouts[index].script_pubkey.as_bytes();
    ensure!(
        prevouts[index].script_pubkey.is_p2tr(),
        "deposit not taproot"
    );
    let key = XOnlyPublicKey::from_slice(&script[2..])?;
    let witness = &funding.input[index].witness;
    ensure!(witness.len() == 1, "deposit must use key path");
    let sig = taproot::Signature::from_slice(&witness[0])?;
    ensure!(
        matches!(
            sig.sighash_type,
            TapSighashType::Default | TapSighashType::All
        ),
        "deposit signature omits inputs"
    );
    let hash = SighashCache::new(funding).taproot_key_spend_signature_hash(
        index,
        &Prevouts::All(prevouts),
        sig.sighash_type,
    )?;
    Secp256k1::verification_only().verify_schnorr(
        &sig.signature,
        &Message::from_digest(hash.to_byte_array()),
        &key,
    )?;
    Ok(())
}
fn check_sigs(
    set: &[Presign],
    pk: &XOnlyPublicKey,
    sigs: &HashMap<String, Vec<u8>>,
    skip: impl Fn(&str) -> bool,
) -> Result<()> {
    let mut expected = 0;
    for p in set {
        for i in 0..p.inputs() {
            let name = sig_name(&p.name, i);
            if skip(&name) {
                continue;
            }
            expected += 1;
            p.verify_input(
                pk,
                i,
                sigs.get(&name)
                    .with_context(|| format!("missing {name} signature"))?,
            )?;
        }
    }
    ensure!(sigs.len() == expected, "unexpected signatures");
    Ok(())
}
fn check_kept(kept: &[u32], base: &Base) -> Result<()> {
    let r = &base.parts().recipe;
    ensure!(
        kept.len() == r.kept as usize
            && kept.iter().all(|i| *i > 0 && *i <= r.instances as u32)
            && kept.windows(2).all(|v| v[0] < v[1]),
        "invalid kept indices"
    );
    Ok(())
}
fn compile(
    base: &Base,
    holder: &HolderPub,
    hub: &HubPub,
    hmsg: Vec<Hash>,
    funding: &Transaction,
) -> Result<(HubProves, Vec<Presign>)> {
    let babe = graph::build(base, holder, hub, hmsg)?;
    let op = OutPoint {
        txid: funding.compute_txid(),
        vout: FUNDING_VOUT,
    };
    let set = babe.presign(op)?;
    Ok((babe, set))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Phase {
    Started,
    Committed,
    Chosen,
    Consented,
    Signing,
    Funded,
}
impl Phase {
    pub const ALL: [Self; 6] = [
        Self::Started,
        Self::Committed,
        Self::Chosen,
        Self::Consented,
        Self::Signing,
        Self::Funded,
    ];
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum HubPhase {
    Termed,
    Chosen,
    Offered,
    Consented,
    Signed,
    Funded,
}
impl HubPhase {
    pub const ALL: [Self; 6] = [
        Self::Termed,
        Self::Chosen,
        Self::Offered,
        Self::Consented,
        Self::Signed,
        Self::Funded,
    ];
}

pub struct Start {
    pub seed: [u8; 32],
    pub quote: Quote,
    pub checkpoint: Checkpoint,
    pub deposit: OutPoint,
    pub coin: TxOut,
    /// Her wallet's script, which every payout and the default pay her
    /// reserve to: no sweep of hers needed.
    pub payout: ScriptBuf,
    pub wanted: wire::Wanted,
    /// The notes she funds her part of the contract with, worth the
    /// quote's `deposit_units`.
    pub funded: wire::FundedNotes,
    /// Where the default returns her reserve instead of `payout`: the Hub's
    /// deposit that swaps it for notes.
    pub close: wire::CloseOffer,
    /// The key of her own Groth16 setup the contract's proofs are to
    /// verify under, if not SP1's public one ([`wire::Open::setup`]).
    pub setup: Option<Arc<lichen_babe::sp1::Key>>,
}

/// The Groth16 setup a contract's proofs verify under, its digest: her own
/// key's if her Open carries one, else the one trusted.
pub fn setup_of(open: &wire::Open, trust: &Trust) -> [u8; 32] {
    open.setup.as_ref().map_or(trust.setup, |k| k.digest())
}

/// What the holder keeps to play a funded contract. She needs no uploaded
/// instances: her seed rebuilds them, including her challenge secrets.
pub struct Opening {
    pub mock: bool,
    /// Her own key, if the contract's proofs verify under one
    /// ([`wire::Open::setup`]).
    pub setup: Option<Arc<lichen_babe::sp1::Key>>,
    pub base: Base,
    pub babe: HubProves,
    pub set: Vec<Presign>,
    pub hub: HubPub,
    pub holder: HolderPub,
    pub kept: Vec<u32>,
    pub offer: wire::Offer,
    pub consent: wire::Consent,
    pub funding: Transaction,
    /// What she funded of it herself.
    pub funded: Option<wire::FundedNotes>,
}
pub struct HubOpening {
    pub mock: bool,
    /// Her own key, if the contract's proofs verify under one
    /// ([`wire::Open::setup`]).
    pub setup: Option<Arc<lichen_babe::sp1::Key>>,
    pub base: Base,
    pub babe: HubProves,
    pub set: Vec<Presign>,
    pub hub: HubPub,
    pub holder: HolderPub,
    pub kept: Vec<u32>,
    pub opened: wire::Opened,
    pub offer: wire::Offer,
    pub consent: wire::Consent,
    pub sigs: HashMap<String, Vec<u8>>,
    pub funding: Transaction,
    /// What she funded of it herself: the Hub issues it her.
    pub funded: Option<wire::FundedNotes>,
}

pub struct Holder {
    id: [u8; 32],
    keys: HolderKeys,
    quote: Quote,
    checkpoint: Checkpoint,
    open: wire::Open,
    terms: Option<wire::Terms>,
    commit: Option<wire::Commit>,
    hmsg: Vec<Hash>,
    kept: Option<Vec<u32>>,
    offer: Option<wire::Offer>,
    consent: Option<wire::Consent>,
    signed: Option<Transaction>,
    funded: Option<Transaction>,
    /// The tip as she signed her deposit into F first, before the hub
    /// signed: none if the hub signed first, under version 2.
    signed_at: Option<u32>,
}
/// Where the check of a pool's commitments is made.
#[derive(Clone, Copy)]
enum Spot<'a> {
    /// At the instance a random number names, modulo how many there are,
    /// built here.
    Here(u32),
    /// At instance `.0` (from 1), built elsewhere as `.1`.
    Built(u32, &'a [u8]),
}

impl Holder {
    pub fn start(s: Start, ctx: &Context) -> Result<(Self, Vec<Out>)> {
        Self::start_with_id(s, Base::fresh_nonce(), ctx)
    }
    /// Deterministic IDs are for fixtures only. Reusing a garbler's ID
    /// under another choice can disclose all of its kept secrets.
    #[cfg(test)]
    pub fn with_id(s: Start, id: [u8; 32], ctx: &Context) -> Result<(Self, Vec<Out>)> {
        Self::start_with_id(s, id, ctx)
    }
    fn start_with_id(s: Start, id: [u8; 32], ctx: &Context) -> Result<(Self, Vec<Out>)> {
        s.quote.check(s.checkpoint.profile())?;
        let most = Ceilings::of(s.checkpoint.profile()).window;
        ensure!(
            s.wanted.response_window <= most,
            "a response window of {} blocks, longer than {most} at most",
            s.wanted.response_window
        );
        ensure!(
            licash::recovery::supported(s.quote.graph.id),
            "a graph of id {} carries π2 and π3 on chain, which is no longer built ({} on is)",
            s.quote.graph.id,
            licash::recovery::PI1_ALONE_FROM
        );
        ensure!(
            s.quote.graph.id < licash::recovery::COMPACT_FROM || ctx.trust.compact,
            "a graph of id {} files a compact claim, which the program trusted doesn't decide",
            s.quote.graph.id
        );
        ensure!(
            s.quote.graph.id < licash::recovery::LEAN_FROM || ctx.trust.lean,
            "a graph of id {} files a lean claim, which the program trusted doesn't decide",
            s.quote.graph.id
        );
        ensure!(
            !licash::recovery::chained(s.quote.graph.id) || ctx.trust.chained.is_some(),
            "a graph of id {} reads the exit on the hub's header chain, which the program \
             trusted doesn't",
            s.quote.graph.id
        );
        ensure!(
            licash::recovery::own_claims_void(s.quote.graph.id) || ctx.trust.own_claims,
            "a graph of id {} owes a claim all its notes, though another claim of the contract \
             holds them, which the program trusted doesn't",
            s.quote.graph.id
        );
        ensure!(
            !licash::recovery::leaf_carried(s.quote.graph.id) || ctx.trust.leaf,
            "a graph of id {} carries her claim in a leaf script's envelope, which the program \
             trusted doesn't read",
            s.quote.graph.id
        );
        ensure!(
            !licash::recovery::two_claims_void(s.quote.graph.id) || ctx.trust.two_claims,
            "a graph of id {} owes nothing to a claim whose E she signed twice, which the \
             program trusted doesn't decide",
            s.quote.graph.id
        );
        ensure!(
            !licash::recovery::disclose_by(s.quote.graph.id) || ctx.trust.disclose_by,
            "a graph of id {} counts the hub's disclosure only within the publication window \
             after its response, which the program trusted doesn't",
            s.quote.graph.id
        );
        ensure!(
            !licash::recovery::reserve_free(s.quote.graph.id) || ctx.trust.slim,
            "a graph of id {} has no reserve of hers, which the program trusted doesn't read",
            s.quote.graph.id
        );
        ensure!(
            !licash::recovery::tx_locks(s.quote.graph.id) || ctx.trust.tx_locks,
            "a graph of id {} reads spends of 64 outputs and locks of a transaction, which the \
             program trusted doesn't",
            s.quote.graph.id
        );
        ensure!(
            !licash::recovery::point_locks(s.quote.graph.id) || ctx.trust.point_locks,
            "a graph of id {} reads locks of a point, which the program trusted doesn't",
            s.quote.graph.id
        );
        let g = &s.quote.graph;
        let purse = graph::purse(
            lichen_btc::bitcoin::Amount::from_sat(g.reserve_alice),
            lichen_btc::bitcoin::Amount::from_sat(g.reserve_hub),
            lichen_btc::bitcoin::Amount::from_sat(g.dust),
        );
        ensure!(
            !licash::recovery::leaf_carried(g.id)
                || purse.is_some()
                || licash::recovery::reserve_free(g.id),
            "a graph of id {} commits to her claim from her purse, which its reserves leave \
             her none of",
            g.id
        );
        ensure!(
            !(ctx.trust.mock && s.setup.is_some()),
            "a key of her own under mock trust"
        );
        let keys = HolderKeys::derive(&s.seed, &id);
        let open = wire::Open {
            party: PartyPubKeys {
                payout_spk: s.payout,
                ..keys.party.public()
            },
            claim_key: keys.claim_key(),
            deposit: s.deposit,
            coin: s.coin,
            wanted: s.wanted,
            mock: ctx.trust.mock,
            request_keys: keys.public().request_keys()?.digest(),
            funded: s.funded,
            close: s.close,
            setup: s.setup,
        };
        check_deposit_for(&open, &s.quote.graph, &s.quote.fees, s.quote.rune)?;
        let h = Self {
            id,
            keys,
            quote: s.quote,
            checkpoint: s.checkpoint,
            open,
            terms: None,
            commit: None,
            hmsg: vec![],
            kept: None,
            offer: None,
            consent: None,
            signed: None,
            funded: None,
            signed_at: None,
        };
        let out = h.pending()?;
        Ok((h, out))
    }
    fn expected_base(&self, trust: &Trust, hub: licash::base::Party) -> Result<Base> {
        offer(
            &self.quote,
            self.id,
            &self.open,
            trust,
            &self.checkpoint,
            hub,
        )
    }
    pub fn base(&self) -> Option<&Base> {
        self.terms.as_ref().map(|t| &t.base)
    }
    pub fn id(&self) -> [u8; 32] {
        self.id
    }
    /// What she funds of the contract herself: the notes the Hub issues her
    /// once F confirms, else her claim names.
    pub fn funded_notes(&self) -> Option<&wire::FundedNotes> {
        Some(&self.open.funded)
    }
    fn garbler(&self) -> Result<Arc<Garbler>> {
        let b = self.base().expect("terms first");
        // Made once for the openings being carried on, where it can be.
        if let Ok(spec) = self.garbling_of(b) {
            return Ok(spec.garbler());
        }
        let r = &b.parts().recipe;
        Ok(Arc::new(Garbler::new(
            &self.keys.garbler,
            r.instances as u32,
            r.kept as u32,
            &graph::kind(b, self.open.mock, self.open.setup.as_ref())?,
            &journal(b),
        )))
    }
    fn graph(&self, funding: &Transaction) -> Result<(HubProves, Vec<Presign>)> {
        let t = self.terms.as_ref().context("no terms")?;
        let kept = self.kept.as_ref().context("no choice")?;
        compile(
            &t.base,
            &self.keys.public(),
            &t.hub,
            kept.iter().map(|i| self.hmsg[*i as usize - 1]).collect(),
            funding,
        )
    }
    pub fn phase(&self) -> Phase {
        if self.funded.is_some() {
            Phase::Funded
        } else if self.signed.is_some() {
            Phase::Signing
        } else if self.consent.is_some() {
            Phase::Consented
        } else if self.kept.is_some() {
            Phase::Chosen
        } else if self.commit.is_some() {
            Phase::Committed
        } else {
            Phase::Started
        }
    }
    pub fn abandonable(&self) -> bool {
        self.phase() < Phase::Funded
    }
    pub fn deposit(&self) -> OutPoint {
        self.open.deposit
    }
    pub fn funding_tx(&self) -> Option<&Transaction> {
        self.funded
            .as_ref()
            .or(self.signed.as_ref())
            .or(self.offer.as_ref().map(|o| &o.funding))
    }
    pub fn pending(&self) -> Result<Vec<Out>> {
        let g = self.quote.graph.id;
        Ok(match self.phase() {
            Phase::Started => vec![send(g, self.id, Kind::Open, self.open.encode())],
            Phase::Committed => vec![send(
                g,
                self.id,
                Kind::Commit,
                self.commit.as_ref().unwrap().encode(),
            )],
            Phase::Chosen => {
                let kept = self.kept.as_ref().unwrap();
                let mut out = vec![send(
                    g,
                    self.id,
                    Kind::Opened,
                    wire::Opened {
                        opened: self.garbler()?.open(kept)?,
                    }
                    .encode(),
                )];
                out.extend(kept.iter().map(|i| Out::Serve { i: *i }));
                out
            }
            // She signs her deposit into F first: the hub signs its inputs
            // only once it holds the whole F, which it broadcasts.
            Phase::Consented => {
                let o = self.offer.as_ref().unwrap();
                vec![Out::Sign {
                    funding: o.funding.clone(),
                    prevouts: o.prevouts.clone(),
                    inputs: vec![at(&o.funding, self.deposit())],
                }]
            }
            // Only an opening the hub signed first, under version 2.
            Phase::Signing => {
                let o = self.offer.as_ref().unwrap();
                vec![Out::Sign {
                    funding: self.signed.as_ref().unwrap().clone(),
                    prevouts: o.prevouts.clone(),
                    inputs: vec![at(&o.funding, self.deposit())],
                }]
            }
            // Her consent, her deposit signed, until the hub answers F
            // whole; then F, as a hub that signed first awaits it.
            Phase::Funded => {
                let funded = self.funded.as_ref().unwrap();
                match wholly_signed(funded) {
                    true => vec![send(
                        g,
                        self.id,
                        Kind::Funded,
                        wire::Funded {
                            funding: funded.clone(),
                        }
                        .encode(),
                    )],
                    false => vec![send(
                        g,
                        self.id,
                        Kind::Consent,
                        self.consent.as_ref().unwrap().encode(),
                    )],
                }
            }
        })
    }
    /// Whether F is signed whole, as the hub answered it: else she holds
    /// it with her deposit signed alone, which the hub may complete.
    pub fn wholly_funded(&self) -> bool {
        self.funded.as_ref().is_some_and(wholly_signed)
    }
    /// The tip as she signed her deposit into F, if she signed it first.
    pub fn signed_at(&self) -> Option<u32> {
        self.signed_at
    }
    pub fn instance(&self, i: u32) -> Result<Vec<u8>> {
        ensure!(
            self.kept.as_ref().is_some_and(|k| k.contains(&i)),
            "instance not kept"
        );
        let built = self.garbler()?.instance(i);
        // Built anyway: what she uploads is what she committed to.
        self.check_committed(i, &built)?;
        Ok(built.to_bytes())
    }
    /// Whether `bytes`, built elsewhere ([`Holder::instance_garbling`]), are
    /// instance `i` as she committed to it: its commitment and hashlock the
    /// pair she sent and keeps. A kept instance not so is one her challenge
    /// could not use.
    pub fn check_instance(&self, i: u32, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.kept.as_ref().is_some_and(|k| k.contains(&i)),
            "instance not kept"
        );
        let built = Instance::from_bytes(bytes).context("not an instance")?;
        self.check_committed(i, &built)
    }
    fn check_committed(&self, i: u32, built: &Instance) -> Result<()> {
        let committed = self.commit.as_ref().context("no commitment")?;
        let k = (i as usize).wrapping_sub(1);
        ensure!(
            committed.commitments.get(k) == Some(&built.commitment())
                && self.hmsg.get(k) == Some(&built.hmsg),
            "instance {i} is not the one she committed to"
        );
        Ok(())
    }
    /// What another worker builds instance `i` from, as [`Holder::instance`]
    /// would build it here.
    pub fn instance_garbling(&self, i: u32) -> Result<GarbleSpec> {
        ensure!(
            self.kept.as_ref().is_some_and(|k| k.contains(&i)),
            "instance not kept"
        );
        self.garbling_of(self.base().expect("terms first"))
    }
    /// What another worker builds her commitments from, if `input` is the
    /// terms that start them: for [`Holder::step_with`] to be given them.
    /// None for any other input, and for terms already taken.
    pub fn terms_garbling(&self, input: &Input, ctx: &Context) -> Result<Option<GarbleSpec>> {
        same_kind(self.open.mock, ctx)?;
        let Input::Message(bytes) = input else {
            return Ok(None);
        };
        let m = Envelope::from_bytes_for(bytes, self.quote.graph.id)?;
        if m.kind != Kind::Terms || m.id != self.id || self.terms.is_some() {
            return Ok(None);
        }
        ensure!(self.phase() == Phase::Started, "terms out of order");
        let t = wire::Terms::decode(&m.body)?;
        self.check_terms(&t, ctx)?;
        self.garbling_of(&t.base).map(Some)
    }
    fn garbling_of(&self, b: &Base) -> Result<GarbleSpec> {
        let r = &b.parts().recipe;
        GarbleSpec::new(
            self.keys.garbler_bytes,
            r.instances as u32,
            r.kept as u32,
            &graph::kind(b, self.open.mock, self.open.setup.as_ref())?,
            &journal(b),
        )
    }
    pub fn step(&mut self, input: Input, ctx: &Context) -> Result<Vec<Out>> {
        self.step_with(input, ctx, None)
    }
    /// [`Holder::step`], with the pairs of commitment and hashlock of every
    /// instance, in order, if another worker built them
    /// ([`Holder::terms_garbling`]): the terms' step takes them as built.
    ///
    /// The pairs are checked at one instance, chosen at random and built
    /// here: a pool that is wrong throughout ends in [`Mismatch`] before
    /// anything is committed. (A single wrong one passes by chance, and is
    /// found when it is served: [`Holder::check_instance`].)
    pub fn step_with(
        &mut self,
        input: Input,
        ctx: &Context,
        commitments: Option<Vec<(Hash, Hash)>>,
    ) -> Result<Vec<Out>> {
        self.step_checked(input, ctx, commitments, OsRng.next_u32())
    }
    /// [`Holder::step_with`], its check made on `spot`: instance `spot.0`
    /// (from 1, see [`GarbleSpec::spot`]) as another worker built it
    /// (`spot.1`, as the hub keeps it), not built here, which in a browser
    /// holds up the wallet's worker for seconds.
    pub fn step_with_spot(
        &mut self,
        input: Input,
        ctx: &Context,
        commitments: Vec<(Hash, Hash)>,
        spot: (u32, &[u8]),
    ) -> Result<Vec<Out>> {
        self.step_spotted(input, ctx, Some(commitments), Spot::Built(spot.0, spot.1))
    }
    /// [`Holder::step_with`], its check at the instance `check` names, modulo
    /// how many there are.
    fn step_checked(
        &mut self,
        input: Input,
        ctx: &Context,
        commitments: Option<Vec<(Hash, Hash)>>,
        check: u32,
    ) -> Result<Vec<Out>> {
        self.step_spotted(input, ctx, commitments, Spot::Here(check))
    }
    fn step_spotted(
        &mut self,
        input: Input,
        ctx: &Context,
        commitments: Option<Vec<(Hash, Hash)>>,
        spot: Spot<'_>,
    ) -> Result<Vec<Out>> {
        same_kind(self.open.mock, ctx)?;
        match input {
            Input::Message(bytes) => {
                let m = Envelope::from_bytes_for(&bytes, self.quote.graph.id)?;
                ensure!(m.id == self.id, "another opening");
                match m.kind {
                    Kind::Terms => {
                        let t = wire::Terms::decode(&m.body)?;
                        if let Some(previous) = &self.terms {
                            ensure!(previous.encode() == t.encode(), "another terms message");
                            return self.pending();
                        }
                        ensure!(self.phase() == Phase::Started, "terms out of order");
                        self.check_terms(&t, ctx)?;
                        let b = &t.base;
                        let r = &b.parts().recipe;
                        let garbler = match self.garbling_of(b) {
                            Ok(spec) => spec.garbler(),
                            Err(_) => Arc::new(Garbler::new(
                                &self.keys.garbler,
                                r.instances as u32,
                                r.kept as u32,
                                &graph::kind(b, self.open.mock, self.open.setup.as_ref())?,
                                &journal(b),
                            )),
                        };
                        let pairs = match commitments {
                            Some(pairs) => {
                                ensure!(
                                    pairs.len() == r.instances as usize,
                                    "commitments of {} instances, not {}",
                                    pairs.len(),
                                    r.instances
                                );
                                let (at, own) = match spot {
                                    Spot::Here(check) => {
                                        let at = check as usize % pairs.len();
                                        let own = garbler.instance(at as u32 + 1);
                                        (at, (own.commitment(), own.hmsg))
                                    }
                                    Spot::Built(number, bytes) => {
                                        ensure!(
                                            (1..=pairs.len() as u32).contains(&number),
                                            "a check at instance {number} of {}",
                                            pairs.len()
                                        );
                                        let own = Instance::from_bytes(bytes)
                                            .context("not an instance")?;
                                        (number as usize - 1, (own.commitment(), own.hmsg))
                                    }
                                };
                                if pairs[at] != own {
                                    return Err(Mismatch {
                                        instance: at as u32 + 1,
                                    }
                                    .into());
                                }
                                pairs
                            }
                            None => par(r.instances as usize, |i| {
                                let inst = garbler.instance(i as u32 + 1);
                                (inst.commitment(), inst.hmsg)
                            }),
                        };
                        let commit = wire::Commit {
                            holder: self.keys.public(),
                            commitments: pairs.iter().map(|p| p.0).collect(),
                            dealing: garbler.dealing().clone(),
                        };
                        self.hmsg = pairs.iter().map(|p| p.1).collect();
                        self.commit = Some(commit);
                        self.terms = Some(t);
                    }
                    Kind::Choose => {
                        let k = wire::Choose::decode(&m.body)?.kept;
                        if let Some(previous) = &self.kept {
                            // Releasing a second complement reveals kept seeds.
                            // Persist this choice before sending any Opened.
                            ensure!(*previous == k, "another choice for this opening");
                            return self.pending();
                        }
                        ensure!(self.phase() == Phase::Committed, "choice out of order");
                        check_kept(&k, self.base().unwrap())?;
                        self.kept = Some(k);
                    }
                    Kind::Offer => {
                        let o = wire::Offer::decode(&m.body)?;
                        if let Some(previous) = &self.offer {
                            ensure!(*previous == o, "another offer");
                            return self.pending();
                        }
                        ensure!(self.phase() == Phase::Chosen, "offer out of order");
                        let (babe, set) = self.graph(&o.funding)?;
                        ctx.check_base(self.base().unwrap(), &self.open)?;
                        check_funds(
                            self.base().unwrap(),
                            &self.open,
                            &o.funding,
                            &o.prevouts,
                            &contract_output(&babe)?,
                        )?;
                        let hub = graph::party_pub(&self.base().unwrap().parts().parties[1])?;
                        check_sigs(&set, &hub.payment, &o.sigs, HubProves::withheld)?;
                        let t = self.terms.as_ref().unwrap();
                        ensure!(
                            check_presigs(
                                &t.hub.adaptor,
                                &HubProves::challenge_sighash(&set)?,
                                &points(&self.commit.as_ref().unwrap().dealing),
                                &o.presigs
                            ),
                            "invalid adaptor presignatures"
                        );
                        let consent = wire::Consent {
                            sigs: sign_all(&set, &self.keys.party.payment)?,
                            deposit: Witness::new(),
                        };
                        self.offer = Some(o);
                        self.consent = Some(consent);
                    }
                    // A hub that signed first, under version 2, answers her
                    // signed consent so: F completed with her deposit's
                    // signature, as she would have.
                    Kind::Signed => {
                        let tx = wire::Signed::decode(&m.body)?.funding;
                        if let Some(previous) = &self.signed {
                            ensure!(*previous == tx, "another signed F");
                            return self.pending();
                        }
                        ensure!(self.phase() == Phase::Funded, "signed F out of order");
                        let o = self.offer.as_ref().unwrap();
                        let mine = at(&o.funding, self.deposit());
                        hub_signed(&o.funding, &tx, mine)?;
                        let funded = self.funded.as_ref().unwrap();
                        if !wholly_signed(funded) {
                            self.funded = Some(complete_deposit(&tx, funded, mine, &o.prevouts)?);
                        }
                    }
                    // The hub's answer to her signed consent: F whole, her
                    // deposit's signature hers.
                    Kind::Funded => {
                        let tx = wire::Funded::decode(&m.body)?.funding;
                        ensure!(self.phase() == Phase::Funded, "funded F out of order");
                        let o = self.offer.as_ref().unwrap();
                        let funded = self.funded.as_ref().unwrap();
                        if !wholly_signed(funded) {
                            whole(&o.funding, &tx)?;
                            // Hers, if not the very signature she holds: one
                            // she sent before, left unstored, and signed
                            // again since (each signs with fresh randomness).
                            let mine = at(&o.funding, self.deposit());
                            check_key_spend(&tx, mine, &o.prevouts)
                                .context("her deposit signed otherwise")?;
                            self.funded = Some(tx);
                        } else {
                            ensure!(tx.compute_txid() == funded.compute_txid(), "another F");
                        }
                    }
                    _ => bail!("holder not sent {:?}", m.kind),
                }
            }
            Input::Signed(tx) => {
                let phase = self.phase();
                ensure!(
                    matches!(phase, Phase::Consented | Phase::Signing),
                    "deposit signature out of order"
                );
                let o = self.offer.as_ref().unwrap();
                ctx.check_base(self.base().unwrap(), &self.open)?;
                let mine = at(&o.funding, self.deposit());
                ensure!(tx.compute_txid() == o.funding.compute_txid(), "another F");
                // Funded once her deposit is signed: the hub may complete
                // F and broadcast it from now on, and she holds it so,
                // before her signature leaves.
                self.funded = Some(match phase {
                    Phase::Consented => {
                        let witness = &tx.input[mine].witness;
                        let f = with_deposit(&o.funding, witness, mine, &o.prevouts)?;
                        self.consent.as_mut().unwrap().deposit = witness.clone();
                        self.signed_at = Some(ctx.tip);
                        f
                    }
                    _ => complete_deposit(self.signed.as_ref().unwrap(), &tx, mine, &o.prevouts)?,
                });
            }
            Input::Funded { .. } => bail!("holder does not fund"),
        }
        self.pending()
    }
    fn check_terms(&self, t: &wire::Terms, ctx: &Context) -> Result<()> {
        t.hub.check(t.base.parts().graph.id)?;
        // Her payouts pay the hub's share to it: one that doesn't relay
        // would keep them off the chain.
        ensure!(
            segwit(&ScriptBuf::from_bytes(
                t.base.parts().parties[1].payout_script.clone()
            )),
            "the hub's payout must be native segwit"
        );
        let expected = self.expected_base(&ctx.trust, t.base.parts().parties[1].clone())?;
        ensure!(
            expected.to_bytes() == t.base.to_bytes(),
            "terms differ from quote"
        );
        ctx.check_base(&t.base, &self.open)?;
        // Reject insufficient graph collateral before spending time garbling.
        graph::build(
            &t.base,
            &self.keys.public(),
            &t.hub,
            graph::draft_hmsg(t.base.parts().recipe.kept),
        )?
        .presign(OutPoint::null())?;
        Ok(())
    }
    pub fn signed(&self) -> Result<Opening> {
        let o = self.offer.as_ref().context("no offer")?;
        let (babe, set) = self.graph(&o.funding)?;
        Ok(Opening {
            mock: self.open.mock,
            setup: self.open.setup.clone(),
            base: self.base().context("no terms")?.clone(),
            babe,
            set,
            hub: self.terms.as_ref().unwrap().hub.clone(),
            holder: self.keys.public(),
            kept: self.kept.clone().context("no choice")?,
            offer: o.clone(),
            consent: self.consent.clone().context("no consent")?,
            funding: self.funded.clone().context("F not signed")?,
            funded: Some(self.open.funded.clone()),
        })
    }
}

pub struct Hub {
    secret: [u8; 32],
    keys: HubKeys,
    quote: Quote,
    bounds: Option<Bounds>,
    id: Option<[u8; 32]>,
    open: Option<wire::Open>,
    base: Option<Base>,
    commit: Option<wire::Commit>,
    kept: Option<Vec<u32>>,
    /// The contract's output, of the draft built once on her commitment:
    /// building it again on every step, or load, would cost the hub a
    /// statement's compilation each time.
    draft: Option<TxOut>,
    opened: Option<wire::Opened>,
    received: BTreeMap<u32, Hash>,
    funds: Option<(Transaction, Vec<TxOut>)>,
    offer: Option<wire::Offer>,
    consent: Option<wire::Consent>,
    signed: Option<Transaction>,
    funded: Option<Transaction>,
    /// Its wallet's script, which the default and its share of every
    /// payout pay to: given new, read from its terms once stored.
    payout: Option<ScriptBuf>,
}
impl Hub {
    /// The hub's own one-time keys. The driver must durably pin each
    /// response and assertion before using them to sign.
    pub fn keys(&self) -> &HubKeys {
        &self.keys
    }

    /// A new opening of `quote`, paying the hub's share to `payout`, a
    /// script of its wallet.
    pub fn new(quote: Quote, bounds: Bounds, payout: ScriptBuf) -> Self {
        let mut secret = [0; 32];
        OsRng.fill_bytes(&mut secret);
        let mut hub = Self::with(&secret, quote, Some(bounds));
        hub.payout = Some(payout);
        hub
    }
    /// The hub as a party of the terms: its keys and its payout script.
    fn party(&self) -> Result<licash::base::Party> {
        let payout = self.payout.clone().context("no payout script")?;
        ensure!(segwit(&payout), "the hub's payout must be native segwit");
        Ok(graph::party(&PartyPubKeys {
            payout_spk: payout,
            ..self.keys.party.public()
        }))
    }
    fn with(secret: &[u8; 32], quote: Quote, bounds: Option<Bounds>) -> Self {
        Self {
            secret: *secret,
            keys: HubKeys::for_graph(secret, quote.graph.id),
            quote,
            bounds,
            id: None,
            open: None,
            base: None,
            commit: None,
            kept: None,
            draft: None,
            opened: None,
            received: BTreeMap::new(),
            funds: None,
            offer: None,
            consent: None,
            signed: None,
            funded: None,
            payout: None,
        }
    }
    pub fn phase(&self) -> HubPhase {
        if self.funded.is_some() {
            HubPhase::Funded
        } else if self.signed.is_some() {
            HubPhase::Signed
        } else if self.consent.is_some() {
            HubPhase::Consented
        } else if self.offer.is_some() {
            HubPhase::Offered
        } else if self.kept.is_some() {
            HubPhase::Chosen
        } else {
            HubPhase::Termed
        }
    }
    pub fn abandonable(&self) -> bool {
        self.phase() < HubPhase::Signed
    }
    /// What she funds of the contract herself: the notes the Hub issues her
    /// once F confirms.
    pub fn funded_notes(&self) -> Option<&wire::FundedNotes> {
        Some(&self.open.as_ref()?.funded)
    }
    /// The preimage the Hub issues her funded notes under, its own lock's:
    /// of this opening's secret alone, so that every issuance asked is
    /// the same lock, and no other contract's.
    pub fn funded_preimage(&self) -> [u8; 32] {
        licash::crypto::tagged_hash("licash/funded-preimage/v1", &[&self.secret])
    }
    /// Her own key the contract's proofs verify under, if her Open
    /// carries one ([`wire::Open::setup`]).
    pub fn own_key(&self) -> Option<&Arc<lichen_babe::sp1::Key>> {
        self.open.as_ref().and_then(|o| o.setup.as_ref())
    }
    pub fn base(&self) -> Option<&Base> {
        self.base.as_ref()
    }
    pub fn funding_tx(&self) -> Option<&Transaction> {
        self.funded
            .as_ref()
            .or(self.signed.as_ref())
            .or(self.funds.as_ref().map(|f| &f.0))
    }
    pub fn missing(&self) -> Vec<u32> {
        self.kept
            .iter()
            .flatten()
            .filter(|i| !self.received.contains_key(i))
            .copied()
            .collect()
    }
    fn graph(&self, funding: &Transaction) -> Result<(HubProves, Vec<Presign>)> {
        let base = self.base.as_ref().context("no terms")?;
        let commit = self.commit.as_ref().context("no commitments")?;
        let kept = self.kept.as_ref().context("no choice")?;
        let hmsg = kept
            .iter()
            .map(|i| self.received.get(i).copied().context("missing instance"))
            .collect::<Result<_>>()?;
        compile(base, &commit.holder, &self.keys.public(), hmsg, funding)
    }
    fn draft_output(&self) -> Result<TxOut> {
        self.draft.clone().context("no commitments")
    }
    fn fund_out(&self) -> Result<Out> {
        let open = self.open.as_ref().context("no Open")?;
        let outputs = vec![self.draft_output()?];
        Ok(Out::Fund {
            deposit: open.deposit,
            coin: open.coin.clone(),
            outputs,
        })
    }
    pub fn pending(&self) -> Result<Vec<Out>> {
        let Some(id) = self.id else {
            return Ok(vec![]);
        };
        let g = self.quote.graph.id;
        Ok(match self.phase() {
            HubPhase::Termed => vec![send(
                g,
                id,
                Kind::Terms,
                wire::Terms {
                    base: self.base.clone().context("no terms")?,
                    hub: self.keys.public(),
                }
                .encode(),
            )],
            HubPhase::Chosen => {
                let mut out = vec![send(
                    g,
                    id,
                    Kind::Choose,
                    wire::Choose {
                        kept: self.kept.clone().unwrap(),
                    }
                    .encode(),
                )];
                if self.funds.is_none() {
                    out.push(self.fund_out()?);
                }
                out
            }
            HubPhase::Offered => vec![send(
                g,
                id,
                Kind::Offer,
                self.offer.as_ref().unwrap().encode(),
            )],
            // Its inputs signed only once her deposit's is: never for a
            // consent stored under format 5, which carries none, until she
            // sends it again signed.
            HubPhase::Consented if self.consent.as_ref().unwrap().deposit.is_empty() => vec![],
            HubPhase::Consented => {
                let o = self.offer.as_ref().unwrap();
                let open = self.open.as_ref().unwrap();
                vec![Out::Sign {
                    funding: o.funding.clone(),
                    prevouts: o.prevouts.clone(),
                    inputs: (0..o.funding.input.len())
                        .filter(|i| o.funding.input[*i].previous_output != open.deposit)
                        .collect(),
                }]
            }
            // Only an opening it signed first, under version 2.
            HubPhase::Signed => vec![send(
                g,
                id,
                Kind::Signed,
                wire::Signed {
                    funding: self.signed.as_ref().unwrap().clone(),
                }
                .encode(),
            )],
            HubPhase::Funded => {
                let funding = self.funded.as_ref().unwrap().clone();
                vec![
                    Out::Broadcast(funding.clone()),
                    send(g, id, Kind::Funded, wire::Funded { funding }.encode()),
                ]
            }
        })
    }
    fn maybe_offer(&mut self) -> Result<()> {
        if self.offer.is_some()
            || self.funds.is_none()
            || self.opened.is_none()
            || !self.missing().is_empty()
        {
            return Ok(());
        }
        let (funding, prevouts) = self.funds.as_ref().unwrap();
        let (_, set) = self.graph(funding)?;
        let mut sigs = sign_all(&set, &self.keys.party.payment)?;
        sigs.retain(|n, _| !HubProves::withheld(n));
        let presigs = self.keys.adaptor.presign(
            &HubProves::challenge_sighash(&set)?,
            &points(&self.commit.as_ref().unwrap().dealing),
        );
        self.offer = Some(wire::Offer {
            funding: funding.clone(),
            prevouts: prevouts.clone(),
            sigs,
            presigs,
        });
        Ok(())
    }
    pub fn step(&mut self, input: Input, ctx: &Context) -> Result<Vec<Out>> {
        if let Some(open) = &self.open {
            same_kind(open.mock, ctx)?;
        }
        let mut keep = None;
        let mut announce_choice = false;
        match input {
            Input::Message(bytes) => {
                let m = Envelope::from_bytes_for(&bytes, self.quote.graph.id)?;
                ensure!(self.id.is_none_or(|id| id == m.id), "another opening");
                match m.kind {
                    Kind::Open => {
                        let o = wire::Open::decode(&m.body)?;
                        same_kind(o.mock, ctx)?;
                        if let Some(previous) = &self.open {
                            ensure!(*previous == o, "another Open");
                            return self.pending();
                        }
                        self.bounds
                            .context("no opening bounds")?
                            .check(&o.wanted, ctx.tip)?;
                        self.quote.check(self.quote.chain.checkpoint.profile())?;
                        check_deposit_for(&o, &self.quote.graph, &self.quote.fees, self.quote.rune)?;
                        let b = offer(
                            &self.quote,
                            m.id,
                            &o,
                            &ctx.trust,
                            &self.quote.chain.checkpoint,
                            self.party()?,
                        )?;
                        ctx.check_base(&b, &o)?;
                        self.id = Some(m.id);
                        self.open = Some(o);
                        self.base = Some(b);
                    }
                    Kind::Commit => {
                        let c = wire::Commit::decode(&m.body)?;
                        if let Some(previous) = &self.commit {
                            ensure!(*previous == c, "another commitment for this opening");
                            return self.pending();
                        }
                        ensure!(self.base.is_some(), "commit out of order");
                        ensure!(
                            c.holder.request_keys()?.digest()
                                == self.base.as_ref().unwrap().parts().holder_wots,
                            "her request's keys aren't those Base binds"
                        );
                        let r = &self.base.as_ref().unwrap().parts().recipe;
                        ensure!(
                            c.commitments.len() == r.instances as usize,
                            "wrong commitment count"
                        );
                        ensure!(
                            c.dealing
                                .commitments
                                .iter()
                                .flatten()
                                .all(|v| v.len() == (r.instances - r.kept) as usize + 1),
                            "wrong dealing degree"
                        );
                        let draft = graph::build(
                            self.base.as_ref().unwrap(),
                            &c.holder,
                            &self.keys.public(),
                            graph::draft_hmsg(r.kept),
                        )?;
                        draft.presign(OutPoint::null())?;
                        let kept = cut::choose(r.instances as u32, r.kept as u32, &mut OsRng);
                        self.draft = Some(contract_output(&draft)?);
                        self.commit = Some(c);
                        self.kept = Some(kept);
                        announce_choice = true;
                    }
                    Kind::Opened => {
                        let o = wire::Opened::decode(&m.body)?;
                        if let Some(previous) = &self.opened {
                            ensure!(*previous == o, "another opened set");
                            return if self.phase() == HubPhase::Chosen {
                                Ok(vec![])
                            } else {
                                self.pending()
                            };
                        }
                        ensure!(
                            self.kept.is_some() && self.offer.is_none(),
                            "opened out of order"
                        );
                        let c = self.commit.as_ref().unwrap();
                        let b = self.base.as_ref().unwrap();
                        cut::check(
                            &c.commitments,
                            self.kept.as_ref().unwrap(),
                            &c.dealing,
                            &o.opened,
                            &graph::kind(
                                b,
                                self.open.as_ref().unwrap().mock,
                                self.open.as_ref().unwrap().setup.as_ref(),
                            )?,
                            &journal(b),
                            &mut OsRng,
                        )?;
                        self.opened = Some(o);
                    }
                    Kind::Instance => {
                        let inst = wire::Instance::decode(&m.body)?;
                        ensure!(
                            self.kept.as_ref().is_some_and(|k| k.contains(&inst.i)),
                            "instance not kept"
                        );
                        let parsed =
                            Instance::from_bytes(&inst.bytes).context("invalid instance")?;
                        ensure!(
                            parsed.commitment()
                                == self.commit.as_ref().unwrap().commitments[inst.i as usize - 1],
                            "instance differs from commitment"
                        );
                        self.received.insert(inst.i, parsed.hmsg);
                        keep = Some(Out::Keep {
                            i: inst.i,
                            bytes: inst.bytes,
                        });
                    }
                    // Her consent, her deposit signed into F: checked here,
                    // before the hub signs its inputs of F.
                    Kind::Consent => {
                        let c = wire::Consent::decode(&m.body)?;
                        let o = self.offer.as_ref().context("consent before an offer")?;
                        let mine = at(&o.funding, self.open.as_ref().unwrap().deposit);
                        if let Some(previous) = &self.consent {
                            ensure!(previous.sigs == c.sigs, "another consent");
                            // One stored under format 5, of no signature
                            // of her deposit, completed by hers.
                            let unsigned = previous.deposit.is_empty();
                            if unsigned && self.phase() == HubPhase::Consented {
                                with_deposit(&o.funding, &c.deposit, mine, &o.prevouts)?;
                                self.consent = Some(c);
                            }
                            return self.pending();
                        }
                        ensure!(self.phase() == HubPhase::Offered, "consent out of order");
                        let (_, set) = self.graph(&o.funding)?;
                        let b = self.base.as_ref().unwrap();
                        ctx.check_base(b, self.open.as_ref().unwrap())?;
                        check_sigs(
                            &set,
                            &graph::party_pub(&b.parts().parties[0])?.payment,
                            &c.sigs,
                            |_| false,
                        )?;
                        with_deposit(&o.funding, &c.deposit, mine, &o.prevouts)?;
                        self.consent = Some(c);
                    }
                    Kind::Funded => {
                        let tx = wire::Funded::decode(&m.body)?.funding;
                        if let Some(previous) = &self.funded {
                            ensure!(*previous == tx, "another funded F");
                            return self.pending();
                        }
                        ensure!(self.phase() == HubPhase::Signed, "funded out of order");
                        let o = self.offer.as_ref().unwrap();
                        self.funded = Some(complete_deposit(
                            self.signed.as_ref().unwrap(),
                            &tx,
                            at(&o.funding, self.open.as_ref().unwrap().deposit),
                            &o.prevouts,
                        )?);
                    }
                    _ => bail!("hub not sent {:?}", m.kind),
                }
            }
            Input::Funded { funding, prevouts } => {
                ensure!(
                    self.kept.is_some() && self.funds.is_none() && self.offer.is_none(),
                    "funding out of order"
                );
                let b = self.base.as_ref().unwrap();
                ctx.check_base(b, self.open.as_ref().unwrap())?;
                check_funds(
                    b,
                    self.open.as_ref().unwrap(),
                    &funding,
                    &prevouts,
                    &self.draft_output()?,
                )?;
                self.funds = Some((funding, prevouts));
            }
            Input::Signed(tx) => {
                ensure!(
                    self.phase() == HubPhase::Consented,
                    "signature out of order"
                );
                let o = self.offer.as_ref().unwrap();
                let mine = at(&o.funding, self.open.as_ref().unwrap().deposit);
                let deposit = &self.consent.as_ref().unwrap().deposit;
                hub_signed(&o.funding, &tx, mine)?;
                ctx.check_base(self.base.as_ref().unwrap(), self.open.as_ref().unwrap())?;
                // F whole at once, of her deposit's signature it holds:
                // its own never leave but in it.
                let funded = with_deposit(&tx, deposit, mine, &o.prevouts)?;
                whole(&o.funding, &funded)?;
                self.signed = Some(tx);
                self.funded = Some(funded);
            }
        }
        self.maybe_offer()?;
        let mut out: Vec<_> = keep.into_iter().collect();
        // Acknowledging each upload with Choose would make the holder
        // reopen and upload forever. Choice is announced only for Commit.
        if self.phase() != HubPhase::Chosen || announce_choice {
            out.extend(self.pending()?);
        }
        Ok(out)
    }
    pub fn signed(&self) -> Result<HubOpening> {
        let funding = self.signed.as_ref().context("hub has not signed F")?;
        let (babe, set) = self.graph(funding)?;
        let sigs = sign_all(&set, &self.keys.party.payment)?;
        Ok(HubOpening {
            mock: self.open.as_ref().unwrap().mock,
            setup: self.open.as_ref().unwrap().setup.clone(),
            base: self.base.clone().unwrap(),
            babe,
            set,
            hub: self.keys.public(),
            holder: self.commit.as_ref().unwrap().holder.clone(),
            kept: self.kept.clone().unwrap(),
            opened: self.opened.clone().unwrap(),
            offer: self.offer.clone().unwrap(),
            consent: self.consent.clone().unwrap(),
            sigs,
            funding: self.funded.as_ref().unwrap_or(funding).clone(),
            funded: Some(self.open.as_ref().unwrap().funded.clone()),
        })
    }
}

/// Small deterministic regtest terms for consumers' protocol tests.
pub mod testing {
    use super::*;

    /// The notes the fixtures' holder funds her part of the contract with,
    /// 12 sat of the keyset's.
    pub fn funded() -> wire::FundedNotes {
        let output = |n: u64| {
            let point = licash::crypto::generator_mul(&n.into());
            licash::spend::FundedOutput::new(
                licash::crypto::Point::from_projective(&point),
                licash::amount::Msat::sats(n),
            )
            .unwrap()
        };
        wire::FundedNotes {
            ephemeral: licash::crypto::Point::from_projective(&licash::crypto::generator_mul(
                &3u64.into(),
            )),
            outputs: vec![output(8), output(4)],
        }
    }

    /// Where the fixtures' default returns her reserve, and the fee the hub
    /// keeps of it.
    pub fn close() -> wire::CloseOffer {
        wire::CloseOffer {
            script: ScriptBuf::from_bytes(vec![0x51, 0x20, 9, 9, 9]),
            fee: 1_000,
        }
    }

    /// [`close`] of graph `graph`: none from the slim graph
    /// ([`licash::recovery::reserve_free`]).
    pub fn close_at(graph: u32) -> wire::CloseOffer {
        match licash::recovery::reserve_free(graph) {
            true => wire::CloseOffer {
                script: ScriptBuf::new(),
                fee: 0,
            },
            false => close(),
        }
    }

    pub fn base(id: &[u8; 32]) -> Base {
        base_at(id, licash::recovery::PI1_ALONE_FROM)
    }

    /// [`base`] of graph id `graph`: from the slim graph
    /// ([`licash::recovery::reserve_free`]) of no reserve of hers and no
    /// default close.
    pub fn base_at(id: &[u8; 32], graph: u32) -> Base {
        let holder = HolderKeys::derive(&[1; 32], id);
        let hub = HubKeys::for_graph(&[2; 32], graph);
        let free = licash::recovery::reserve_free(graph);
        let close = close_at(graph);
        Base::new(Parts {
            nonce: *id,
            holder_wots: holder.public().request_keys().unwrap().digest(),
            funded: licash::spend::funded_root(&funded().outputs).unwrap(),
            claim_key: holder.claim_key().serialize(),
            keyset: licash::note::IssuerKeys::from_seed(&[7; 32], 0)
                .keyset()
                .clone(),
            deposit: serialize(&OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            })
            .try_into()
            .unwrap(),
            cap: 3584,
            parties: [
                graph::party(&holder.party.public()),
                graph::party(&hub.party.public()),
            ],
            graph: GraphTerms {
                id: graph,
                unit_sats: 1,
                bits: 12,
                low_bits: 9,
                deposit_units: 12,
                close_height: 1000,
                reserve_alice: if free { 0 } else { 1000000 },
                reserve_hub: 1000000,
                to_self_delay: 6,
                commit_fee: 0,
                presign_fee: 0,
                dust: 330,
                delta: 6,
                delta_prime: 6,
                deadline_margin: 10,
                request_height: 100,
                response_window: 24,
                publication_window: 6,
                contest_window: 12,
                assert_window: 12,
                challenge_window: 12,
                answer_window: 12,
            },
            recipe: Recipe {
                graph_version: 3,
                program: [11; 32],
                setup: [13; 32],
                instances: 4,
                kept: 2,
            },
            chain: ChainTerms {
                checkpoint: Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap(),
                funding_depth: 1,
                work_depth: 1,
                max_headers: 128,
            },
            limits: Limits {
                max_transaction_bytes: 100000,
                max_publication_bytes: 90000,
                max_authorizations: 128,
                max_source_inputs: 128,
            },
            fees: Fees {
                max_rate_sat_per_kvb: 10000,
                opening_fee_quote: 1000,
            },
            close: Close {
                script: close.script.to_bytes(),
                fee: close.fee,
            },
            rune: None,
        })
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lichen_btc::bitcoin::{
        absolute, key::TapTweak, secp256k1::SECP256K1, transaction, Amount, TxIn, Witness,
    };
    /// Mainnet's hub decides on her request 6 deep at least, so that a
    /// reorganization mining her other request, its txid the same, under
    /// the response it signed is one deeper than any it plays on; the
    /// test networks' floors stay what their contracts were quoted on.
    #[test]
    fn mainnet_decides_six_deep_and_the_test_networks_as_before() {
        assert_eq!(Floors::of(ChainProfile::Core30Mainnet).funding_depth, 6);
        for profile in [ChainProfile::Core30Signet, ChainProfile::Mutinynet] {
            assert_eq!(Floors::of(profile).funding_depth, 3);
        }
        assert_eq!(
            Floors::of(ChainProfile::Core30DefaultRegtest).funding_depth,
            1
        );
    }
    /// A message of an opening of graph `graph`.
    fn message(graph: u32, id: [u8; 32], kind: Kind, body: Vec<u8>) -> Input {
        Input::Message(Envelope { id, kind, body }.to_bytes_for(graph))
    }
    fn sent(out: &[Out], kind: Kind) -> Vec<u8> {
        out.iter()
            .find_map(|o| match o {
                Out::Send(b) if Kind::peek(b) == Some(kind) => Some(b.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no {kind:?} in {out:?}"))
    }
    /// A wallet's script (P2WSH), told apart by `n`.
    fn wallet_script(n: u8) -> ScriptBuf {
        ScriptBuf::from_bytes([&[0x00, 0x20][..], &[n; 32]].concat())
    }
    fn reload(holder: &mut Holder, hub: &mut Hub, ctx: &Context) {
        let a = holder.to_bytes();
        let h = hub.to_bytes();
        // Her reserve read from her snapshot alone, at every phase: the
        // quote's, and the graph's once signed.
        let reserve = Holder::reserve(&a).unwrap();
        assert_eq!(reserve, holder.quote.graph.reserve_alice);
        if let Ok(signed) = holder.signed() {
            assert_eq!(reserve, signed.base.parts().graph.reserve_alice);
        }
        *holder = Holder::load(&a, &[1; 32], ctx).unwrap();
        *hub = Hub::load(&h, ctx).unwrap();
        assert_eq!(holder.to_bytes(), a);
        assert_eq!(hub.to_bytes(), h);
        let compact = Holder::load_compact(&holder.to_compact_bytes(), &[1; 32], ctx).unwrap();
        assert_eq!(compact.to_bytes(), a);
    }
    pub(super) fn sign_deposit(
        tx: &mut Transaction,
        i: usize,
        prevouts: &[TxOut],
        key: &lichen_btc::bitcoin::key::Keypair,
    ) {
        let hash = SighashCache::new(&*tx)
            .taproot_key_spend_signature_hash(i, &Prevouts::All(prevouts), TapSighashType::Default)
            .unwrap();
        let tweaked = key.tap_tweak(SECP256K1, None);
        let sig = SECP256K1.sign_schnorr_no_aux_rand(
            &Message::from_digest(hash.to_byte_array()),
            tweaked.as_keypair(),
        );
        tx.input[i].witness = Witness::from_slice(&[sig.as_ref()]);
    }
    #[test]
    fn a_hub_bounds_how_long_she_locks_it_and_how_soon_it_answers() {
        let bounds = Bounds {
            lock: 100,
            response_window: 6,
        };
        let wanted = |close_height, response_window| wire::Wanted {
            request_height: 1_010,
            close_height,
            response_window,
        };
        assert!(bounds.check(&wanted(1_100, 6), 1_000).is_ok());
        // A block longer locked, at the same tip or one sooner.
        let error = bounds.check(&wanted(1_101, 6), 1_000).unwrap_err();
        assert!(error.to_string().contains("locked 101 blocks"), "{error}");
        assert!(bounds.check(&wanted(1_100, 6), 999).is_err());
        assert!(bounds.check(&wanted(1_100, 6), 1_001).is_ok());
        // A block shorter to answer in.
        let error = bounds.check(&wanted(1_100, 5), 1_000).unwrap_err();
        assert!(error.to_string().contains("window of 5 blocks"), "{error}");
        assert!(bounds.check(&wanted(1_100, 7), 1_000).is_ok());
    }

    /// Each hub chooses its windows, its network's floors the least and a
    /// week the most; the assertion's a week of the network's time, and
    /// the work buried on the response, so 20 times the blocks on
    /// Mutinynet. A quote of any longer is refused.
    #[test]
    fn a_quotes_windows_are_a_week_at_most() {
        let mut quote = Quote::from_base(&testing::base(&[3; 32]));
        let g = &mut quote.graph;
        (g.challenge_window, g.contest_window) = (144, 144);
        (g.publication_window, g.to_self_delay) = (6, 144);
        (quote.chain.funding_depth, quote.chain.work_depth) = (6, 6);
        let profile = ChainProfile::Core30Signet;
        quote.check(profile).unwrap();
        let ceilings = Ceilings::of(profile);
        assert_eq!(ceilings, Ceilings::of(ChainProfile::Core30Mainnet));
        assert_eq!((ceilings.window, ceilings.assert_window), (1_008, 1_158));
        let mutinynet = Ceilings::of(ChainProfile::Mutinynet);
        assert_eq!((mutinynet.window, mutinynet.assert_window), (1_008, 20_310));
        type Window = fn(&mut GraphTerms) -> &mut u16;
        let windows: [(Window, u16); 9] = [
            (|g| &mut g.response_window, WEEK),
            (|g| &mut g.publication_window, WEEK),
            (|g| &mut g.contest_window, WEEK),
            (|g| &mut g.challenge_window, WEEK),
            (|g| &mut g.answer_window, WEEK),
            (|g| &mut g.to_self_delay, WEEK),
            (|g| &mut g.delta, WEEK),
            (|g| &mut g.delta_prime, WEEK),
            (|g| &mut g.assert_window, 1_158),
        ];
        for (window, most) in windows {
            let mut longest = quote.clone();
            *window(&mut longest.graph) = most;
            longest.check(profile).unwrap();
            *window(&mut longest.graph) = most + 1;
            let error = longest.check(profile).unwrap_err().to_string();
            assert!(error.contains("at most"), "{error}");
        }
        // Mutinynet's assertion window, 2,880 blocks to prove in a day,
        // is well within its week.
        quote.graph.assert_window = 2_880;
        assert!(quote.check(ChainProfile::Core30Signet).is_err());
        quote.chain.funding_depth = 3;
        quote.check(ChainProfile::Mutinynet).unwrap();
    }

    /// A compact filing under a program that doesn't decode it is owed
    /// nothing, and a hub could answer so: holders refuse such a quote.
    #[test]
    fn a_graph_of_the_compact_filing_opens_only_under_a_program_that_decodes_it() {
        let id = [3; 32];
        let mut q = Quote::from_base(&testing::base(&id));
        let key = HolderKeys::derive(&[1; 32], &id).party.funding;
        let coin = TxOut {
            // Her reserve, the fee and her part: her coin is spent whole.
            value: Amount::from_sat(1_001_012),
            script_pubkey: ScriptBuf::new_p2tr(SECP256K1, key.x_only_public_key().0, None),
        };
        let start = |q: &Quote| Start {
            setup: None,
            seed: [1; 32],
            quote: q.clone(),
            checkpoint: q.chain.checkpoint.clone(),
            deposit: OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            },
            coin: coin.clone(),
            payout: wallet_script(5),
            wanted: wire::Wanted {
                request_height: q.graph.request_height,
                close_height: q.graph.close_height,
                response_window: q.graph.response_window,
            },
            funded: testing::funded(),
            close: testing::close(),
        };
        let trust = |compact, lean| Context {
            tip: 1,
            trust: Trust {
                program: [11; 32],
                setup: MOCK_SETUP,
                mock: true,
                compact,
                lean,
                chained: None,
                own_claims: false,
                leaf: false,
                two_claims: false,
                disclose_by: false,
                slim: false,
                tx_locks: false,
                point_locks: false,
                before: None,
                before_points: None,
            },
        };
        // A graph before the first Licash builds, whose `assert` carries π2
        // and π3, is refused under any program.
        for graph in [0, licash::recovery::LEAF_FROM] {
            q.graph.id = graph;
            let refused = Holder::start(start(&q), &trust(true, true)).err().unwrap();
            assert!(refused.to_string().contains("no longer built"), "{refused}");
        }
        let chained = |chain| Context {
            trust: Trust {
                chained: chain,
                ..trust(true, true).trust
            },
            ..trust(true, true)
        };
        let own = |chain, own_claims| Context {
            trust: Trust {
                own_claims,
                ..chained(chain).trust
            },
            ..chained(chain)
        };
        // A graph whose claims are void signed twice is opened only under
        // a program that owes them nothing, whatever else it decides.
        let mut refusal = |graph, two_claims| {
            q.graph.id = graph;
            let ctx = Context {
                trust: Trust {
                    leaf: true,
                    two_claims,
                    disclose_by: false,
                    slim: false,
                    tx_locks: false,
                    point_locks: false,
                    before: None,
                    before_points: None,
                    ..own(Some([7; 32]), true).trust
                },
                ..own(Some([7; 32]), true)
            };
            Holder::start(start(&q), &ctx)
                .err()
                .map(|e| e.to_string())
                .filter(|e| e.contains("signed twice"))
        };
        let two = licash::recovery::PI1_ALONE_FROM;
        assert!(refusal(two, false).is_some());
        assert_eq!(refusal(two, true), None);
        assert_eq!(refusal(two - 1, false), None);
        // A graph whose disclosure counts only within the publication
        // window after the response is opened only under a program that
        // counts it so.
        let mut late = |graph, disclose_by| {
            q.graph.id = graph;
            let ctx = Context {
                trust: Trust {
                    leaf: true,
                    two_claims: true,
                    disclose_by,
                    ..own(Some([7; 32]), true).trust
                },
                ..own(Some([7; 32]), true)
            };
            Holder::start(start(&q), &ctx)
                .err()
                .map(|e| e.to_string())
                .filter(|e| e.contains("publication window"))
        };
        let by = licash::recovery::DISCLOSE_BY_FROM;
        assert!(late(by, false).is_some());
        assert_eq!(late(by, true), None);
        assert_eq!(late(by - 1, false), None);
        // A graph that reads transaction locks and spends of 64 outputs is
        // opened only under a program that does.
        let reads_all = Trust {
            leaf: true,
            two_claims: true,
            disclose_by: true,
            slim: true,
            tx_locks: true,
            point_locks: false,
            ..own(Some([7; 32]), true).trust
        };
        let from = licash::recovery::TX_LOCK_FROM;
        q.graph.reserve_alice = 0;
        let mut locks = |graph, tx_locks| {
            q.graph.id = graph;
            let ctx = Context {
                trust: Trust {
                    tx_locks,
                    ..reads_all
                },
                ..own(Some([7; 32]), true)
            };
            Holder::start(start(&q), &ctx)
                .err()
                .map(|e| e.to_string())
                .filter(|e| e.contains("locks of a transaction"))
        };
        assert!(locks(from, false).is_some());
        assert_eq!(locks(from, true), None);
        assert_eq!(locks(from - 1, false), None);
        // A graph that reads point locks is opened only under a program
        // that does.
        let points = licash::recovery::POINT_LOCKS_FROM;
        let mut point_locks = |graph, point_locks| {
            q.graph.id = graph;
            let ctx = Context {
                trust: Trust {
                    point_locks,
                    ..reads_all
                },
                ..own(Some([7; 32]), true)
            };
            Holder::start(start(&q), &ctx)
                .err()
                .map(|e| e.to_string())
                .filter(|e| e.contains("locks of a point"))
        };
        assert!(point_locks(points, false).is_some());
        assert_eq!(point_locks(points, true), None);
        assert_eq!(point_locks(points - 1, false), None);
        // Each graph is read by the program of its own.
        let all = Trust {
            program: [21; 32],
            before: Some([19; 32]),
            before_points: Some([20; 32]),
            point_locks: true,
            ..reads_all
        };
        assert_eq!(all.program_for(from - 1), [19; 32]);
        assert_eq!(all.program_for(from), [20; 32]);
        assert_eq!(all.program_for(points - 1), [20; 32]);
        assert_eq!(all.program_for(points), [21; 32]);
        assert_eq!(all.program_for(points + 1), [21; 32]);
        assert_eq!(Trust::mock().program_for(0), Trust::mock().program);
    }

    /// Her own key rides on her Open and is the setup Base names, on both
    /// sides; their snapshots are of the format that says so, read back
    /// as written, and refused under the other. Under mock trust, none.
    #[test]
    fn her_own_key_is_the_setup_base_names_and_her_snapshots_say_so() {
        let id = [3; 32];
        let mut q = Quote::from_base(&testing::base(&id));
        q.recipe.setup = [0; 32];
        let key = HolderKeys::derive(&[1; 32], &id).party.funding;
        let own = wire::tests::own_key();
        let start = |setup| Start {
            setup,
            seed: [1; 32],
            quote: q.clone(),
            checkpoint: q.chain.checkpoint.clone(),
            deposit: OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            },
            coin: TxOut {
                value: Amount::from_sat(1_001_012),
                script_pubkey: ScriptBuf::new_p2tr(SECP256K1, key.x_only_public_key().0, None),
            },
            payout: wallet_script(5),
            wanted: wire::Wanted {
                request_height: q.graph.request_height,
                close_height: q.graph.close_height,
                response_window: q.graph.response_window,
            },
            funded: testing::funded(),
            close: testing::close(),
        };
        let mock = Context {
            tip: 1,
            trust: Trust::mock(),
        };
        let e = Holder::with_id(start(Some(own.clone())), id, &mock)
            .err()
            .unwrap();
        assert!(e.to_string().contains("mock"), "{e}");
        let ctx = Context {
            trust: Trust {
                program: q.recipe.program,
                setup: lichen_babe::sp1::setup_digest(),
                mock: false,
                ..Trust::mock()
            },
            ..mock
        };
        let (mut a, first) = Holder::with_id(start(Some(own.clone())), id, &ctx).unwrap();
        let bounds = Bounds {
            lock: 2000,
            response_window: 24,
        };
        let mut h = Hub::with(&[2; 32], q.clone(), Some(bounds));
        h.payout = Some(wallet_script(6));
        let format = |bytes: &[u8]| u16::from_be_bytes([bytes[4], bytes[5]]);
        h.step(Input::Message(sent(&first, Kind::Open)), &ctx)
            .unwrap();
        assert_eq!(h.own_key(), Some(&own));
        let r = &h.base().unwrap().parts().recipe;
        assert_eq!(r.setup, own.digest());
        assert_ne!(r.setup, ctx.trust.setup);
        assert_eq!(
            graph::kind(h.base().unwrap(), false, Some(&own)).unwrap(),
            lichen_babe::statement::Kind::Sp1Own(r.program, own.clone())
        );
        // Not under SP1's key, nor her key under mock trust.
        assert!(graph::kind(h.base().unwrap(), false, None).is_err());
        assert!(graph::kind(h.base().unwrap(), true, Some(&own)).is_err());
        assert_eq!(format(&a.to_bytes()), state::OWN_KEY);
        assert_eq!(format(&h.to_bytes()), state::OWN_KEY);
        reload(&mut a, &mut h, &ctx);
        assert_eq!(h.own_key(), Some(&own));
        // The same snapshot said to be of SP1's key, its checksum redone.
        let as_format = |bytes: &[u8], f: u16| {
            let mut body = bytes[..bytes.len() - 32].to_vec();
            body[4..6].copy_from_slice(&f.to_be_bytes());
            let digest = lichen_btc::bitcoin::hashes::sha256::Hash::hash(&body).to_byte_array();
            [body, digest.to_vec()].concat()
        };
        let e = Hub::load(&as_format(&h.to_bytes(), state::FORMAT), &ctx)
            .err()
            .unwrap();
        let says = format!("of an Open that says {}", state::OWN_KEY);
        assert!(e.to_string().contains(&says), "{e}");
        let e = Holder::load(&as_format(&a.to_bytes(), state::FORMAT), &[1; 32], &ctx)
            .err()
            .unwrap();
        let says = format!("of an Open that says {}", state::OWN_KEY);
        assert!(e.to_string().contains(&says), "{e}");
        // Without her key: of SP1's, as before.
        let (a, first) = Holder::with_id(start(None), id, &ctx).unwrap();
        assert_eq!(format(&a.to_bytes()), state::FORMAT);
        let bounds = Bounds {
            lock: 2000,
            response_window: 24,
        };
        let mut h = Hub::with(&[2; 32], q.clone(), Some(bounds));
        h.payout = Some(wallet_script(6));
        h.step(Input::Message(sent(&first, Kind::Open)), &ctx)
            .unwrap();
        assert_eq!(h.base().unwrap().parts().recipe.setup, ctx.trust.setup);
        assert_eq!(format(&h.to_bytes()), state::FORMAT);
        let e = Hub::load(&as_format(&h.to_bytes(), state::OWN_KEY), &ctx)
            .err()
            .unwrap();
        let says = format!("of an Open that says {}", state::FORMAT);
        assert!(e.to_string().contains(&says), "{e}");
    }

    #[test]
    fn each_party_is_paid_to_a_native_segwit_script() {
        let id = [3; 32];
        let q = Quote::from_base(&testing::base(&id));
        let keys = HolderKeys::derive(&[1; 32], &id);
        let mut open = wire::Open {
            setup: None,
            party: PartyPubKeys {
                payout_spk: wallet_script(5),
                ..keys.party.public()
            },
            claim_key: keys.claim_key(),
            deposit: OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            },
            coin: TxOut {
                value: Amount::from_sat(1_001_012),
                script_pubkey: ScriptBuf::new_p2tr(SECP256K1, keys.claim_key(), None),
            },
            wanted: wire::Wanted {
                request_height: 100,
                close_height: 1000,
                response_window: 24,
            },
            mock: true,
            request_keys: keys.public().request_keys().unwrap().digest(),
            funded: testing::funded(),
            close: testing::close(),
        };
        assert!(check_deposit(&open, &q.graph, &q.fees).is_ok());
        // A bare script relays no payout of hers.
        let bare = ScriptBuf::from_bytes(vec![0x51]);
        open.party.payout_spk = bare.clone();
        let error = check_deposit(&open, &q.graph, &q.fees).unwrap_err();
        assert!(error.to_string().contains("holder's payout"), "{error}");
        let mut hub = Hub::with(&[2; 32], q, None);
        assert!(hub.party().is_err(), "no payout script");
        hub.payout = Some(bare);
        assert!(hub.party().is_err());
        hub.payout = Some(wallet_script(6));
        assert_eq!(
            hub.party().unwrap().payout_script,
            wallet_script(6).to_bytes()
        );
    }

    /// Her coin is spent whole: it pays her reserve, the fee and her part of
    /// the contract, and what is left of it is below dust, none of it
    /// coming back as change.
    #[test]
    fn her_coin_pays_the_price_and_the_rest_of_it_is_her_part_and_below_dust() {
        let id = [3; 32];
        let q = Quote::from_base(&testing::base(&id));
        let keys = HolderKeys::derive(&[1; 32], &id);
        let open = |value| wire::Open {
            setup: None,
            party: keys.party.public(),
            claim_key: keys.claim_key(),
            deposit: OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            },
            coin: TxOut {
                value: Amount::from_sat(value),
                script_pubkey: ScriptBuf::new_p2tr(SECP256K1, keys.claim_key(), None),
            },
            wanted: wire::Wanted {
                request_height: 100,
                close_height: 1000,
                response_window: 24,
            },
            mock: true,
            request_keys: keys.public().request_keys().unwrap().digest(),
            funded: testing::funded(),
            close: testing::close(),
        };
        // 1 000 000 of reserve, 1 000 of fee, 12 of her part.
        assert_eq!(price(&q.graph, &q.fees).unwrap(), 1_001_012);
        for value in [1_001_012, 1_001_012 + 329] {
            check_deposit(&open(value), &q.graph, &q.fees).unwrap();
        }
        // Short of the price, or more than a contract takes of it: refused.
        let short = check_deposit(&open(1_001_011), &q.graph, &q.fees).unwrap_err();
        assert!(short.to_string().contains("below price"), "{short}");
        let long = check_deposit(&open(1_001_012 + 330), &q.graph, &q.fees).unwrap_err();
        assert!(long.to_string().contains("absorbed"), "{long}");
    }

    /// Her Base commits to the notes she funds her part with, worth exactly
    /// her part, and to the script she names for the default and the fee
    /// the hub keeps of her reserve there; the graph's default returns her
    /// reserve to that script, the hub's share and every dispute payout
    /// still to the payout scripts.
    #[test]
    fn a_base_commits_to_her_funded_notes_and_the_script_her_default_pays_her_reserve_to() {
        let id = [3; 32];
        let q = Quote::from_base(&testing::base(&id));
        let keys = HolderKeys::derive(&[1; 32], &id);
        let digest = keys.public().request_keys().unwrap().digest();
        let close = wallet_script(9);
        let offer_close = wire::CloseOffer {
            script: close.clone(),
            fee: 700,
        };
        let open = wire::Open {
            setup: None,
            party: keys.party.public(),
            claim_key: keys.claim_key(),
            deposit: OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            },
            coin: TxOut {
                value: Amount::from_sat(1_001_012),
                script_pubkey: ScriptBuf::new_p2tr(SECP256K1, keys.claim_key(), None),
            },
            wanted: wire::Wanted {
                request_height: 100,
                close_height: 1000,
                response_window: 24,
            },
            mock: true,
            request_keys: digest,
            funded: testing::funded(),
            close: offer_close.clone(),
        };
        let hub_keys = HubKeys::from_secret(&[2; 32]);
        let hub = graph::party(&hub_keys.party.public());
        let checkpoint = q.chain.checkpoint.clone();
        let b = offer(&q, id, &open, &Trust::mock(), &checkpoint, hub.clone()).unwrap();
        assert_eq!(b.parts().holder_wots, digest);
        assert_eq!(
            b.parts().funded,
            licash::spend::funded_root(&open.funded.outputs).unwrap()
        );
        let committed = b.parts().close.clone();
        assert_eq!(committed.script, close.to_bytes());
        assert_eq!(committed.fee, 700);
        // Her payout script is not what she named, and the open survives the
        // wire.
        assert_ne!(open.party.payout_spk, close);
        assert_eq!(wire::Open::decode(&open.encode()).unwrap(), open);
        for cut in [1, 9, 33] {
            assert!(wire::Open::decode(&open.encode()[..open.encode().len() - cut]).is_err());
        }

        // The default pays her reserve to the script she named, the hub its
        // share to its own.
        let (holder, hub_pub) = (keys.public(), hub_keys.public());
        let babe = graph::build(
            &b,
            &holder,
            &hub_pub,
            graph::draft_hmsg(b.parts().recipe.kept),
        )
        .unwrap();
        let set = babe.presign(OutPoint::null()).unwrap();
        let default = set.iter().find(|p| p.name == "default").unwrap();
        assert_eq!(default.tx.output.len(), 2);
        assert_eq!(default.tx.output[0].script_pubkey, close);
        assert_eq!(
            default.tx.output[0].value.to_sat(),
            b.parts().graph.reserve_alice
        );
        assert_eq!(
            default.tx.output[1].script_pubkey,
            graph::party_pub(&hub).unwrap().payout_spk
        );

        // Outputs worth other than her part, too few or too many: nothing
        // opens.
        let output = |n: u64| {
            let point = licash::crypto::generator_mul(&n.into());
            licash::spend::FundedOutput::new(
                licash::crypto::Point::from_projective(&point),
                licash::amount::Msat::sats(n),
            )
            .unwrap()
        };
        for (outputs, error) in [
            (vec![output(8)], "worth 8"),
            (vec![output(8), output(4), output(1)], "worth 13"),
            (vec![output(11)], "worth 11"),
            (vec![], "1 to"),
            (
                (0..=licash::claim::MAX_ITEMS).map(|_| output(1)).collect(),
                "1 to",
            ),
        ] {
            let other = wire::Open {
                funded: wire::FundedNotes {
                    ephemeral: output(3).commitment(),
                    outputs,
                },
                ..open.clone()
            };
            let e = offer(&q, id, &other, &Trust::mock(), &checkpoint, hub.clone()).unwrap_err();
            assert!(e.to_string().contains(error), "{e}");
        }
        // A quote of no part of hers opens nothing.
        let mut none = q.clone();
        none.graph.deposit_units = 0;
        let e = offer(&none, id, &open, &Trust::mock(), &checkpoint, hub.clone()).unwrap_err();
        assert!(e.to_string().contains("funded"), "{e}");
        // Neither does a fee that leaves no notes worth a dust output.
        let dear = wire::Open {
            close: wire::CloseOffer {
                fee: b.parts().graph.reserve_alice,
                ..offer_close
            },
            ..open.clone()
        };
        let e = offer(&q, id, &dear, &Trust::mock(), &checkpoint, hub).unwrap_err();
        assert!(e.to_string().contains("default close"), "{e}");
    }

    #[test]
    fn funding_keeps_the_deposit_whole_and_the_segwit_txid() {
        let id = [3; 32];
        let base = testing::base(&id);
        let keys = HolderKeys::derive(&[1; 32], &id);
        let hub = HubKeys::from_secret(&[2; 32]);
        let coin = TxOut {
            value: Amount::from_sat(1_001_012),
            script_pubkey: ScriptBuf::new_p2tr(SECP256K1, keys.claim_key(), None),
        };
        let open = wire::Open {
            setup: None,
            party: keys.party.public(),
            claim_key: keys.claim_key(),
            deposit: OutPoint {
                txid: Txid::from_byte_array([4; 32]),
                vout: 0,
            },
            coin: coin.clone(),
            wanted: wire::Wanted {
                request_height: 100,
                close_height: 1000,
                response_window: 24,
            },
            mock: true,
            request_keys: keys.public().request_keys().unwrap().digest(),
            funded: testing::funded(),
            close: testing::close(),
        };
        let graph =
            graph::build(&base, &keys.public(), &hub.public(), graph::draft_hmsg(2)).unwrap();
        let out = contract_output(&graph).unwrap();
        let funding = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: open.deposit,
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([8; 32]),
                        vout: 0,
                    },
                    ..Default::default()
                },
            ],
            // Her coin is spent whole: no change of hers comes of it.
            output: vec![out.clone()],
        };
        let total: u64 = funding.output.iter().map(|o| o.value.to_sat()).sum();
        let hub_coin = TxOut {
            value: Amount::from_sat(total + 100 - coin.value.to_sat()),
            script_pubkey: coin.script_pubkey.clone(),
        };
        let prevouts = vec![coin, hub_coin];
        check_funds(&base, &open, &funding, &prevouts, &out).unwrap();
        let mut bad = funding.clone();
        bad.input[1].previous_output = open.deposit;
        assert!(check_funds(&base, &open, &bad, &prevouts, &out).is_err());
        let mut bad = funding.clone();
        bad.output[0].value -= Amount::from_sat(1);
        assert!(check_funds(&base, &open, &bad, &prevouts, &out).is_err());
        let mut bad = funding.clone();
        bad.input[1].script_sig = ScriptBuf::from_bytes(vec![0x51]);
        assert!(check_funds(&base, &open, &bad, &prevouts, &out).is_err());
        let mut bad = prevouts.clone();
        bad[1].script_pubkey = ScriptBuf::from_bytes(vec![0x51]);
        assert!(check_funds(&base, &open, &funding, &bad, &out).is_err());
        let mut bad = prevouts.clone();
        bad[0].value += Amount::from_sat(1);
        assert!(check_funds(&base, &open, &funding, &bad, &out).is_err());
        let mut bad = prevouts;
        bad[1].value += Amount::from_sat(100000);
        assert!(check_funds(&base, &open, &funding, &bad, &out).is_err());
    }
    /// A holder and a hub of four instances, two kept, the hub's terms sent:
    /// the terms she has not taken yet, her machine as it was at her Open.
    fn at_terms() -> (Holder, Hub, Vec<Out>, Vec<Out>, Context) {
        let id = [3; 32];
        let q = Quote::from_base(&testing::base(&id));
        let ctx = Context {
            tip: 1,
            trust: Trust::mock(),
        };
        let key = HolderKeys::derive(&[1; 32], &id).party.funding;
        let wanted = wire::Wanted {
            request_height: q.graph.request_height,
            close_height: q.graph.close_height,
            response_window: q.graph.response_window,
        };
        let (a, first) = Holder::with_id(
            Start {
                setup: None,
                seed: [1; 32],
                quote: q.clone(),
                checkpoint: q.chain.checkpoint.clone(),
                deposit: OutPoint {
                    txid: Txid::from_byte_array([4; 32]),
                    vout: 0,
                },
                coin: TxOut {
                    value: Amount::from_sat(1_001_012),
                    script_pubkey: ScriptBuf::new_p2tr(SECP256K1, key.x_only_public_key().0, None),
                },
                payout: wallet_script(5),
                wanted,
                funded: testing::funded(),
                close: testing::close(),
            },
            id,
            &ctx,
        )
        .unwrap();
        let bounds = Bounds {
            lock: 2000,
            response_window: 24,
        };
        let mut h = Hub::with(&[2; 32], q, Some(bounds));
        h.payout = Some(wallet_script(6));
        let terms = h
            .step(Input::Message(sent(&first, Kind::Open)), &ctx)
            .unwrap();
        (a, h, first, terms, ctx)
    }

    /// The terms' step takes the commitments another worker built from her
    /// job as it builds them itself: the same commitment, the same state, and
    /// the job only for the terms that start them.
    #[test]
    fn commitments_built_apart_are_the_ones_built_in_the_step() {
        let (mut a, _, first, terms, ctx) = at_terms();
        let terms = || Input::Message(sent(&terms, Kind::Terms));
        let mut apart = Holder::load(&a.to_bytes(), &[1; 32], &ctx).unwrap();
        // No job for what is not terms.
        let open = Input::Message(sent(&first, Kind::Open));
        assert!(a.terms_garbling(&open, &ctx).unwrap().is_none());
        let spec = a.terms_garbling(&terms(), &ctx).unwrap().unwrap();
        assert_eq!(spec.instances(), 4);
        let spec = GarbleSpec::decode(&spec.encode()).unwrap();
        let pairs = spec.prepare().commitments(1..5).unwrap();
        // Commitments of another number of instances are refused whole.
        let short = pairs[..3].to_vec();
        assert!(apart
            .step_with(terms(), &ctx, Some(short))
            .unwrap_err()
            .to_string()
            .contains("not 4"));
        assert_eq!(apart.to_bytes(), a.to_bytes());
        let built = a.step(terms(), &ctx).unwrap();
        let given = apart.step_with(terms(), &ctx, Some(pairs)).unwrap();
        assert_eq!(sent(&given, Kind::Commit), sent(&built, Kind::Commit));
        assert_eq!(apart.to_bytes(), a.to_bytes());
        // Taken, the terms need no more garbling.
        assert!(a.terms_garbling(&terms(), &ctx).unwrap().is_none());
    }

    /// A pool wrong at the instance checked is refused before anything is
    /// committed, in its commitment or its hashlock; wrong where none is
    /// checked it is taken, for the instance served to find.
    #[test]
    fn a_pools_wrong_pair_is_refused_where_the_step_checks() {
        let (a, _, _, terms, ctx) = at_terms();
        let terms = || Input::Message(sent(&terms, Kind::Terms));
        let spec = a.terms_garbling(&terms(), &ctx).unwrap().unwrap();
        let right = spec.prepare().commitments(1..5).unwrap();
        let before = a.to_bytes();
        // Instance `at + 1` wrong in its hashlock or its commitment, and the
        // instance `check` names (modulo four) the one built here.
        let step = |at: usize, hashlock: bool, check: u32| {
            let mut holder = Holder::load(&before, &[1; 32], &ctx).unwrap();
            let mut pairs = right.clone();
            match hashlock {
                true => pairs[at].1[0] ^= 1,
                false => pairs[at].0[0] ^= 1,
            }
            let outcome = holder.step_checked(terms(), &ctx, Some(pairs), check);
            (outcome, holder.to_bytes())
        };
        let (outcome, state) = step(2, false, 2);
        let error = outcome.unwrap_err();
        assert_eq!(error.downcast_ref::<Mismatch>().unwrap().instance, 3);
        assert_eq!(state, before, "nothing taken");
        // The index is taken modulo the instances there are.
        let (outcome, state) = step(1, true, 1 + 4);
        let error = outcome.unwrap_err();
        assert_eq!(error.downcast_ref::<Mismatch>().unwrap().instance, 2);
        assert_eq!(state, before);
        // Wrong elsewhere than where it is checked, it is taken.
        let (outcome, state) = step(2, false, 0);
        outcome.unwrap();
        assert_ne!(state, before);
    }

    /// The check made on an instance another worker built is the same check:
    /// a right one lets the pool's pairs through to the same state as one
    /// built here, a wrong pair or a wrong instance refuses them before
    /// anything is committed, and a number out of range is no check.
    #[test]
    fn a_check_built_elsewhere_checks_as_one_built_here() {
        let (a, _, _, terms, ctx) = at_terms();
        let terms = || Input::Message(sent(&terms, Kind::Terms));
        let spec = a.terms_garbling(&terms(), &ctx).unwrap().unwrap();
        let right = spec.prepare().commitments(1..5).unwrap();
        let before = a.to_bytes();
        assert!((1..=4).contains(&spec.spot()));
        let built = |i: u32| spec.prepare().instance(i).unwrap();
        let step = |pairs: Vec<(Hash, Hash)>, at: u32, bytes: &[u8]| {
            let mut holder = Holder::load(&before, &[1; 32], &ctx).unwrap();
            let outcome = holder.step_with_spot(terms(), &ctx, pairs, (at, bytes));
            (outcome, holder.to_bytes())
        };
        // Right: the state is the one of a check built here.
        let mut here = Holder::load(&before, &[1; 32], &ctx).unwrap();
        here.step_with(terms(), &ctx, Some(right.clone())).unwrap();
        let (outcome, state) = step(right.clone(), 3, &built(3));
        outcome.unwrap();
        assert_eq!(state, here.to_bytes());
        // A pair wrong where it is checked.
        let mut wrong = right.clone();
        wrong[2].0[0] ^= 1;
        let (outcome, state) = step(wrong.clone(), 3, &built(3));
        assert_eq!(
            outcome
                .unwrap_err()
                .downcast_ref::<Mismatch>()
                .unwrap()
                .instance,
            3
        );
        assert_eq!(state, before, "nothing taken");
        // The instance of another number than it says is no match either.
        let (outcome, state) = step(right.clone(), 3, &built(2));
        assert_eq!(
            outcome
                .unwrap_err()
                .downcast_ref::<Mismatch>()
                .unwrap()
                .instance,
            3
        );
        assert_eq!(state, before);
        // Not an instance, or out of range: refused, nothing taken.
        for (at, bytes) in [(3, vec![1, 2, 3]), (0, built(1)), (5, built(1))] {
            let (outcome, state) = step(right.clone(), at, &bytes);
            assert!(outcome.is_err(), "{at}");
            assert!(
                outcome.unwrap_err().downcast_ref::<Mismatch>().is_none(),
                "{at}"
            );
            assert_eq!(state, before);
        }
    }

    /// What is served is the instance committed to, whoever built it: a
    /// pool's bytes of another instance, or of none, are refused, as is a
    /// commitment kept wrongly (a pool's, which the step's one check let by)
    /// when she builds it herself.
    #[test]
    fn an_instance_not_the_one_committed_to_is_refused_when_served() {
        let (mut a, mut h, _, terms, ctx) = at_terms();
        let commit = a
            .step(Input::Message(sent(&terms, Kind::Terms)), &ctx)
            .unwrap();
        let chosen = h
            .step(Input::Message(sent(&commit, Kind::Commit)), &ctx)
            .unwrap();
        a.step(Input::Message(sent(&chosen, Kind::Choose)), &ctx)
            .unwrap();
        let kept = a.kept.clone().unwrap();
        let (k, other) = (kept[0], kept[1]);
        let bytes = a.instance(k).unwrap();
        a.check_instance(k, &bytes).unwrap();
        let wrong = a.instance_garbling(k).unwrap().prepare().instance(other);
        let error = a.check_instance(k, &wrong.unwrap()).unwrap_err();
        assert!(error.to_string().contains("committed to"), "{error}");
        assert!(a.check_instance(k, &bytes[1..]).is_err());
        let unkept = (1..=4).find(|i| !kept.contains(i)).unwrap();
        assert!(a.check_instance(unkept, &bytes).is_err());
        a.hmsg[k as usize - 1][0] ^= 1;
        assert!(a.instance(k).is_err());
        assert!(a.check_instance(k, &bytes).is_err());
    }

    /// One complete opening of `b` under mock proofs, restarted at every
    /// boundary, to the funded contract on both sides: the holder, the hub,
    /// their context and the instances the hub kept. `b` is
    /// [`testing::base`]'s, of any graph id.
    fn funded_opening(b: &Base) -> (Holder, Hub, Context, Vec<(u32, Vec<u8>)>) {
        let id = b.parts().nonce;
        let graph_id = b.parts().graph.id;
        let q = Quote::from_base(b);
        let ctx = Context {
            tip: 1,
            trust: Trust::mock(),
        };
        let key = HolderKeys::derive(&[1; 32], &id).party.funding;
        let coin = TxOut {
            value: Amount::from_sat(price(&q.graph, &q.fees).unwrap()),
            script_pubkey: ScriptBuf::new_p2tr(SECP256K1, key.x_only_public_key().0, None),
        };
        let wanted = wire::Wanted {
            request_height: q.graph.request_height,
            close_height: q.graph.close_height,
            response_window: q.graph.response_window,
        };
        let (mut a, first) = Holder::with_id(
            Start {
                setup: None,
                seed: [1; 32],
                quote: q.clone(),
                checkpoint: q.chain.checkpoint.clone(),
                deposit: OutPoint {
                    txid: Txid::from_byte_array([4; 32]),
                    vout: 0,
                },
                coin: coin.clone(),
                payout: wallet_script(5),
                wanted,
                funded: testing::funded(),
                close: testing::close_at(graph_id),
            },
            id,
            &ctx,
        )
        .unwrap();
        let bounds = Bounds {
            lock: 2000,
            response_window: 24,
        };
        let mut h = Hub::with(&[2; 32], q.clone(), Some(bounds));
        h.payout = Some(wallet_script(6));
        // An Open that binds no request keys opens nothing: the statement
        // could be proved of an exit she never started.
        let open = Envelope::from_bytes(&sent(&first, Kind::Open))
            .unwrap()
            .body;
        let unbound = wire::Open {
            request_keys: [0; 32],
            ..wire::Open::decode(&open).unwrap()
        };
        let mut fresh = Hub::with(&[2; 32], q, Some(bounds));
        fresh.payout = Some(wallet_script(6));
        let error = fresh
            .step(message(graph_id, id, Kind::Open, unbound.encode()), &ctx)
            .unwrap_err();
        assert!(error.to_string().contains("identity"), "{error}");
        let terms = h
            .step(Input::Message(sent(&first, Kind::Open)), &ctx)
            .unwrap();
        // Bound, Base is on her keys.
        let request_keys = a.keys.public().request_keys().unwrap();
        assert_eq!(h.base().unwrap().parts().holder_wots, request_keys.digest());
        reload(&mut a, &mut h, &ctx);
        let commit = a
            .step(Input::Message(sent(&terms, Kind::Terms)), &ctx)
            .unwrap();
        reload(&mut a, &mut h, &ctx);
        // A commitment under other keys than Base binds is refused.
        let body = Envelope::from_bytes(&sent(&commit, Kind::Commit))
            .unwrap()
            .body;
        let swapped = wire::Commit {
            holder: HolderKeys::derive(&[8; 32], &id).public(),
            ..wire::Commit::decode(&body).unwrap()
        };
        let mut other = Hub::load(&h.to_bytes(), &ctx).unwrap();
        let error = other
            .step(message(graph_id, id, Kind::Commit, swapped.encode()), &ctx)
            .unwrap_err();
        assert!(error.to_string().contains("Base binds"), "{error}");
        let chosen = h
            .step(Input::Message(sent(&commit, Kind::Commit)), &ctx)
            .unwrap();
        // Replayed, or the hub loaded again, it compiles no statement: the
        // draft is kept.
        let builds = graph::BUILDS.with(std::cell::Cell::get);
        let replay = h
            .step(Input::Message(sent(&commit, Kind::Commit)), &ctx)
            .unwrap();
        assert_eq!(replay, chosen);
        h = Hub::load(&h.to_bytes(), &ctx).unwrap();
        assert_eq!(graph::BUILDS.with(std::cell::Cell::get), builds);
        reload(&mut a, &mut h, &ctx);
        let opened = a
            .step(Input::Message(sent(&chosen, Kind::Choose)), &ctx)
            .unwrap();
        reload(&mut a, &mut h, &ctx);
        assert_eq!(
            a.step(Input::Message(sent(&chosen, Kind::Choose)), &ctx)
                .unwrap(),
            opened
        );
        let original = a.to_bytes();
        let different: Vec<_> = (1..=4)
            .filter(|i| !a.kept.as_ref().unwrap().contains(i))
            .collect();
        assert!(a
            .step(
                message(
                    graph_id,
                    id,
                    Kind::Choose,
                    wire::Choose { kept: different }.encode()
                ),
                &ctx
            )
            .is_err());
        assert_eq!(a.to_bytes(), original);
        let Out::Fund { outputs, .. } = chosen
            .iter()
            .find(|o| matches!(o, Out::Fund { .. }))
            .unwrap()
        else {
            unreachable!()
        };
        let hub_coin = TxOut {
            value: Amount::from_sat(2000000),
            script_pubkey: coin.script_pubkey.clone(),
        };
        let total_out: u64 = outputs.iter().map(|o| o.value.to_sat()).sum();
        let mut outputs = outputs.clone();
        outputs.push(TxOut {
            value: Amount::from_sat(coin.value.to_sat() + 2_000_000 - total_out - 100),
            script_pubkey: graph::party_pub(&h.base().unwrap().parts().parties[1])
                .unwrap()
                .payout_spk,
        });
        let funding = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: a.deposit(),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([8; 32]),
                        vout: 0,
                    },
                    ..Default::default()
                },
            ],
            output: outputs,
        };
        let prevouts = vec![coin, hub_coin];
        let ack = h
            .step(
                Input::Funded {
                    funding: funding.clone(),
                    prevouts: prevouts.clone(),
                },
                &ctx,
            )
            .unwrap();
        assert!(ack.is_empty());
        reload(&mut a, &mut h, &ctx);
        assert!(h
            .step(Input::Message(sent(&opened, Kind::Opened)), &ctx)
            .unwrap()
            .is_empty());
        assert!(h
            .step(Input::Message(sent(&opened, Kind::Opened)), &ctx)
            .unwrap()
            .is_empty());
        let mut offer = vec![];
        let kept = a.kept.clone().unwrap();
        let mut stored_instance = vec![];
        for i in kept {
            let bytes = a.instance(i).unwrap();
            // Even if a malformed circuit was committed before the choice,
            // keeping it must fail before any funding signature leaves.
            let mut bad = Instance::from_bytes(&bytes).unwrap();
            bad.gc.ands.pop();
            let mut adversarial = Hub::load(&h.to_bytes(), &ctx).unwrap();
            adversarial.commit.as_mut().unwrap().commitments[i as usize - 1] = bad.commitment();
            let before = adversarial.to_bytes();
            let err = adversarial
                .step(
                    message(
                        graph_id,
                        id,
                        Kind::Instance,
                        wire::Instance {
                            i,
                            bytes: bad.to_bytes(),
                        }
                        .encode(),
                    ),
                    &ctx,
                )
                .unwrap_err();
            assert!(err.to_string().contains("invalid instance"), "{err}");
            assert_eq!(adversarial.to_bytes(), before);
            stored_instance.push((i, bytes.clone()));
            offer = h
                .step(
                    message(
                        graph_id,
                        id,
                        Kind::Instance,
                        wire::Instance { i, bytes }.encode(),
                    ),
                    &ctx,
                )
                .unwrap();
            assert!(matches!(offer.first(), Some(Out::Keep { i: n, .. }) if *n == i));
            reload(&mut a, &mut h, &ctx);
        }
        // She signs her deposit into F first, before her consent leaves.
        let sign = a
            .step(Input::Message(sent(&offer, Kind::Offer)), &ctx)
            .unwrap();
        let Out::Sign { mut funding, .. } = sign[0].clone() else {
            panic!("not signing");
        };
        sign_deposit(&mut funding, 0, &prevouts, &key);
        // A wallet's result cannot sign the hub's inputs for it.
        funding.input[1].witness = Witness::from_slice(&[b"spoiled"]);
        let consent = a.step(Input::Signed(funding), &ctx).unwrap();
        assert_eq!(a.phase(), Phase::Funded);
        assert!(!a.wholly_funded());
        reload(&mut a, &mut h, &ctx);
        assert_eq!(a.signed_at(), Some(ctx.tip));
        assert_eq!(
            sent(&a.pending().unwrap(), Kind::Consent),
            sent(&consent, Kind::Consent)
        );
        // A consent whose deposit she did not sign is refused, the hub
        // unchanged.
        let envelope = Envelope::from_bytes(&sent(&consent, Kind::Consent)).unwrap();
        let mut unsigned = wire::Consent::decode(&envelope.body).unwrap();
        let theirs = unsigned.deposit.clone();
        let before = h.to_bytes();
        for witness in [Witness::new(), Witness::from_slice(&[[7u8; 64]])] {
            unsigned.deposit = witness;
            assert!(h
                .step(
                    message(graph_id, id, Kind::Consent, unsigned.encode()),
                    &ctx
                )
                .is_err());
            assert_eq!(h.to_bytes(), before);
        }
        unsigned.deposit = theirs;
        let sign = h
            .step(
                message(graph_id, id, Kind::Consent, unsigned.encode()),
                &ctx,
            )
            .unwrap();
        reload(&mut a, &mut h, &ctx);
        let Out::Sign { mut funding, .. } = sign[0].clone() else {
            panic!("not signing");
        };
        assert!(funding.input[0].witness.is_empty());
        sign_deposit(&mut funding, 1, &prevouts, &key);
        // The hub's wallet signs its inputs alone, and F leaves whole.
        let funded = h.step(Input::Signed(funding), &ctx).unwrap();
        assert!(matches!(&funded[0], Out::Broadcast(f) if wholly_signed(f)));
        reload(&mut a, &mut h, &ctx);
        assert_eq!(h.phase(), HubPhase::Funded);
        assert!(!a.abandonable());
        assert!(!h.abandonable());
        // Her deposit signed otherwise in the hub's answer is refused.
        let envelope = Envelope::from_bytes(&sent(&funded, Kind::Funded)).unwrap();
        let mut poisoned = wire::Funded::decode(&envelope.body).unwrap();
        poisoned.funding.input[0].witness = Witness::from_slice(&[b"spoiled"]);
        assert!(a
            .step(message(graph_id, id, Kind::Funded, poisoned.encode()), &ctx)
            .is_err());
        assert!(!a.wholly_funded());
        // Another signature of hers, as one she sent before, left
        // unstored, and signed again since: hers, taken.
        let mut resigned = poisoned.clone();
        let hash = SighashCache::new(&resigned.funding)
            .taproot_key_spend_signature_hash(0, &Prevouts::All(&prevouts), TapSighashType::Default)
            .unwrap();
        let tweaked = key.tap_tweak(SECP256K1, None);
        let sig = SECP256K1.sign_schnorr_with_aux_rand(
            &Message::from_digest(hash.to_byte_array()),
            tweaked.as_keypair(),
            &[9; 32],
        );
        resigned.funding.input[0].witness = Witness::from_slice(&[sig.as_ref()]);
        assert_ne!(resigned.funding, a.funded.clone().unwrap());
        let mut other = Holder::load(&a.to_bytes(), &[1; 32], &ctx).unwrap();
        other
            .step(message(graph_id, id, Kind::Funded, resigned.encode()), &ctx)
            .unwrap();
        assert!(other.wholly_funded());
        let other = Holder::load(&other.to_bytes(), &[1; 32], &ctx).unwrap();
        assert_eq!(other.funded, Some(resigned.funding));
        a.step(Input::Message(sent(&funded, Kind::Funded)), &ctx)
            .unwrap();
        reload(&mut a, &mut h, &ctx);
        assert!(a.wholly_funded());
        // Either side asked again answers F as it stands.
        let again = h
            .step(Input::Message(sent(&consent, Kind::Consent)), &ctx)
            .unwrap();
        assert_eq!(sent(&again, Kind::Funded), sent(&funded, Kind::Funded));
        h.step(
            Input::Message(sent(&a.pending().unwrap(), Kind::Funded)),
            &ctx,
        )
        .unwrap();
        (a, h, ctx, stored_instance)
    }

    /// Writes the stored states of a funded opening of graph
    /// `LICASH_FIXTURE_GRAPH` and program `LICASH_FIXTURE_PROGRAM`
    /// (`tests/generations/base8-graph<id>-<program>/`,
    /// read by `tests/generations.rs`) when `LICASH_FIXTURES_WRITE` is set: the
    /// bytes `Hub::to_bytes` and `Holder::to_bytes` give, which the hub's
    /// store and the holder's keep as they are. Run once, when the
    /// generation is added: the files are frozen and this refuses to
    /// overwrite them. A mock opening: its Base names the mock program.
    #[test]
    fn write_generation_rows() {
        if std::env::var("LICASH_FIXTURES_WRITE").is_err() {
            return;
        }
        let graph: u32 = std::env::var("LICASH_FIXTURE_GRAPH")
            .expect("LICASH_FIXTURE_GRAPH")
            .parse()
            .unwrap();
        let (a, h, _, _) = funded_opening(&testing::base_at(&[graph as u8; 32], graph));
        let program = std::env::var("LICASH_FIXTURE_PROGRAM").expect("LICASH_FIXTURE_PROGRAM");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "tests/generations/base8-graph{graph}-{}",
            &program[..8]
        ));
        let digest = h.signed().unwrap().base.digest();
        let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        for (file, bytes) in [
            ("hub-state.bin", h.to_bytes()),
            ("holder-state.bin", a.to_bytes()),
            ("state-base-digest.hex", format!("{digest}\n").into_bytes()),
        ] {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(file))
                .unwrap_or_else(|e| panic!("{file} is frozen: {e}"));
            std::io::Write::write_all(&mut out, &bytes).unwrap();
        }
    }

    /// The slim graph (id 18, [`licash::recovery::SLIM_FROM`]) opened whole
    /// and disputed: its messages are of version 4, the hub signs π1 with a
    /// Winternitz key, her payouts carry no `equiv_b` leaf and no reserve of
    /// hers, and no output of it is below dust. Her commitment is funded by a
    /// coin of her own, there being no purse.
    #[test]
    fn a_slim_graph_opens_and_the_hub_proves_the_dispute() {
        let graph_id = licash::recovery::SLIM_FROM;
        let (a, h, ctx, stored_instance) =
            funded_opening(&testing::base_at(&[graph_id as u8; 32], graph_id));
        // Every message of it is of version 4, and of no other graph's.
        for out in a.pending().unwrap().iter().chain(&h.pending().unwrap()) {
            if let Out::Send(bytes) = out {
                assert_eq!(&bytes[4..6], &wire::VERSION_WOTS.to_be_bytes());
                assert!(Envelope::from_bytes_for(bytes, graph_id).is_ok());
                assert!(Envelope::from_bytes_for(bytes, graph_id - 1).is_err());
            }
        }
        let ao = a.signed().unwrap();
        let ho = h.signed().unwrap();
        assert_eq!(ao.funding, ho.funding);
        assert!(matches!(ao.hub.pi1, graph::HubPi1::Wots(_)));
        let g = &ao.base.parts().graph;
        assert_eq!(g.reserve_alice, 0);
        assert!(ao.babe.purse().is_none());
        // The default pays the hub alone.
        let default = ho.default_close().unwrap();
        assert_eq!(default.output.len(), 1);
        assert_eq!(default.output[0].script_pubkey, wallet_script(6));
        assert_eq!(default.output[0].value, ao.babe.value());
        // No request output past her slot and the anchor: no purse.
        let request = ao.request(&a.keys, 3072, &[9; 32]).unwrap();
        assert_eq!(request.output.len(), graph::PURSE_VOUT as usize);
        assert_eq!(ho.requested_b(&request).unwrap(), (3072, [9; 32]));
        // No output of the graph is below the dust limit, and no payout has
        // an `equiv_b` leaf to sweep.
        for p in &ao.set {
            for o in &p.tx.output {
                assert!(o.value.to_sat() >= g.dust, "{}: {}", p.name, o.value);
            }
        }
        for name in ["request_timeout", "contest_timeout", "failure", "success"] {
            let tx = &crate::dispute::presign(&ao.set, name).unwrap().tx;
            assert!(crate::dispute::equivocated(&ao.babe, tx, &ao.holder.b_key)
                .unwrap()
                .is_empty());
        }
        // What R and each terminal weigh stays within what the reserve's
        // sizes count (the terminal with her fee coin, at her margin of 2).
        eprintln!("graph 18 request: {} vB", request.vsize());
        assert!(request.vsize() as u64 <= crate::reserve::R_VSIZE);
        let quoted = Quote::from_base(&ao.base).graph;
        for name in [
            "respond_timeout",
            "contest_timeout",
            "request_timeout",
            "success",
            "failure",
        ] {
            let p = crate::dispute::presign(&ao.set, name).unwrap();
            let fee_coin = TxOut {
                value: Amount::from_sat(330),
                script_pubkey: crate::dispute::fee_script(&a.keys.party.payment).unwrap(),
            };
            let tx = crate::dispute::add_fee(
                ao.finish(name, vec![]).unwrap(),
                p.prevout.clone(),
                (OutPoint::null(), fee_coin),
                &a.keys.party.payment,
            )
            .unwrap();
            eprintln!("graph 18 {name}: {} vB", tx.vsize());
            assert!(
                2 * tx.vsize() as u64 <= crate::reserve::terminal_vsize(&quoted),
                "{name}"
            );
        }
        // The table of docs/sp1.md, of a graph of 17 bits (9 outputs a
        // payout) as it quotes graph 17's, signed with placeholders.
        let mut wide = testing::base_at(&[graph_id as u8; 32], graph_id)
            .parts()
            .clone();
        wide.graph.bits = 17;
        wide.cap = (1 << 17) - 1;
        let wide = Base::new(wide).unwrap();
        let set = graph::build(&wide, &ao.holder, &ao.hub, graph::draft_hmsg(2))
            .unwrap()
            .presign(OutPoint::null())
            .unwrap();
        let weigh = |name: &str, fee: bool| {
            let p = crate::dispute::presign(&set, name).unwrap();
            let tx = p.finish(vec![], &[0; 64], &[0; 64]);
            match fee {
                true => crate::dispute::add_fee(
                    tx,
                    p.prevout.clone(),
                    (
                        OutPoint::null(),
                        TxOut {
                            value: Amount::from_sat(330),
                            script_pubkey: crate::dispute::fee_script(&a.keys.party.payment)
                                .unwrap(),
                        },
                    ),
                    &a.keys.party.payment,
                )
                .unwrap()
                .vsize(),
                false => tx.vsize(),
            }
        };
        for name in ["respond", "contest"] {
            eprintln!("graph 18 of 17 bits {name}: {} vB", weigh(name, false));
        }
        let mut widest = 0;
        for name in [
            "respond_timeout",
            "contest_timeout",
            "request_timeout",
            "success",
            "failure",
        ] {
            let vsize = weigh(name, true);
            eprintln!("graph 18 of 17 bits {name} with its fee coin: {vsize} vB");
            widest = widest.max(vsize as u64);
        }
        assert!(2 * widest <= crate::reserve::terminal_vsize(&Quote::from_base(&wide).graph));
        // Her commitment is funded by her coin, never a purse.
        let key = &a.keys.party.payment;
        let coin = (
            OutPoint {
                txid: Txid::from_byte_array([6; 32]),
                vout: 1,
            },
            TxOut {
                value: Amount::from_sat(5_000),
                script_pubkey: crate::dispute::fee_script(key).unwrap(),
            },
        );
        let sign = |tx: &mut Transaction, prevouts: &[TxOut]| {
            crate::dispute::sign_fee_input(key, tx, 0, prevouts)
        };
        assert!(ao
            .commitment(&a.keys, &request, &[1, 2, 3], Amount::from_sat(300))
            .is_err());
        let c = ao
            .commitment_from(
                &a.keys,
                std::slice::from_ref(&coin),
                &[1, 2, 3],
                Amount::from_sat(300),
                sign,
            )
            .unwrap();
        assert_eq!(c.input[0].previous_output, coin.0);
        assert!(!c.input[0].witness.is_empty());
        assert_eq!(c.output.len(), 2);
        let committed = crate::dispute::COMMITTED as usize;
        assert_eq!(c.output[committed].value.to_sat(), 330);
        assert_eq!(
            c.output[committed].script_pubkey,
            crate::dispute::envelope_tree(key, &[1, 2, 3])
                .unwrap()
                .script_pubkey()
        );
        assert_eq!(c.output[committed + 1].value.to_sat(), 5_000 - 330 - 300);
        assert_eq!(
            c.output[committed + 1].script_pubkey,
            crate::dispute::fee_script(key).unwrap()
        );
        // Not from coins that leave no rest of a dust limit, nor none.
        assert!(ao
            .commitment_from(
                &a.keys,
                std::slice::from_ref(&coin),
                &[1, 2, 3],
                Amount::from_sat(4_400),
                sign
            )
            .is_err());
        assert!(ao
            .commitment_from(&a.keys, &[], &[1, 2, 3], Amount::ZERO, sign)
            .is_err());
        // The hub responds and asserts under its Winternitz key.
        let response = ho.respond(&h.keys, 1024).unwrap();
        assert_eq!(crate::graph::responded(&ho.base, &response).unwrap(), 1024);
        let proof = lichen_babe::statement::mock_prove(&journal(&ao.base));
        let asserted = ho.assert(&h.keys, &proof).unwrap();
        let assertion = ao.assertion(&asserted).unwrap();
        assert!(assertion.preimages.is_empty() && assertion.wots.is_some());
        assert_eq!(assertion.digits, crate::dispute::asserted_digits(&proof));
        // No π2 and π3 on chain: she checks with the ones the hub shows.
        let (pi2, pi3) = lichen_babe::statement::pi23_to_bytes(&proof);
        assert!(ao
            .verify_assertion_with(&asserted, &[pi2, pi3].concat())
            .unwrap());
        // Its witness is Lichen's Winternitz one, much lighter than 254
        // Lamport preimages' (7,700 vB).
        eprintln!("graph 18 assert: {} vB", asserted.vsize());
        assert!(asserted.vsize() < 4_000);
        let challenge = ao.challenge(&a.keys, &asserted).unwrap();
        eprintln!("graph 18 challenge_assert: {} vB", challenge.vsize());
        let (i, bytes) = &stored_instance[0];
        // No proof on chain (π1 alone): none without the hub's own.
        assert!(ho
            .answer(&asserted, None, &challenge, *i, bytes)
            .unwrap()
            .is_none());
        assert!(ho
            .answer(&asserted, Some(proof.clone()), &challenge, *i, bytes)
            .unwrap()
            .is_some());
        // A digit re-encoded (a 15 written as 16 reads as 15, as the script
        // clamps it) is the same assertion; the same txid.
        let mut mined = asserted.clone();
        let items: Vec<Vec<u8>> = mined.input[0]
            .witness
            .iter()
            .map(|i| if i == [15] { vec![16] } else { i.to_vec() })
            .collect();
        if items != mined.input[0].witness.to_vec() {
            mined.input[0].witness = items.into();
            assert_eq!(mined.compute_txid(), asserted.compute_txid());
            assert_eq!(ho.babe.assertion(&mined).unwrap().digits, assertion.digits);
            let again = ao.challenge(&a.keys, &mined).unwrap();
            assert!(ho
                .answer(&mined, Some(proof.clone()), &again, *i, bytes)
                .unwrap()
                .is_some());
        }
        // A signature that does not verify under the key reads as nothing,
        // and a challenge of another assertion answers nothing.
        let mut forged = asserted.clone();
        let mut items = forged.input[0].witness.to_vec();
        // Past both signatures: the arguments'.
        items[3] = vec![0xee; 20];
        forged.input[0].witness = Witness::from_slice(&items);
        assert!(ho.babe.assertion(&forged).is_err());
        let _ = ctx;
    }

    /// A compact snapshot leaves out the dealing, which the seed regenerates:
    /// it loads to the same contract, under no other seed, and the whole and
    /// the compact formats are not taken for each other.
    #[test]
    fn a_compact_snapshot_regenerates_its_dealing_and_is_not_a_whole_one() {
        let (a, _, ctx, _) = funded_opening(&testing::base(&[3; 32]));
        let whole = a.to_bytes();
        let compact = a.to_compact_bytes();
        let loaded = Holder::load_compact(&compact, &[1; 32], &ctx).unwrap();
        assert_eq!(loaded.to_bytes(), whole);
        assert_eq!(loaded.to_compact_bytes(), compact);
        let commit = a.commit.as_ref().unwrap();
        let dealing = {
            let mut w = wire::Writer::default();
            w.dealing(&commit.dealing);
            w.0.len()
        };
        let sizes = format!(
            "whole {} compact {} dealing {dealing} offer {} terms {} open {} hmsg {} commitments {}",
            whole.len(),
            compact.len(),
            a.offer.as_ref().unwrap().encode().len(),
            a.terms.as_ref().unwrap().encode().len(),
            a.open.encode().len(),
            a.hmsg.len() * 32,
            commit.commitments.len() * 32,
        );
        println!("{sizes}");
        assert_eq!(whole.len() - compact.len(), dealing);
        assert!(compact.len() < whole.len() * 2 / 3, "{sizes}");
        let e = Holder::load_compact(&compact, &[2; 32], &ctx)
            .err()
            .unwrap();
        assert!(e.to_string().contains("another seed"), "{e}");
        let e = Holder::load_compact(&whole, &[1; 32], &ctx).err().unwrap();
        assert!(e.to_string().contains("not opening state"), "{e}");
        let e = Holder::load(&compact, &[1; 32], &ctx).err().unwrap();
        assert!(e.to_string().contains("not opening state"), "{e}");
        assert!(Holder::reserve(&compact).is_err());
        assert!(Hub::load(&compact, &ctx).is_err());
        let mut cut = compact[..compact.len() - 32].to_vec();
        cut[10] ^= 1;
        let digest = lichen_btc::bitcoin::hashes::sha256::Hash::hash(&cut);
        cut.extend_from_slice(digest.as_byte_array());
        assert!(Holder::load_compact(&cut, &[1; 32], &ctx).is_err());
        assert!(Holder::load_compact(&compact[..compact.len() - 1], &[1; 32], &ctx).is_err());
    }

    /// One complete opening, restarted at every boundary. It also exercises
    /// both parties' mock dispute and the one-choice-per-ID secrecy rule.
    #[test]
    fn opening_resumes_without_regarbling_and_the_hub_proves_the_dispute() {
        let (a, h, ctx, stored_instance) = funded_opening(&testing::base(&[3; 32]));
        assert_eq!(Hub::peek(&h.to_bytes()).unwrap().phase, HubPhase::Funded);
        // A peek decodes no curve point of hers: one no point at all is
        // peeked at, though the state is not loaded.
        let mut bytes = h.to_bytes();
        bytes.truncate(bytes.len() - 32);
        let commit = h.commit.as_ref().unwrap().encode();
        let at = bytes
            .windows(commit.len())
            .position(|w| w == commit.as_slice())
            .unwrap();
        bytes[at + commit.len() - 33] = 5;
        let digest = lichen_btc::bitcoin::hashes::sha256::Hash::hash(&bytes);
        bytes.extend_from_slice(digest.as_byte_array());
        assert!(Hub::load(&bytes, &ctx).is_err());
        let peeked = Hub::peek(&bytes).unwrap();
        assert_eq!(peeked.phase, HubPhase::Funded);
        assert_eq!(peeked.base.to_bytes(), h.base.as_ref().unwrap().to_bytes());
        let ao = a.signed().unwrap();
        let ho = h.signed().unwrap();
        assert_eq!(ao.funding, ho.funding);
        // Ended with no exit, the default pays her reserve to the script her
        // Base names and the hub its wallet's, signed by both: the hub adds
        // a fee coin to it.
        let default = ho.default_close().unwrap();
        let reserve = Amount::from_sat(ao.base.parts().graph.reserve_alice);
        assert_eq!(default.output[0].script_pubkey, testing::close().script);
        assert_eq!(default.output[0].value, reserve);
        assert_eq!(default.output[1].script_pubkey, wallet_script(6));
        assert_eq!(
            default.output[0].value + default.output[1].value,
            ao.babe.value()
        );
        assert_eq!(
            default.input[0].witness.len(),
            4,
            "both signatures, the leaf, its control"
        );
        let request = ao.request(&a.keys, 3072, &[9; 32]).unwrap();
        assert_eq!(ho.requested_b(&request).unwrap(), (3072, [9; 32]));
        // Her publication, a fee input added, signed over every input: its
        // carrier's signature commits to them, so none can be added.
        let slot = crate::dispute::presign(&ao.set, "request")
            .unwrap()
            .tx
            .output[licash_statement::SLOT_VOUT as usize]
            .clone();
        let fee = TxOut {
            value: Amount::from_sat(5_000),
            script_pubkey: wallet_script(5),
        };
        // Her publication spends her commitment's two outputs and her
        // request's fee coin after the slot, signed once all are in.
        let bytes = [1, 2, 3];
        let c = ao
            .commitment(&a.keys, &request, &bytes, Amount::from_sat(344))
            .unwrap();
        let mut p = ao.publication(&a.keys, &bytes, vec![fee.clone()]).unwrap();
        let mut prevouts = vec![slot.clone()];
        for vout in [crate::dispute::COMMITTED, crate::dispute::COMMITTED + 1] {
            p.input.push(TxIn {
                previous_output: OutPoint {
                    txid: c.compute_txid(),
                    vout,
                },
                ..Default::default()
            });
            prevouts.push(c.output[vout as usize].clone());
        }
        assert!(ao
            .sign_publication(&a.keys, &mut p, &prevouts[..1], &bytes)
            .is_err());
        ao.sign_publication(&a.keys, &mut p, &prevouts, &bytes)
            .unwrap();
        let sig = p.input[0].witness.nth(0).unwrap();
        assert_eq!(sig.len(), 64, "SIGHASH_DEFAULT, no sighash byte");
        let sig = lichen_btc::bitcoin::secp256k1::schnorr::Signature::from_slice(sig).unwrap();
        let leaf = ao
            .babe
            .slot()
            .unwrap()
            .leaf("publish")
            .unwrap()
            .script
            .clone();
        let verify = |tx: &Transaction, prevouts: &[TxOut]| {
            lichen_btc::sighash::verify_tapscript(&a.keys.claim_key(), &sig, tx, 0, prevouts, &leaf)
        };
        verify(&p, &prevouts).unwrap();
        let mut pinned = p.clone();
        pinned.input.push(TxIn::default());
        let mut more = prevouts.clone();
        more.push(fee.clone());
        assert!(verify(&pinned, &more).is_err());
        // The hub's reclaim and disclosure alike, sealed once their fee
        // coin is in.
        let hub_key = h.keys().party.payment.x_only_public_key().0;
        let disclose = crate::dispute::presign(&ho.set, "respond")
            .unwrap()
            .tx
            .output[licash_statement::SLOT_VOUT as usize]
            .clone();
        for (mut tx, spent, tree, name) in [
            (
                ho.reclaim(h.keys()).unwrap(),
                slot,
                ho.babe.slot().unwrap(),
                "reclaim",
            ),
            (
                ho.disclosure(h.keys(), &[4, 5, 6], vec![]).unwrap(),
                disclose,
                ho.babe.disclose().unwrap(),
                "disclose",
            ),
        ] {
            tx.input.push(TxIn::default());
            let prevouts = [spent, fee.clone()];
            ho.seal(h.keys(), &mut tx, &prevouts).unwrap();
            let sig = tx.input[0].witness.nth(0).unwrap();
            assert_eq!(sig.len(), 64, "{name}: SIGHASH_DEFAULT");
            let sig = lichen_btc::bitcoin::secp256k1::schnorr::Signature::from_slice(sig).unwrap();
            let leaf = tree.leaf(name).unwrap().script.clone();
            let verify = |tx: &Transaction, prevouts: &[TxOut]| {
                lichen_btc::sighash::verify_tapscript(&hub_key, &sig, tx, 0, prevouts, &leaf)
            };
            verify(&tx, &prevouts).unwrap();
            let mut pinned = tx.clone();
            pinned.input.push(TxIn::default());
            let more = [prevouts[0].clone(), fee.clone(), fee.clone()];
            assert!(verify(&pinned, &more).is_err(), "{name}");
            assert!(ho.seal(h.keys(), &mut tx, &prevouts[..1]).is_err());
        }
        let mut other = default.clone();
        assert!(
            ho.seal(h.keys(), &mut other, std::slice::from_ref(&fee))
                .is_err(),
            "not a slot's spend"
        );
        // Bitcoin accepts a digit of 15 written as 16 (the script clamps it
        // with OP_MIN): read as 15, as the statement does. A negative
        // digit fails the script, and the read.
        let fifteens = ao.request(&a.keys, 3072, &[0xff; 32]).unwrap();
        let rewrite = |to: &[u8]| {
            let mut tx = fifteens.clone();
            let items: Vec<Vec<u8>> = tx.input[0]
                .witness
                .iter()
                .map(|i| if i == [15] { to.to_vec() } else { i.to_vec() })
                .collect();
            tx.input[0].witness = items.into();
            tx
        };
        assert_ne!(rewrite(&[16]), fifteens);
        assert_eq!(ho.requested_b(&rewrite(&[16])).unwrap(), (3072, [0xff; 32]));
        assert!(ho.requested_b(&rewrite(&[0x81])).is_err());
        // The hub's statement checks her request against the keys the graph
        // compiles with (lichen_wots's signatures, as the script does).
        let keys = ho.holder.request_keys().unwrap();
        let signed = |tx: &Transaction| {
            let witness: Vec<&[u8]> = tx.input[0].witness.iter().collect();
            keys.signed(&witness)
        };
        assert!(signed(&request) && signed(&fifteens) && signed(&rewrite(&[16])));
        assert!(!signed(&rewrite(&[14])));
        let stranger = HolderKeys::derive(&[8; 32], &[1; 32]).public();
        let theirs = stranger.request_keys().unwrap();
        let witness: Vec<&[u8]> = request.input[0].witness.iter().collect();
        assert!(!theirs.signed(&witness));
        assert!(ao.offer.sigs.keys().all(|n| !HubProves::withheld(n)));
        assert!(ao.consent.sigs.keys().any(|n| HubProves::withheld(n)));
        let response = ho.respond(&h.keys, 1024).unwrap();
        assert_eq!(
            HubProves::responded_word(&response).unwrap().0,
            lichen_contract::payout::Word::new(1024)
        );
        assert_eq!(crate::graph::responded(&ho.base, &response).unwrap(), 1024);
        let proof = lichen_babe::statement::mock_prove(&journal(&ao.base));
        let asserted = ho.assert(&h.keys, &proof).unwrap();
        // No π2 and π3 on chain: she checks with the ones the hub shows.
        let (pi2, pi3) = lichen_babe::statement::pi23_to_bytes(&proof);
        assert!(ao
            .verify_assertion_with(&asserted, &[pi2, pi3].concat())
            .unwrap());
        let challenge = ao.challenge(&a.keys, &asserted).unwrap();
        // A contract opened before Lichen bound her dealing to the
        // journal: the hub pre-signed for the dealing of her garbler seed
        // alone, and her challenge reveals that one's secrets, valid
        // signatures under the hub's adaptor keys. Pre-signatures for
        // neither, no challenge.
        let r = &ao.base.parts().recipe;
        let unbound = |seed: [u8; 32]| {
            lichen_babe::vsss::deal(
                lichen_babe::setup::DIGITS,
                (r.instances - r.kept) as usize,
                &mut <rand_chacha::ChaCha20Rng as rand_core::SeedableRng>::from_seed(seed),
            )
            .1
        };
        let sighash = HubProves::challenge_sighash(&ao.set).unwrap();
        let mut legacy = a.signed().unwrap();
        legacy.offer.presigs = h.keys.adaptor.presign(
            &sighash,
            &points(&unbound(a.keys.garbler.derive_bytes("dealing"))),
        );
        let c = legacy.challenge(&a.keys, &asserted).unwrap();
        let args = graph::link_args(&c);
        let digits = legacy.assertion(&asserted).unwrap().digits;
        for (j, v) in digits.iter().enumerate() {
            let sig =
                lichen_btc::bitcoin::secp256k1::schnorr::Signature::from_slice(&args[2 * j + 1])
                    .unwrap();
            SECP256K1
                .verify_schnorr(&sig, &sighash, &ao.hub.adaptor[j][*v as usize])
                .unwrap();
        }
        legacy.offer.presigs = h.keys.adaptor.presign(&sighash, &points(&unbound([7; 32])));
        assert!(legacy.challenge(&a.keys, &asserted).is_err());
        let (i, bytes) = &stored_instance[0];
        // No proof on chain: the hub answers on its own, of the π1 it
        // asserted, and on none without it.
        assert!(ho
            .answer(&asserted, None, &challenge, *i, bytes)
            .unwrap()
            .is_none());
        assert!(ho
            .answer(&asserted, Some(proof.clone()), &challenge, *i, bytes)
            .unwrap()
            .is_some());
        let mined = asserted.clone();
        let challenged = ao.challenge(&a.keys, &mined).unwrap();
        assert!(ho
            .answer(&mined, None, &challenged, *i, bytes)
            .unwrap()
            .is_none());
        assert!(ho
            .answer(&mined, Some(proof.clone()), &challenged, *i, bytes)
            .unwrap()
            .is_some());
        // Of another π1 than the block's: none.
        let other = lichen_babe::statement::mock_prove(b"another statement");
        assert!(ho
            .answer(&mined, Some(other), &challenged, *i, bytes)
            .unwrap()
            .is_none());
        let mut bad = Instance::from_bytes(bytes).unwrap();
        bad.gc.ands.pop();
        assert!(ho
            .answer(&asserted, None, &challenge, *i, &bad.to_bytes())
            .unwrap()
            .is_none());
        let mut bad = Instance::from_bytes(bytes).unwrap();
        bad.hmsg[0] ^= 1;
        assert!(ho
            .answer(&asserted, None, &challenge, *i, &bad.to_bytes())
            .unwrap()
            .is_none());
        let rotated = Context {
            tip: 2000,
            trust: Trust {
                program: [99; 32],
                setup: MOCK_SETUP,
                mock: true,
                compact: true,
                lean: true,
                chained: None,
                own_claims: false,
                leaf: false,
                two_claims: false,
                disclose_by: false,
                slim: false,
                tx_locks: false,
                point_locks: false,
                before: None,
                before_points: None,
            },
        };
        assert!(Holder::load(&a.to_bytes(), &[1; 32], &rotated).is_ok());
        assert!(Hub::load(&h.to_bytes(), &rotated).is_ok());
        assert!(Holder::load(&a.to_bytes(), &[6; 32], &ctx).is_err());
        let mut corrupt = a.to_bytes();
        corrupt[20] ^= 1;
        assert!(Holder::load(&corrupt, &[1; 32], &ctx).is_err());
        assert!(Holder::load(b"LCOS\0\x01", &[1; 32], &ctx).is_err());
        assert!(Holder::load(
            &a.to_bytes(),
            &[1; 32],
            &Context {
                tip: 1,
                trust: Trust {
                    program: [11; 32],
                    setup: MOCK_SETUP,
                    mock: false,
                    compact: false,
                    lean: false,
                    chained: None,
                    own_claims: false,
                    leaf: false,
                    two_claims: false,
                    disclose_by: false,
                    slim: false,
                    tx_locks: false,
                    point_locks: false,
                    before: None,
                    before_points: None,
                }
            }
        )
        .is_err());
    }
}
