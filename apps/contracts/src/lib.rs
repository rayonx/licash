//! Recovery contracts opened over HTTP between a holder's wallet and a
//! hub: the hub's side and its routes ([`hub`]), the holder's ([`holder`]),
//! and what they send each other.
//!
//! An opening is the exchange of `licash_contract::opening`'s two machines,
//! carried as their envelopes. The holder takes the hub's [`Offer`] at
//! [`QUOTE`], opens on it at [`OPEN`], then POSTs each of her messages to
//! [`STEP`]. The hub chooses which holder-garbled instances it keeps;
//! she uploads them one by one at [`INSTANCE`]. A step of
//! the hub's that takes long (funding, checking opened instances) answers
//! 202 until done: she sends the same message again, and gets the answer.
//!
//! Once open, she may close it early with the hub, cooperatively, and be
//! paid her claim on it: the settled notes she holds at the hub, up to its
//! cap, as a forced close would claim them. She POSTs her MuSig2 nonce for
//! the fold of its output, the amount she claims and the notes it is made
//! of (a [`FoldAsk`]) at [`FOLD_CLAIM`], and gets the hub's [`FoldOffer`],
//! its answer that it would retire them (none is yet); then her partial
//! signature and her claim's filing at [`FOLD_SIGN`], and gets the fold,
//! signed and broadcast. It pays her the claim and her reserve back, the
//! hub the rest less the fee, taken from the hub's share. The hub retires
//! the notes of her claim before it signs, and only of notes nothing
//! spent: should the fold not confirm, she files that claim on Bitcoin.
//!
//! Without claim, [`FOLD`] takes her nonce alone and [`FOLD_SIGN`] her
//! partial signature alone: the fold pays her reserve back and nothing
//! more. Hubs keep it for wallets that close that way, which no longer
//! offer to.
//!
//! Openings under the mock authority (anyone "proves" anything) are for
//! regtest only, and say so; on signet they are under the genuine programs
//! kept in `sp1/programs/`: [`trust`].
//!
//! The `node` feature, on by default, adds the hub's side and a node or an
//! Esplora API as the holder's chain: a wallet bringing its own chain, as
//! a phone's light client, goes without.

use anyhow::{bail, ensure, Context as _, Result};
use hex_literal::hex;
use licash::spend::ChainProfile;
use licash::value::PublicProof;
use licash_contract::opening::{Bounds, Quote, Trust};
use licash_contract::wire::{Reader, Writer};

pub mod holder;
#[cfg(feature = "node")]
pub mod ord;
#[cfg(feature = "node")]
pub mod hub;
pub mod setup;
#[cfg(any(test, feature = "testing"))]
mod testing;

/// GET: the hub's [`Offer`].
pub const QUOTE: &str = "/v1/contracts/quote";
/// POST an [`Opening`]: [`Frame`]s, or 202 while working on them.
pub const OPEN: &str = "/v1/contracts/open";
/// POST the holder's next message of opening `id` (hex): as [`OPEN`].
pub const STEP: &str = "/v1/contracts/openings/{id}";
/// POST a committed kept instance, as a versioned opening envelope.
pub const INSTANCE: &str = "/v1/contracts/openings/{id}/instances";
/// POST her public nonce (66 bytes) for the fold of contract `id`, paying
/// her reserve back alone, then her signature of it ([`fold_ask_digest`]):
/// the hub's [`FoldOffer`].
pub const FOLD: &str = "/v1/contracts/openings/{id}/fold";
/// POST a [`FoldAsk`] for the fold of contract `id` that pays her claim as
/// well as her reserve, then her signature of it ([`fold_ask_digest`]):
/// the hub's [`FoldOffer`], its fee and nonce.
pub const FOLD_CLAIM: &str = "/v1/contracts/openings/{id}/fold/claim";
/// POST her partial signature (32 bytes) on the fold last offered, then, of
/// a fold asked at [`FOLD_CLAIM`], the filing of her claim: the fold,
/// signed by both and broadcast, in consensus bytes.
pub const FOLD_SIGN: &str = "/v1/contracts/openings/{id}/fold/sign";
/// POST her signature (64 bytes) as the contract's claim key, over
/// [`evidence_digest`]: what the hub's response to her claim was decided on
/// (`licash::recovery::evidence_to_bytes`), for her to check before she
/// leaves the response uncontested.
pub const EVIDENCE: &str = "/v1/contracts/openings/{id}/evidence";
/// POST her signature (64 bytes) as the contract's claim key, over
/// [`proof_digest`]: π2 (64 bytes) then π3 (32) of the assertion the hub
/// signed, which its leaf does not check, so that one mined with others
/// (a relayer's or a miner's) she checks with the hub's before she
/// challenges it. She challenges as ever if the hub shows none, or none
/// that proves.
pub const PROOF: &str = "/v1/contracts/openings/{id}/proof";
/// POST her signature (64 bytes) as the contract's claim key, over
/// [`dispute_digest`]: the hub is to dispute her next claim in contract
/// `id` though it is owed whole, responding that it is owed nothing,
/// which it cannot prove. Only a hub built for tests of disputes offers it
/// (`licash_api::FEATURE_FORCED_DISPUTES`), and never on Bitcoin's network:
/// for her to see her wallet contest a false response and be paid her
/// whole claim and the hub's reserve.
pub const DISPUTE: &str = "/v1/contracts/openings/{id}/dispute";

/// What she signs, with her payment key in contract `id`, to be offered
/// its fold: the route asked ([`FOLD`] or [`FOLD_CLAIM`]) and the `body`
/// her 64-byte signature follows. Her nonce is fresh each time, so nobody
/// else replaces the fold offered to her, nor has the hub make one.
pub fn fold_ask_digest(id: &[u8; 32], route: &str, body: &[u8]) -> [u8; 32] {
    licash::crypto::tagged_hash(
        "licash/contracts/fold-ask/v1",
        &[id, route.as_bytes(), body],
    )
}

/// What she signs, as the contract's claim key, to be shown the evidence
/// of the hub's response `response` to contract `id`'s claim.
pub fn evidence_digest(id: &[u8; 32], response: &bitcoin::Txid) -> [u8; 32] {
    use bitcoin::hashes::Hash as _;
    licash::crypto::tagged_hash(
        "licash/contracts/evidence/v1",
        &[id, &response.to_byte_array()],
    )
}

/// What she signs, as the contract's claim key, to be shown the π2 and π3
/// of the hub's assertion `assertion` in contract `id` ([`PROOF`]).
pub fn proof_digest(id: &[u8; 32], assertion: &bitcoin::Txid) -> [u8; 32] {
    use bitcoin::hashes::Hash as _;
    licash::crypto::tagged_hash(
        "licash/contracts/proof/v1",
        &[id, &assertion.to_byte_array()],
    )
}

/// What she signs, as the contract's claim key, for the hub to dispute her
/// claim in contract `id` ([`DISPUTE`]).
pub fn dispute_digest(id: &[u8; 32]) -> [u8; 32] {
    licash::crypto::tagged_hash("licash/contracts/dispute/v1", &[id])
}

/// What the hub's refusal of a fold's notes starts with ([`FOLD_CLAIM`]):
/// a note it holds something against. She asks it for its evidence
/// (`licash_api::INQUIRE`), drops what it proves and asks again.
pub const NOTES_REFUSED: &str = "her notes";

/// POST her [`FundedAsk`] once F of contract `id` (hex) is buried: her
/// funded notes issued, the hub's [`FundedIssued`]; 409 until it issues them.
pub const FUNDED: &str = "/v1/contracts/openings/{id}/funded";

/// Blocks after a contract's `close_height` at which the deposit that its
/// default pays her reserve to times out, and she may take the coins back
/// herself: some two weeks, in which she must come back for her notes.
pub const CLOSE_BLOCKS: u32 = 2_016;

/// The most bytes a request or an answer of an opening holds.
pub const MAX_BODY: usize = 64 << 20;

pub use holder::safety::keep_signed_graphs;
pub use licash_contract::{garbling::keep_garblers, reserve};

/// What a hub opens contracts on: its quote, whose checkpoint is a recent
/// block of its chain, and how far beyond it a holder may ask.
#[derive(Clone)]
pub struct Offer {
    pub quote: Quote,
    pub bounds: Bounds,
}

impl Offer {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.quote(&self.quote);
        w.u32(self.bounds.lock);
        w.u16(self.bounds.response_window);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let quote = r.quote()?;
        let bounds = Bounds {
            lock: r.u32()?,
            response_window: r.u16()?,
        };
        r.end()?;
        Ok(Self { quote, bounds })
    }

    /// The rate her reserve affords a forced close of the most notes a
    /// claim files, in sat/vB ([`licash_contract::reserve`]): what is held
    /// to a floor on mainnet, and what she may weigh anywhere.
    pub fn forced_close_rate(&self) -> f64 {
        licash_contract::reserve::affordable_rate_at_most(&self.quote.graph) as f64 / 1_000.0
    }

    /// What opening on it costs the holder, in sat: her reserve and the
    /// hub's fee, from her deposit.
    pub fn price(&self) -> u64 {
        let q = &self.quote;
        q.graph
            .reserve_alice
            .saturating_add(q.fees.opening_fee_quote)
    }

    /// What she funds of the contract herself, in sat: paid in F beside
    /// the price, and issued her back as notes once F is buried.
    pub fn funded(&self) -> u64 {
        u64::from(self.quote.graph.deposit_units)
    }
}

/// The hub's half of a fold's first round: its public nonce, and the fee
/// it takes from its own share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldOffer {
    pub nonce: [u8; 66],
    pub fee: u64,
}

impl FoldOffer {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.bytes(&self.nonce);
        w.u64(self.fee);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let offer = Self {
            nonce: r.array()?,
            fee: r.u64()?,
        };
        r.end()?;
        Ok(offer)
    }
}

/// What a holder asks the hub of a fold that pays her claim ([`FOLD_CLAIM`]):
/// her nonce, the amount she claims, in units, and the notes it is made of,
/// each by its identity `P ‖ Q`. The hub says whether it would retire them; she
/// files them only with her signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoldAsk {
    pub nonce: [u8; 66],
    pub amount: u32,
    pub notes: Vec<[u8; 64]>,
}

impl FoldAsk {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.bytes(&self.nonce);
        w.u32(self.amount);
        w.u16(self.notes.len() as u16);
        for note in &self.notes {
            w.bytes(note);
        }
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let nonce = r.array()?;
        let amount = r.u32()?;
        let count = usize::from(r.u16()?);
        if count == 0 || count > licash::claim::MAX_ITEMS {
            bail!("a claim of {count} notes");
        }
        let notes = (0..count).map(|_| r.array()).collect::<Result<Vec<_>>>()?;
        r.end()?;
        Ok(Self {
            nonce,
            amount,
            notes,
        })
    }
}

/// What she asks the hub of her funded notes ([`FUNDED`]): the preimage
/// she chose for the lock that issues them (hers alone until she asks:
/// [`FundedAsk::preimage_of`]), and for each funded output, in the order
/// of the contract's terms, its masked amount and the proof that it opens
/// at the amount the terms name, under the context of the lock's hash
/// ([`licash::value::own_lock_context`]). The same ask again is the same
/// lock.
#[derive(Clone, Debug)]
pub struct FundedAsk {
    pub preimage: [u8; 32],
    pub outputs: Vec<(u64, PublicProof)>,
}

impl FundedAsk {
    /// The preimage of contract `id` for the holder of `seed`: the same
    /// every time, and known to no one else until she asks.
    pub fn preimage_of(seed: &[u8; 32], id: &[u8; 32]) -> [u8; 32] {
        licash::crypto::tagged_hash("licash/funded-preimage/v2", &[seed, id])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.bytes(&self.preimage);
        w.count(self.outputs.len());
        for (masked, proof) in &self.outputs {
            w.u64(*masked);
            w.bytes(&proof.to_bytes());
        }
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let preimage = r.array()?;
        let count = r.count(1)?;
        if count > licash::spend::LEGACY_MAX_OUTPUTS {
            bail!("proofs for {count} funded notes");
        }
        let outputs = (0..count)
            .map(|_| {
                let masked = r.u64()?;
                let proof = PublicProof::from_bytes(&r.array::<96>()?)?;
                Ok((masked, proof))
            })
            .collect::<Result<_>>()?;
        r.end()?;
        Ok(Self { preimage, outputs })
    }
}

/// The hub's own lock, settled, that issued the notes she funded a
/// contract with, and the preimage she claims them with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FundedIssued {
    pub lock: [u8; 32],
    pub preimage: [u8; 32],
}

impl FundedIssued {
    pub fn encode(&self) -> Vec<u8> {
        [self.lock, self.preimage].concat()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let issued = Self {
            lock: r.array()?,
            preimage: r.array()?,
        };
        r.end()?;
        Ok(issued)
    }
}

/// The fold of the contract output of `babe`, funded by `funding`: its
/// cooperative close, paying the holder `b` of her claim and her reserve
/// back (none from the slim graph, [`licash::recovery::SLIM_FROM`]: then
/// nothing of hers if `b` is none), the hub the rest less `fee`.
pub(crate) fn fold(
    babe: &licash_contract::graph::HubProves,
    funding: &bitcoin::Transaction,
    b: bitcoin::Amount,
    fee: bitcoin::Amount,
) -> Result<lichen_contract::Fold> {
    let contract = bitcoin::OutPoint {
        txid: funding.compute_txid(),
        vout: 0,
    };
    let Some(rt) = babe.rune() else {
        return babe.core().fold(&babe.tree()?, contract, b, fee);
    };
    // Runes cooperative close: `b.to_sat()` carries the claimed Rune units.
    // At b == 0, pay 100% of BTC remainder (and all Runes via default allocation)
    // to the hub at vout 0 with no Runestone.
    let mut fold = babe
        .core()
        .fold(&babe.tree()?, contract, bitcoin::Amount::ZERO, fee)?;
    if b == bitcoin::Amount::ZERO {
        return Ok(fold);
    }
    let b_units = u32::try_from(b.to_sat()).context("runes fold units overflow")?;
    let b_subunits = rt.subunits(b_units)?;
    let dust = babe.core().params.dust;
    let hub_btc = fold
        .prevout
        .value
        .checked_sub(dust)
        .and_then(|v| v.checked_sub(fee))
        .context("runes fold fee exceeds contract BTC reserve")?;
    ensure!(
        hub_btc >= dust,
        "runes fold hub remainder {} sat below dust {} sat",
        hub_btc.to_sat(),
        dust.to_sat()
    );
    let rs = licash::rune::Runestone {
        edicts: vec![licash::rune::Edict {
            id: rt.id,
            amount: b_subunits,
            output: 0,
        }],
        pointer: Some(1),
    };
    fold.tx.output = vec![
        bitcoin::TxOut {
            value: dust,
            script_pubkey: babe.core().pubs[0].payout_spk.clone(),
        },
        bitcoin::TxOut {
            value: hub_btc,
            script_pubkey: babe.core().pubs[1].payout_spk.clone(),
        },
        rs.to_txout(),
    ];
    ensure!(
        matches!(
            licash::rune::Runestone::decipher(&fold.tx),
            Some(licash::rune::Artifact::Runestone(_))
        ),
        "runes fold produced invalid Runestone"
    );
    Ok(fold)
}

/// The size of `fold` once signed, in vbytes: one key-path signature its
/// witness. The least fee the network relays it for is that many sat, at
/// 1 sat/vB; the hub prices it and the holder checks it by this size.
pub(crate) fn signed_vsize(fold: &lichen_contract::Fold) -> u64 {
    let mut tx = fold.tx.clone();
    tx.input[0].witness = bitcoin::Witness::from_slice(&[[0u8; 64]]);
    tx.vsize() as u64
}

/// The tag of what the coin a holder deposits signs to open on it.
const OPEN_TAG: &str = "licash/contract-open/v1";

/// What a holder POSTs to open: the quote she opens on, her Open, and the
/// BIP-340 signature of both ([`Opening::digest`]) by the key of the coin
/// her Open deposits: so that only the coin's owner opens on it, the hub
/// binding a deposit for her reserve and a place among the openings under
/// way to it.
pub struct Opening {
    pub quote: Quote,
    pub open: Vec<u8>,
    pub signature: [u8; 64],
}

impl Opening {
    /// What her coin signs to open on `quote` with `open`: that quote, of
    /// the hub's keyset, and that Open, of this opening and this deposit,
    /// and no other.
    pub fn digest(quote: &Quote, open: &[u8]) -> [u8; 32] {
        use bitcoin::hashes::{sha256, Hash as _};
        let mut w = Writer(Vec::new());
        w.quote(quote);
        let quote = sha256::Hash::hash(&w.0).to_byte_array();
        let open = sha256::Hash::hash(open).to_byte_array();
        licash::crypto::tagged_hash(OPEN_TAG, &[&quote, &open])
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.quote(&self.quote);
        w.blob(&self.open);
        w.bytes(&self.signature);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        let quote = r.quote()?;
        let open = r.blob()?.to_vec();
        let signature = r.array()?;
        r.end()?;
        Ok(Self {
            quote,
            open,
            signature,
        })
    }
}

/// What a hub answers a message with, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// One of its messages.
    Message(Vec<u8>),
}

impl Frame {
    pub fn encode_all(frames: &[Frame]) -> Vec<u8> {
        let mut w = Writer(Vec::new());
        w.count(frames.len());
        for frame in frames {
            match frame {
                Frame::Message(bytes) => {
                    w.u8(0);
                    w.blob(bytes);
                }
            }
        }
        w.0
    }

    pub fn decode_all(bytes: &[u8]) -> Result<Vec<Frame>> {
        let mut r = Reader(bytes);
        let n = r.count(1)?;
        let mut frames = Vec::with_capacity(n.min(64));
        for _ in 0..n {
            frames.push(match r.u8()? {
                0 => Frame::Message(r.blob()?.to_vec()),
                tag => bail!("a frame of tag {tag}"),
            });
        }
        r.end()?;
        Ok(frames)
    }
}

/// Who a party of an opening on `profile` trusts for proofs: the mock
/// authority on regtest, labeled as such; on signet and Mutinynet the
/// genuine programs [`SIGNET`], under SP1's public Groth16 setup.
/// None elsewhere yet.
///
/// The signets' are a trial: their headers are checked by their work alone,
/// not by the network's signature of each block, so headers that fool the
/// programs cost little to make. One program serves both: it reads the
/// profile of the checkpoint it is given (Mutinynet's retargets every
/// 40 320 blocks), which its proof binds, so that a proof for one network
/// is none for the other.
pub fn trust(profile: ChainProfile) -> Result<Trust> {
    match profile {
        ChainProfile::Core30DefaultRegtest => Ok(Trust::mock()),
        ChainProfile::Core30Signet | ChainProfile::Mutinynet => Ok(Trust {
            program: SIGNET,
            setup: lichen_babe::sp1::setup_digest(),
            mock: false,
            compact: SIGNET_COMPACT,
            lean: SIGNET_LEAN,
            chained: SIGNET_CHAINED.then_some(CHAIN),
            own_claims: SIGNET_OWN_CLAIMS,
            leaf: SIGNET_LEAF,
            two_claims: SIGNET_TWO_CLAIMS,
            disclose_by: SIGNET_DISCLOSE_BY,
            slim: SIGNET_SLIM,
            tx_locks: SIGNET_TX_LOCKS,
            point_locks: SIGNET_POINT_LOCKS,
            before: Some(SIGNET_GRAPH_19),
            before_points: Some(SIGNET_GRAPH_20),
        }),
        _ => bail!("contracts are not opened on {profile} yet"),
    }
}

/// The genuine program contracts open under on signet and Mutinynet, as built by
/// `sp1/build-guest.sh` in the image it pins, from the commit
/// `docs/sp1.md` names: its verifying key's hash, as SP1's Groth16 proofs
/// bind it. Each program contracts opened under is kept as
/// `sp1/programs/<id>.elf`: the contracts opened under one are
/// proven with it alone, so none named here or in [`SIGNET_BEFORE`] is
/// to go while this build reads their Bases. A contract keeps its program
/// when this one changes ([`SIGNET_GRAPH_19`] for those of graph ids before
/// [`licash::recovery::TX_LOCK_FROM`], [`SIGNET_GRAPH_20`] for those before
/// [`licash::recovery::POINT_LOCKS_FROM`]). It reads point locks, paid by the
/// scalar of a point ([`SIGNET_POINT_LOCKS`]), spends of 64 outputs a
/// branch and transaction locks ([`SIGNET_TX_LOCKS`]), and decides a graph
/// before them as the programs before it did. Its notes are value notes (Base `\x08`: a
/// hidden amount under a range proof), and its
/// hub cites spends by their owners' signatures (graph id
/// [`licash::recovery::SIGNED_FROM`]). Its Base's cap is any its payout
/// pays exactly, a rest output past the graph's bits, and it reads `b` and
/// `b′` as that payout counts their words. It reads her claim from leaf
/// envelopes too ([`licash::recovery::LEAF_FROM`]), and owes nothing to a
/// claim whose `E` she signed twice
/// ([`licash::recovery::two_claims_void`]). It reads the words both parties
/// sign by Lichen's `lichen-payout`, the hub's `b′` strictly: a word beyond
/// the payout's outputs is no response it proves. It reads the slim graph's
/// Base too ([`SIGNET_SLIM`]).
pub const SIGNET: [u8; 32] =
    hex!("00a4c02f89eb761676603b3767ac50b7c65cd503b7c9c2077ad2a23f44828324");

/// The program of the contracts of graph ids from
/// [`licash::recovery::TX_LOCK_FROM`] (20) before
/// [`licash::recovery::POINT_LOCKS_FROM`], which hubs quoted before
/// [`SIGNET`]: the contracts that opened under it are proven with it alone,
/// and a holder opening a quote of such a graph names it
/// ([`Trust::program_for`]). Kept as `sp1/programs/<id>.elf`.
pub const SIGNET_GRAPH_20: [u8; 32] =
    hex!("008569027fa35b1ef3e1153371b470b35df11ab9d0ec2073b48086c1e6234854");

/// The program of the contracts of graph ids before
/// [`licash::recovery::TX_LOCK_FROM`] (19, the first of value notes), which
/// hubs quoted before [`SIGNET_GRAPH_20`]: the contracts that opened under it
/// are proven with it alone, and a holder opening a quote of such a graph
/// names it ([`Trust::program_for`]). Kept as `sp1/programs/<id>.elf`.
pub const SIGNET_GRAPH_19: [u8; 32] =
    hex!("00bfbfeff03201b7ef6a3af651b73b58de7f138b6e9c3bbf4234e4bf1968bb5a");

/// Whether [`SIGNET`] reads point locks, paid by the scalar of a point, of a
/// contract of graph id [`licash::recovery::POINT_LOCKS_FROM`]
/// ([`licash::recovery::point_locks`]): set in the same change as the
/// program built with their rules, the one before it moved to
/// [`SIGNET_BEFORE`]. Hubs quote a graph of that id only when it is, and
/// holders refuse one that is quoted otherwise.
pub const SIGNET_POINT_LOCKS: bool = true;

/// Whether [`SIGNET`] reads spends of 64 outputs a branch and the
/// transaction locks of a contract of graph id
/// [`licash::recovery::TX_LOCK_FROM`] ([`licash::recovery::tx_locks`]), as
/// [`SIGNET_POINT_LOCKS`] says of its rule: [`SIGNET_GRAPH_20`] was the first
/// program to. Hubs quote a graph of that id only when it is, and holders
/// refuse one that is quoted otherwise.
pub const SIGNET_TX_LOCKS: bool = true;

/// Whether [`SIGNET`] decides the compact filing: true only for a program
/// built from a tree whose `licash::recovery` reads it, and set in the
/// same change as [`SIGNET`]. Hubs quote a graph of the compact filing's
/// id only when it is ([`Trust::compact`]), and holders refuse one that
/// is quoted otherwise.
pub const SIGNET_COMPACT: bool = true;

/// Whether [`SIGNET`] decides the lean filing, as [`SIGNET_COMPACT`] says of
/// the compact one: set in the same change as the program that does. Hubs
/// quote a graph of id [`licash::recovery::LEAN_FROM`] only when it is.
pub const SIGNET_LEAN: bool = true;

/// Whether [`SIGNET`] reads a contract's exit on the hub's header chain, as
/// [`SIGNET_LEAN`] says of the lean filing: set in the same change as the
/// program that does, which verifies receipts of [`CHAIN`] alone. Hubs quote a
/// graph of id [`licash::recovery::CHAINED_FROM`] only when it is.
pub const SIGNET_CHAINED: bool = true;

/// Whether [`SIGNET`] leaves a claim of the same contract no evidence
/// against another ([`licash::recovery::own_claims_void`]), as
/// [`SIGNET_CHAINED`] says of the chain: set in the same change as the
/// program that does, rebuilt from a tree whose `licash::recovery` has the
/// rule, and the old program moved to [`SIGNET_BEFORE`]. Hubs quote a graph
/// of id [`licash::recovery::OWN_CLAIMS_FROM`] only when it is. It reads the
/// chain program [`CHAIN`], kept as it was: that program's sources did not
/// change, only the bytes it builds to, and a hub keeps one chain.
pub const SIGNET_OWN_CLAIMS: bool = true;

/// Whether [`SIGNET`] reads her claim and the hub's disclosure from leaf
/// envelopes, as [`SIGNET_OWN_CLAIMS`] says of its rule: set in the same
/// change as the program that does. Hubs quote a graph of id
/// [`licash::recovery::LEAF_FROM`] only when it is.
pub const SIGNET_LEAF: bool = true;

/// Whether [`SIGNET`] owes nothing to a claim whose `E` she signed twice
/// ([`licash::recovery::two_claims_void`]), as [`SIGNET_LEAF`] says of the
/// envelopes: set in the same change as the program that does. Hubs quote
/// a graph of id [`licash::recovery::PI1_ALONE_FROM`] only when it is.
pub const SIGNET_TWO_CLAIMS: bool = true;

/// Whether [`SIGNET`] counts the hub's disclosure only within the
/// publication window after its response ([`licash::recovery::disclose_by`]),
/// as [`SIGNET_TWO_CLAIMS`] says of its rule. [`SIGNET`] was built with the
/// rule, and sp1/host's tests run it on a disclosure in the window's last
/// block and on one after it, deciding both as this library does. Hubs
/// quote a graph of id [`licash::recovery::DISCLOSE_BY_FROM`] only when it
/// is; contracts opened before keep their graph and its rule.
pub const SIGNET_DISCLOSE_BY: bool = true;

/// Whether [`SIGNET`] reads a Base of the slim graph, of no reserve of hers
/// and no default close ([`licash::recovery::reserve_free`]): set in the
/// same change as the program built with `licash::base`'s rule, which the
/// program before it (`006df8db…`, in [`SIGNET_BEFORE`]) refuses. Hubs quote
/// a graph of id [`licash::recovery::SLIM_FROM`] only when it is; contracts
/// opened before keep their program.
pub const SIGNET_SLIM: bool = true;

/// The chain program (`sp1/chain-guest`) whose proofs [`SIGNET`]'s statement
/// verifies: the id kept in `sp1/hp-guest/chain.id` (its verifying key's
/// eight words, each little-endian), which a build of it must give
/// (`sp1/build-guest.sh chain`). The hub proves the header chain with it,
/// and keeps the program in `sp1/programs/` as it keeps the statements.
pub const CHAIN: [u8; 32] =
    hex!("51c887113f7e70209542e502ab5a780e93517422e65d7a46ebde4f4476e0b51d");

/// The programs signet's (and Mutinynet's) contracts opened under before
/// [`SIGNET`], newest first: no contract opens under them, and those that
/// did are played still if of a Base this build reads: the graph 20 ones
/// ([`SIGNET_GRAPH_20`]) and the graph 19 ones, of the first value notes
/// ([`SIGNET_GRAPH_19`]). Value notes (Base `\x08`,
/// notes of a hidden amount) were a reset, and this build reads no Base of a
/// contract proven with a program before them. Those contracts (of
/// `002cc80cabd3…` and `006df8db48316…`, kept in `sp1/programs/` up to the
/// commit that moved, and of the RISC Zero programs before in `r0/programs/`)
/// are played by the release before alone.
pub const SIGNET_BEFORE: [[u8; 32]; 2] = [SIGNET_GRAPH_20, SIGNET_GRAPH_19];

/// The programs contracts on `profile` opened under before the one they
/// open under now ([`trust`]): played still, of a Base this build reads.
pub fn programs_before(profile: ChainProfile) -> &'static [[u8; 32]] {
    match profile {
        ChainProfile::Core30Signet | ChainProfile::Mutinynet => &SIGNET_BEFORE,
        _ => &[],
    }
}

/// Whether a contract on `profile` opened under `program` is played,
/// recovered from and proved: any under the mock authority, else one
/// under the program contracts open under now or one they did before.
pub fn plays(profile: ChainProfile, program: &[u8; 32]) -> bool {
    trust(profile).is_ok_and(|t| {
        t.mock || t.program == *program || programs_before(profile).contains(program)
    })
}

/// The hub's database in its data directory `data`: where the hub's
/// ledger and the tables of its modules are.
pub fn hub_db(data: &std::path::Path) -> std::path::PathBuf {
    data.join("hub.sqlite")
}

/// Seconds since 1970.
pub(crate) fn now() -> i64 {
    web_time::SystemTime::now()
        .duration_since(web_time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// `id` in hex, as paths name an opening.
pub fn hex_id(id: &[u8; 32]) -> String {
    hex::encode(id)
}

/// The opening `hex` names.
pub fn parse_id(hex: &str) -> Result<[u8; 32]> {
    let mut id = [0; 32];
    hex::decode_to_slice(hex, &mut id)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An opening reads back whole, its signature with it, and what her
    /// coin signs is of its quote and its Open both: either other, another.
    #[test]
    fn an_opening_reads_back_whole_and_its_coin_signs_its_quote_and_open() {
        let quote = Quote::from_base(&licash_contract::opening::testing::base(&[3; 32]));
        let mut other = quote.clone();
        other.cap += 1;
        let opening = Opening {
            quote: quote.clone(),
            open: vec![1, 2, 3],
            signature: [7; 64],
        };
        let bytes = opening.encode();
        let read = Opening::decode(&bytes).unwrap();
        assert_eq!(read.encode(), bytes);
        assert_eq!((read.open, read.signature), (vec![1, 2, 3], [7; 64]));
        assert!(Opening::decode(&bytes[..bytes.len() - 1]).is_err());
        let digest = Opening::digest(&quote, &[1, 2, 3]);
        assert_ne!(digest, Opening::digest(&other, &[1, 2, 3]));
        assert_ne!(digest, Opening::digest(&quote, &[1, 2, 4]));
    }

    /// A hub's offer (the answer to a quote's ask) and her opening (her
    /// first POST, her Open wrapped with that quote and her coin's
    /// signature), byte for byte (their length and digest): what a hub or
    /// wallet of another release reads first, outside the versioned
    /// envelope of the messages after. A change here is one an earlier
    /// release cannot read: raise `licash_api::PROTOCOL` with it, then
    /// these. (Her Open and the hub's Terms are pinned in
    /// `licash_contract::wire`.)
    #[test]
    fn an_offer_and_an_opening_are_as_released() {
        let digest = |bytes: Vec<u8>| {
            let hash = licash::crypto::tagged_hash("licash/test/wire", &[&bytes]);
            (bytes.len(), hex::encode(hash))
        };
        let quote = Quote::from_base(&licash_contract::opening::testing::base_at(&[3; 32], 0));
        let offer = Offer {
            quote: quote.clone(),
            bounds: Bounds {
                lock: 1_000,
                response_window: 24,
            },
        };
        let opening = Opening {
            quote,
            open: vec![1, 2, 3],
            signature: [7; 64],
        };
        let (offer, opening) = (digest(offer.encode()), digest(opening.encode()));
        let released = |len: usize, digest: &str| (len, digest.to_owned());
        assert_eq!(
            offer,
            released(
                532,
                "a1f3448b265de5c41185840cc942bbcc2249784b82bf95d13f04d629e685a66a"
            )
        );
        assert_eq!(
            opening,
            released(
                597,
                "d270c202489f57193e394521e38bc1075059dcc3ee5728eed8b7cd69e18ad5db"
            )
        );
    }

    #[test]
    fn a_fold_offer_reads_as_written_and_nothing_else() {
        let offer = FoldOffer {
            nonce: [3; 66],
            fee: 1_234,
        };
        let bytes = offer.encode();
        assert_eq!(bytes.len(), 74);
        assert_eq!(FoldOffer::decode(&bytes).unwrap(), offer);
        assert!(FoldOffer::decode(&bytes[..73]).is_err());
        assert!(FoldOffer::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
    }

    #[test]
    fn a_fold_ask_reads_as_written_and_nothing_else() {
        let ask = FoldAsk {
            nonce: [3; 66],
            amount: 12,
            notes: vec![[4; 64], [5; 64]],
        };
        let bytes = ask.encode();
        assert_eq!(bytes.len(), 66 + 4 + 2 + 2 * 64);
        assert_eq!(FoldAsk::decode(&bytes).unwrap(), ask);
        assert!(FoldAsk::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(FoldAsk::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
        // Of no notes, or more than a claim holds.
        let none = FoldAsk {
            notes: vec![],
            ..ask.clone()
        };
        assert!(FoldAsk::decode(&none.encode()).is_err());
        let many = FoldAsk {
            notes: vec![[4; 64]; licash::claim::MAX_ITEMS + 1],
            ..ask
        };
        assert!(FoldAsk::decode(&many.encode()).is_err());
    }

    #[test]
    fn a_funded_ask_reads_as_written_and_nothing_else() {
        let proof = PublicProof::from_bytes(&[5; 96]).unwrap();
        let ask = FundedAsk {
            preimage: [7; 32],
            outputs: vec![(3, proof), (4, proof)],
        };
        let bytes = ask.encode();
        let read = FundedAsk::decode(&bytes).unwrap();
        assert_eq!((read.preimage, read.outputs.len()), ([7; 32], 2));
        assert_eq!(read.encode(), bytes);
        assert!(FundedAsk::decode(&bytes[..bytes.len() - 1]).is_err());
        assert!(FundedAsk::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
        assert!(FundedAsk::decode(&[]).is_err());
    }

    #[test]
    fn a_funded_issuance_reads_as_written_and_nothing_else() {
        let issued = FundedIssued {
            lock: [4; 32],
            preimage: [5; 32],
        };
        let bytes = issued.encode();
        assert_eq!(bytes.len(), 64);
        assert_eq!(FundedIssued::decode(&bytes).unwrap(), issued);
        assert!(FundedIssued::decode(&bytes[..63]).is_err());
        assert!(FundedIssued::decode(&[bytes.as_slice(), &[0]].concat()).is_err());
    }

    #[test]
    fn the_hub_statement_image_is_pinned() {
        assert_eq!(
            SIGNET,
            hex!("00a4c02f89eb761676603b3767ac50b7c65cd503b7c9c2077ad2a23f44828324"),
            "keep every funded contract's pinned guest available when changing opening trust"
        );
        // Emptied at the note format v3, v4 and v5, at the move to SP1
        // (Base v7) and at value notes (Base v8), whose builds read no
        // earlier Base: otherwise a program contracts opened under is never
        // to go. The programs hubs quoted before, graph 20's (transaction
        // locks) and graph 19's, are the ones since, newest first.
        assert_eq!(
            SIGNET_BEFORE,
            [
                hex!("008569027fa35b1ef3e1153371b470b35df11ab9d0ec2073b48086c1e6234854"),
                hex!("00bfbfeff03201b7ef6a3af651b73b58de7f138b6e9c3bbf4234e4bf1968bb5a"),
            ]
        );
    }

    /// A contract opens under the program of its graph: graph 19's before
    /// transaction locks, graph 20's from them to point locks, the one that
    /// reads those from them on, where a hub quotes any.
    #[test]
    fn a_contract_is_proven_with_the_program_of_its_graph() {
        let tx = licash::recovery::TX_LOCK_FROM;
        let points = licash::recovery::POINT_LOCKS_FROM;
        for profile in [ChainProfile::Core30Signet, ChainProfile::Mutinynet] {
            let trusted = trust(profile).unwrap();
            assert!(trusted.tx_locks && trusted.point_locks);
            assert_eq!(trusted.program_for(tx - 1), SIGNET_GRAPH_19);
            assert_eq!(trusted.program_for(tx), SIGNET_GRAPH_20);
            assert_eq!(trusted.program_for(points - 1), SIGNET_GRAPH_20);
            assert_eq!(trusted.program_for(points), SIGNET);
            assert_eq!(trusted.program_for(points + 1), SIGNET);
            for graph in [tx - 1, tx, points] {
                assert!(plays(profile, &trusted.program_for(graph)));
            }
        }
        let mock = trust(ChainProfile::Core30DefaultRegtest).unwrap();
        assert_eq!(mock.program_for(tx - 1), mock.program);
    }

    #[test]
    fn frames_read_back_as_written() {
        let frames = vec![
            Frame::Message(vec![1, 2, 3]),
            Frame::Message(vec![4, 5]),
            Frame::Message(Vec::new()),
        ];
        let bytes = Frame::encode_all(&frames);
        assert_eq!(Frame::decode_all(&bytes).unwrap(), frames);
        assert!(Frame::decode_all(&bytes[..bytes.len() - 1]).is_err());
        let mut tagged = bytes.clone();
        // The second frame's tag.
        let at = 4 + 1 + 4 + 3;
        tagged[at] = 7;
        assert!(Frame::decode_all(&tagged).is_err());
    }

    #[test]
    fn mock_proofs_are_for_regtest_only() {
        assert!(trust(ChainProfile::Core30DefaultRegtest).unwrap().mock);
        // The signets' are genuine, and one program's; none elsewhere yet.
        for profile in [ChainProfile::Core30Signet, ChainProfile::Mutinynet] {
            let trusted = trust(profile).unwrap();
            assert!(!trusted.mock);
            assert_eq!(trusted.program, SIGNET);
            assert_eq!(
                (trusted.compact, trusted.lean),
                (SIGNET_COMPACT, SIGNET_LEAN)
            );
            assert_eq!(trusted.chained, SIGNET_CHAINED.then_some(CHAIN));
            assert_eq!(trusted.slim, SIGNET_SLIM);
        }
        assert!(trust(ChainProfile::Core30Mainnet).is_err());
        // Regtest's decides what the signets' does, its chain a mock too.
        let regtest = trust(ChainProfile::Core30DefaultRegtest).unwrap();
        assert_eq!(
            (regtest.chained, regtest.own_claims, regtest.leaf),
            (Some(licash_contract::opening::MOCK_CHAIN), true, true)
        );
    }

    /// The statement verifies receipts of the chain program by the id kept
    /// in its guest's directory, compiled in: the hub proves the chain with
    /// the program of that id alone, kept as the statements are.
    #[test]
    fn the_chain_program_is_the_one_the_statements_are_built_with() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sp1");
        let kept = std::fs::read_to_string(root.join("hp-guest/chain.id")).unwrap();
        assert_eq!(kept.trim().len(), 64, "a program id");
        if SIGNET_CHAINED {
            assert_eq!(hex::encode(CHAIN), kept.trim());
            let program = root.join(format!("programs/{}.elf", kept.trim()));
            assert!(std::fs::metadata(&program).is_ok_and(|m| m.len() > 0));
        }
    }

    #[test]
    fn the_programs_contracts_open_under_are_kept_by_id() {
        let kept = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sp1/programs");
        for id in std::iter::once(&SIGNET).chain(&SIGNET_BEFORE) {
            let program = kept.join(format!("{}.elf", hex::encode(id)));
            let size = std::fs::metadata(&program).map_or(0, |m| m.len());
            assert!(size > 0, "{} is not kept", program.display());
        }
    }

    #[test]
    fn contracts_of_the_programs_before_are_played_but_none_opens_under_them() {
        for signet in [ChainProfile::Core30Signet, ChainProfile::Mutinynet] {
            assert!(plays(signet, &SIGNET));
            for before in SIGNET_BEFORE {
                assert!(plays(signet, &before) && before != SIGNET);
            }
            assert!(!plays(signet, &[9; 32]));
        }
        assert!(plays(ChainProfile::Core30DefaultRegtest, &[9; 32]));
        assert!(!plays(ChainProfile::Core30Mainnet, &SIGNET));
    }

    #[test]
    fn signet_proofs_answer_sp1s_key_for_the_hub_statement() {
        use lichen_babe::statement::Kind;
        let journal = [5; 68];
        let trusted = trust(ChainProfile::Core30Signet).unwrap();
        assert_eq!(trusted.setup, lichen_babe::sp1::setup_digest());
        let statement = Kind::Sp1(trusted.program);
        let pinned = Kind::Sp1(SIGNET);
        assert_eq!(
            statement.public_inputs(&journal),
            pinned.public_inputs(&journal)
        );
        assert_eq!(statement.verifying_key(), pinned.verifying_key());
        assert_ne!(statement.verifying_key(), Kind::Mock.verifying_key());
        let another = Kind::Sp1([9; 32]);
        assert_ne!(
            statement.public_inputs(&journal),
            another.public_inputs(&journal)
        );
    }
    #[test]
    fn runes_fold_boundaries_zero_one_and_fee_spike() {
        use bitcoin::absolute::LockTime;
        use bitcoin::transaction::Version;
        use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, Witness};
        use licash::rune::{Artifact, RuneId, RuneTerms, Runestone};
        use licash_contract::graph::{build, contract_output, draft_hmsg};
        use licash_contract::keys::{HolderKeys, HubKeys};
        use std::collections::BTreeMap;

        let id = [0x77u8; 32];
        let mut parts = licash_contract::opening::testing::base_at(&id, licash::recovery::RUNES_FROM)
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

        let holder = HolderKeys::derive(&[5; 32], &id);
        let hub = HubKeys::for_graph(&[6; 32], licash::recovery::RUNES_FROM);
        let hmsg = draft_hmsg(2);
        let babe = build(&base, &holder.public(), &hub.public(), hmsg).unwrap();
        let funding = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![contract_output(&babe).unwrap()],
        };

        let cap_sub = rune.subunits(cap).unwrap();
        let in_map = BTreeMap::from([(rune.id, cap_sub)]);

        // 1. b = 0: 1 output, NO Runestone -> 100% Runes route to Hub (vout 0) via default allocation.
        let f0 = fold(&babe, &funding, Amount::ZERO, Amount::from_sat(150)).unwrap();
        assert_eq!(f0.tx.output.len(), 1);
        assert!(Runestone::decipher(&f0.tx).is_none());
        let a0 = Runestone::simulate(&f0.tx, &in_map).unwrap();
        assert_eq!(a0[0].get(&rune.id), Some(&cap_sub));

        // 2. b = 1 (sub-dust in pure-BTC slim): 3 outputs (330-sat Alice carrier + Hub remainder + Runestone).
        let f1 = fold(&babe, &funding, Amount::from_sat(1), Amount::from_sat(180)).unwrap();
        assert_eq!(f1.tx.output.len(), 3);
        assert_eq!(f1.tx.output[0].value, Amount::from_sat(330));
        assert!(matches!(Runestone::decipher(&f1.tx), Some(Artifact::Runestone(_))));
        let a1 = Runestone::simulate(&f1.tx, &in_map).unwrap();
        assert_eq!(a1[0].get(&rune.id), Some(&rune.subunits(1).unwrap()));
        assert_eq!(a1[1].get(&rune.id), Some(&rune.subunits(cap - 1).unwrap()));
        assert!(a1[2].is_empty());

        // 3. Fee-spike boundary: a fee that pushes Hub BTC remainder below 330-sat dust is refused cleanly.
        let spike_fee = Amount::from_sat(100_000 - 330 - 329); // leaves 329 sat < 330 dust
        assert!(fold(&babe, &funding, Amount::from_sat(1), spike_fee).is_err());
        let ok_fee = Amount::from_sat(100_000 - 330 - 330); // leaves exact 330 sat dust
        let f_edge = fold(&babe, &funding, Amount::from_sat(1), ok_fee).unwrap();
        assert_eq!(f_edge.tx.output[1].value, Amount::from_sat(330));
    }
}
