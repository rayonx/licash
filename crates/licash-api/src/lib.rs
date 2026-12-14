//! The Licash hub API, version 1: JSON bodies that carry the protocol's
//! canonical bytes as hex, the paths they go to and the problems a hub
//! answers with. The transport is the application's: HTTP over TCP or Tor.
//! Which version of the whole protocol a hub speaks is [`PROTOCOL`], told
//! in its [`Info::protocol`].
//!
//! | Path        | Body       | Answer      |
//! |-------------|------------|-------------|
//! | `GET /v1/info`     |     | [`Info`]     |
//! | `POST /v1/offer`   | [`Offer`]   | [`Offered`]  |
//! | `POST /v1/release` | [`Release`] | [`Released`] |
//! | `POST /v1/inquire` | [`Inquire`] | [`Evidenced`] |
//! | `POST /v1/lock`    | [`Lock`]    | [`Locked`]   |
//! | `GET /v1/lock/{id}` |            | [`LockState`] |
//! | `POST /v1/settle`  | [`Settle`]  | [`Issued`]   |
//! | `POST /v1/refund`  | [`Refund`]  | [`Issued`]   |
//! | `POST /v1/lock/{id}/decide` |    | [`Decided`]  |
//! | `POST /v1/refund/released` | [`RefundReleased`] | [`Issued`] |
//!
//! The early refund of a released lock is served by hubs naming
//! [`FEATURE_REFUND_RELEASED`]. A hub serves no Lightning: swap providers
//! do ([`swaps`]).
//!
//! A note's amount is hidden from the hub (`docs/value-notes.md`): a spend
//! or a lock goes to the hub as a proposal beside its
//! [`SpendWitness`], the proofs that its
//! inputs were issued and its branches balance against their public fees,
//! which the hub checks and need not keep. A hub charges flat fees only
//! ([`Fees`]).
//!
//! Anything else is a [`Problem`], with the HTTP status of its [`Code`].
//!
//! A payer hands its payee a [`Payment`], by whatever channel they share:
//! the hub's [`inbox`] if it keeps payments for their payees.
//!
//! Swap providers serve the API of [`swaps`].

pub mod backups;
pub mod bridge;
pub mod host;
pub mod inbox;
pub mod swaps;
pub mod text;

use licash::{
    address::Address,
    amount::Msat,
    authorization::{Authorization, Grant, SignedProposal, Unlock},
    chain::Checkpoint,
    crypto::{schnorr_verify, tagged_hash, Signature},
    note::{Keyset, Message},
    recovery::Evidence,
    source::Certificate,
    spend::{ChainProfile, Proposal, ProposalId, SpendWitness},
    value::Issued as Issuance,
};
use serde::{Deserialize, Serialize};

pub const INFO: &str = "/v1/info";

/// The most mailbox relays of a hub read from its info ([`Info::relays`]).
pub const MAX_RELAYS: usize = 8;

/// The first [`MAX_RELAYS`] relays of a hub's info.
fn first_relays<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let mut relays = Vec::<String>::deserialize(d)?;
    relays.truncate(MAX_RELAYS);
    Ok(relays)
}
pub const OFFER: &str = "/v1/offer";
pub const RELEASE: &str = "/v1/release";
/// What the hub holds against notes a holder names ([`Inquire`]).
pub const INQUIRE: &str = "/v1/inquire";
pub const LOCK: &str = "/v1/lock";
/// A lock's state, at [`lock_state`] for a lock's identifier.
pub const LOCK_STATE: &str = "/v1/lock/{id}";
pub const SETTLE: &str = "/v1/settle";
pub const REFUND: &str = "/v1/refund";
/// Issue the branch a transaction lock's chain decided ([`Decided`]).
pub const LOCK_DECIDE: &str = "/v1/lock/{id}/decide";
/// The refund of a lock before it expires, on the release of its Pay
/// outputs by their owners ([`RefundReleased`]), as a route: POST.
pub const REFUND_RELEASED: &str = "/v1/refund/released";
/// The [`Info::features`] of a hub that answers [`REFUND_RELEASED`]. Older
/// hubs have no such path: a wallet asks only of a hub naming this.
pub const FEATURE_REFUND_RELEASED: &str = "refund-released";
/// Named by a hub that admits locks of a transaction's terms
/// ([`Lock::transaction`], decided at [`LOCK_DECIDE`]): every one of its
/// contracts reads them. A wallet makes such a lock only at a hub naming it.
pub const FEATURE_TX_LOCKS: &str = "tx-locks";
/// Named by a hub that admits point locks ([`LockKind::Point`]): timed locks
/// paid by a scalar of a point, not a preimage of a hash, which every one of
/// its contracts reads. A wallet makes such a lock only at a hub naming it.
pub const FEATURE_POINT_LOCKS: &str = "point-locks";
/// Named by a hub that takes a dust donation: a spend whose one output pays
/// the hub's own address 0 msat, all its inputs its fee, whatever that fee
/// is, below what its fees ask.
pub const FEATURE_DUST_DONATIONS: &str = "dust-donations";
/// Most a wallet or bridge offers to donate as dust, so that a hub or bridge
/// raising its fees cannot make real balances dust.
pub const DUST_DONATION_MOST: Msat = Msat::sats(10);
/// The [`BlockTweaks`] of the blocks a [`TweaksQuery`] names, as a list,
/// up to the newest the hub indexed.
pub const TWEAKS: &str = "/v1/chain/tweaks";
/// Most blocks a [`TweaksQuery`] names.
pub const MAX_TWEAK_BLOCKS: u32 = 144;

/// The [`Info::features`] of a swap provider that claims a
/// hash-locked coin on Bitcoin by its key path, signed with the coin's
/// other key's holder (MuSig2): a signature alone on Bitcoin, none of the
/// coin's script, hash or preimage. A wallet asks so only of one naming
/// this.
pub const FEATURE_COSIGN: &str = "cosign";

/// The [`Info::features`] of a hub, on a test network only, that disputes
/// a contract's claim on its holder's request though the claim is owed
/// whole, as a dishonest hub would: for her to try her wallet's contest of
/// a false response. It loses each such dispute, which pays her claim and
/// its reserve.
pub const FEATURE_FORCED_DISPUTES: &str = "forced-disputes";

/// A wallet's start of a claim of a coin by its key path, signed with the
/// coin's claimer: its public nonce (MuSig2, 66 bytes), drawn before the
/// claim is known. The claimer signs last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignStart {
    pub nonce: Hex,
}

impl CosignStart {
    pub fn new(nonce: [u8; 66]) -> Self {
        Self {
            nonce: Hex(nonce.to_vec()),
        }
    }

    pub fn nonce(&self) -> Result<[u8; 66], Problem> {
        self.nonce.array("nonce")
    }
}

/// A part of a claim's signature by a coin's key path: its signer's public
/// nonce (66 bytes) and partial signature (32 bytes), MuSig2's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignPart {
    pub nonce: Hex,
    pub partial: Hex,
}

impl CosignPart {
    pub fn new(nonce: [u8; 66], partial: [u8; 32]) -> Self {
        Self {
            nonce: Hex(nonce.to_vec()),
            partial: Hex(partial.to_vec()),
        }
    }

    pub fn nonce(&self) -> Result<[u8; 66], Problem> {
        self.nonce.array("nonce")
    }

    pub fn partial(&self) -> Result<[u8; 32], Problem> {
        self.partial.array("partial")
    }
}

/// A claimer's answer to a [`CosignStart`]: its claim of the coin, the
/// transaction unsigned (consensus bytes), and its part of the claim's
/// signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CosignOffer {
    pub tx: Hex,
    #[serde(flatten)]
    pub part: CosignPart,
}

/// A claim of a coin by its key path, signed whole: the transaction's
/// consensus bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cosigned {
    pub tx: Hex,
}

/// A hash as a path writes it, in hex.
pub fn hash_of(text: &str) -> Result<[u8; 32], Problem> {
    let bytes = hex::decode(text).map_err(|e| Problem::invalid(format!("hash: {e}")))?;
    Hex(bytes).array("hash")
}

/// The path of lock `id`'s state.
pub fn lock_state(id: &ProposalId) -> String {
    format!("{LOCK}/{}", hex::encode(id.as_bytes()))
}

/// The path of lock `id`'s decision ([`LOCK_DECIDE`]).
pub fn lock_decide(id: &ProposalId) -> String {
    format!("{LOCK}/{}/decide", hex::encode(id.as_bytes()))
}

/// The identifier of a lock as [`lock_state`] writes it.
pub fn lock_id(text: &str) -> Result<ProposalId, Problem> {
    let bytes = hex::decode(text).map_err(|e| Problem::invalid(format!("lock: {e}")))?;
    Ok(ProposalId::from_bytes(Hex(bytes).array("lock")?))
}

/// Bytes, as hex in JSON.
#[derive(Clone, PartialEq, Eq)]
pub struct Hex(pub Vec<u8>);

impl std::fmt::Debug for Hex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hex({} bytes)", self.0.len())
    }
}

impl Serialize for Hex {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Hex {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        hex::decode(text)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

impl Hex {
    fn array<const N: usize>(&self, what: &str) -> Result<[u8; N], Problem> {
        self.0
            .as_slice()
            .try_into()
            .map_err(|_| Problem::invalid(format!("{what} must be {N} bytes")))
    }
}

/// A fee: `base` plus `ppm` parts per million of the amount moved, in
/// millisatoshis, the unit of notes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fee {
    #[serde(rename = "base_msat")]
    pub base: Msat,
    pub ppm: u64,
}

impl Fee {
    /// The fee on moving `amount`, rounded up to the millisatoshi,
    /// saturating.
    pub fn due(&self, amount: Msat) -> Msat {
        let rate = (u128::from(amount.msat()) * u128::from(self.ppm)).div_ceil(1_000_000);
        u64::try_from(rate).map_or(Msat::MAX, |rate| {
            Msat::from_msat(rate).saturating_add(self.base)
        })
    }

    /// The most an amount moved may be for it and its fee to come to at
    /// most `total`: none if not even nothing does.
    pub fn most_within(&self, total: Msat) -> Option<Msat> {
        let with_fee = |amount: u64| {
            let amount = Msat::from_msat(amount);
            amount.checked_add(self.due(amount)).map(Msat::msat)
        };
        last_within(total.msat(), with_fee).map(Msat::from_msat)
    }

    /// The fee on moving `sat` whole satoshis on Bitcoin, rounded up to
    /// the satoshi: none past a `u64` of millisatoshis.
    pub fn due_sat(&self, sat: u64) -> Option<u64> {
        Some(self.due(Msat::from_sat(sat)?).sat_ceil())
    }

    /// [`Fee::most_within`] in whole satoshis, its fee as [`Fee::due_sat`].
    pub fn most_sat_within(&self, total: u64) -> Option<u64> {
        let with_fee = |sat: u64| sat.checked_add(self.due_sat(sat)?);
        last_within(total, with_fee)
    }
}

/// The largest amount whose `paid`, which only grows with it, is at most
/// `total`, found halving: none if not even nothing's is.
fn last_within(total: u64, paid: impl Fn(u64) -> Option<u64>) -> Option<u64> {
    paid(0).filter(|paid| *paid <= total)?;
    let (mut low, mut high) = (0, total);
    while low < high {
        let mid = low + (high - low).div_ceil(2);
        match paid(mid) {
            Some(paid) if paid <= total => low = mid,
            _ => high = mid - 1,
        }
    }
    Some(low)
}

/// What a hub charges on a spend or a lock branch: flat, in millisatoshis,
/// the same whatever the amount, as a note's amount is hidden from the hub.
/// It is the public fee of the branch (`Proposal::fee`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendFee {
    #[serde(rename = "base_msat")]
    pub base: Msat,
}

/// What a hub charges for the spends and locks it records: flat, public in
/// each branch of the proposal (`Proposal::fee`), and no note paid to the
/// hub, but for a dust donation ([`FEATURE_DUST_DONATIONS`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fees {
    pub spend: SpendFee,
    /// In a lock's pay branch.
    pub lock: SpendFee,
    /// In a lock's refund branch.
    pub refund: SpendFee,
    /// Charged besides for each output a spend or a branch of a lock makes
    /// ([`NoteFee`]).
    #[serde(skip_serializing_if = "no_msat")]
    pub output_msat: Msat,
}

fn no_msat(amount: &Msat) -> bool {
    amount.is_zero()
}

impl Fees {
    /// What a spend owes.
    pub fn spending(&self) -> NoteFee {
        self.with_outputs(self.spend)
    }

    /// What a lock's pay branch owes.
    pub fn locking(&self) -> NoteFee {
        self.with_outputs(self.lock)
    }

    /// What a lock's refund branch owes.
    pub fn refunding(&self) -> NoteFee {
        self.with_outputs(self.refund)
    }

    /// Whether any of these fees is more than its like in `other`: a hub
    /// charging them asks more, of some payment, than one charging
    /// `other`.
    pub fn above(&self, other: &Fees) -> bool {
        self.parts().iter().zip(other.parts()).any(|(a, b)| *a > b)
    }

    /// The lesser of each fee of the two.
    pub fn least(&self, other: &Fees) -> Fees {
        self.each(other, u64::min)
    }

    /// The greater of each fee of the two.
    pub fn most(&self, other: &Fees) -> Fees {
        self.each(other, u64::max)
    }

    fn parts(&self) -> [u64; 4] {
        [
            self.spend.base.msat(),
            self.lock.base.msat(),
            self.refund.base.msat(),
            self.output_msat.msat(),
        ]
    }

    fn each(&self, other: &Fees, pick: fn(u64, u64) -> u64) -> Fees {
        let (a, b) = (self.parts(), other.parts());
        let p: [u64; 4] = std::array::from_fn(|i| pick(a[i], b[i]));
        let fee = |base| SpendFee {
            base: Msat::from_msat(base),
        };
        Fees {
            spend: fee(p[0]),
            lock: fee(p[1]),
            refund: fee(p[2]),
            output_msat: Msat::from_msat(p[3]),
        }
    }

    fn with_outputs(&self, fee: SpendFee) -> NoteFee {
        NoteFee {
            fee,
            output_msat: self.output_msat,
            least: Msat::ZERO,
        }
    }
}

/// What a spend, or one branch of a lock, owes its hub: `fee`, and
/// `output_msat` for each output it makes, `least` at least. It is the
/// public fee of that branch in the proposal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoteFee {
    pub fee: SpendFee,
    pub output_msat: Msat,
    /// The least it pays in all: what a hub asks to keep a payment for its
    /// payee ([`inbox::Terms`]), say.
    pub least: Msat,
}

impl NoteFee {
    /// The fee on a branch making `outputs` outputs, saturating:
    /// [`NoteFee::least`] at least.
    pub fn due(&self, outputs: usize) -> Msat {
        let made = self.output_msat.saturating_mul(outputs as u64);
        self.fee.base.saturating_add(made).max(self.least)
    }

    /// The same, paying `least` at least in all.
    pub fn at_least(self, least: Msat) -> Self {
        Self {
            least: self.least.max(least),
            ..self
        }
    }
}

/// The locks a hub admits, as of its scan of Bitcoin, in blocks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locks {
    /// The checkpoint new locks name.
    pub checkpoint: Hex,
    /// The height the hub scanned to.
    pub height: u32,
    /// A lock's expiry, depth and `reaction` fit within `window` of the
    /// height the hub admits it at.
    pub window: u32,
    pub reaction: u32,
    /// Least activation depth.
    pub min_depth: u32,
    /// A lock is decided within this many blocks of its checkpoint.
    pub max_headers: u32,
    /// Least activation depth of a transaction lock, where the hub's own
    /// differs from `min_depth`; absent when a hub from before does not
    /// tell it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_min_depth: Option<u32>,
}

impl Locks {
    /// The depth a transaction lock is buried at, at least: the hub's
    /// `tx_min_depth` if it tells it, else its `min_depth`. One block
    /// at least.
    pub fn tx_depth(&self) -> u32 {
        self.tx_min_depth.unwrap_or(self.min_depth).max(1)
    }

    pub fn checkpoint(&self) -> Result<Checkpoint, Problem> {
        Ok(Checkpoint::from_bytes(&self.checkpoint.0)?)
    }

    /// The latest expiry the hub admits now for a lock of `depth`: decided
    /// within its response window and its checkpoint's header budget.
    pub fn latest_expiry(&self, depth: u32) -> Result<u32, Problem> {
        let slack = depth.saturating_add(self.reaction);
        let window = self.height.saturating_add(self.window);
        let budget = self.checkpoint()?.height().saturating_add(self.max_headers);
        Ok(window.min(budget).saturating_sub(slack))
    }

    /// Blocks the hub's terms add to the lead of a swap provider paying a
    /// lock there that it did not issue, whatever the provider's own
    /// settings: the lock's expiry at depth (1 at least), the hub's
    /// reaction, and the window it has to disclose a preimage forced out
    /// on Bitcoin. Saturating.
    pub fn forced(&self) -> u32 {
        self.min_depth
            .max(1)
            .saturating_add(self.reaction)
            .saturating_add(self.window)
    }
}

/// The version of the Licash protocol this crate speaks, for any
/// implementation to name: the JSON bodies here, the notes they carry, the
/// messages opening a contract and the contracts' transactions and
/// programs. Raised with any change to them that one side speaking the
/// version before cannot take; a change both take (a field one may leave
/// out, a [`Info::features`] named) leaves it. 2: value notes, which carry
/// any amount, in place of notes of fixed denominations (1).
pub const PROTOCOL: u32 = 2;

/// The software a hub runs, as it tells in its [`Info::software`]: its
/// name and major version alone, its revision only if its operator asks
/// it to tell it, since a revision tells anyone which hubs a flaw found
/// in it is in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Software {
    pub name: String,
    /// Its major version only, such as `0`.
    pub version: String,
    /// The revision it was built of, a commit, say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Info {
    /// The [`PROTOCOL`] the hub speaks. None from hubs older than its
    /// telling, whose version is not known. Not part of its
    /// [`Info::identity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<u32>,
    /// The software the hub runs. Not part of its [`Info::identity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software: Option<Software>,
    pub keysets: Vec<Hex>,
    pub address: Address,
    pub fees: Fees,
    /// None while the hub follows no chain.
    #[serde(default)]
    pub locks: Option<Locks>,
    /// The key the hub announces itself under on Nostr, x-only in hex: an
    /// announcement of its URL by another key is not the hub's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nostr: Option<String>,
    /// The first block whose silent payment tweaks the hub serves, at
    /// [`TWEAKS`], if it serves any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tweaks: Option<u32>,
    /// Nostr relays its wallets' mailboxes are on: where payers send the
    /// payments of notes at this hub (NIP-17). The first [`MAX_RELAYS`]
    /// only are read, so that a hub cannot have its wallets, or payers to
    /// them, reach any number of relays; those reached are its
    /// [`Info::mailbox_relays`].
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "first_relays"
    )]
    pub relays: Vec<String>,
    /// None unless the hub opens recovery contracts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contracts: Option<Contracts>,
    /// The URLs the hub says it is reached at, such as its onion
    /// service's beside its clearnet one. Not part of its
    /// [`Info::identity`]: a wallet takes them only from a hub it trusts,
    /// as other ways to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub urls: Vec<String>,
    /// That the hub of [`Info::address`] says the rest of its
    /// [`Info::identity`] is its own: a BIP340 signature by its spend key.
    /// None from hubs following no chain: a wallet keeps what a hub says
    /// only with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Hex>,
    /// What the hub takes beyond this version of the protocol, by name,
    /// such as a later way of paying for contracts: a wallet uses one only
    /// if it names it. Not part of its [`Info::identity`]. Empty from
    /// older hubs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// What the hub asks to keep a payment for its payee in its inbox
    /// ([`inbox::Terms`]). None from a hub keeping none, and from hubs
    /// older than its telling, which keep any payment asked. Not part of
    /// its [`Info::identity`], nor of its [`Info::fees`]: those a wallet
    /// agreed to stay as they were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keeping: Option<inbox::Terms>,
    /// The most outputs the hub accepts of a branch of a spend, offer or
    /// lock. None from a hub that tells none, and from hubs older than its
    /// telling, which accept [`licash::spend::LEGACY_MAX_OUTPUTS`]: read it
    /// with [`Info::outputs_allowed`]. Not part of its [`Info::identity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_outputs: Option<u32>,
    /// What the hub asks to keep a wallet's backup objects
    /// ([`backups::Terms`]). None from a hub keeping none, and from hubs
    /// older than its telling. Not part of its [`Info::identity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backups: Option<backups::Terms>,
    /// Bitcoin Rune collateral denomination for Runes-backed hubs.
    /// None for standard BTC hubs. Not part of [`Info::identity`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rune: Option<RuneAsset>,
}

/// Public Bitcoin Runes denomination advertised by a Runes-backed hub in [`Info::rune`].
///
/// Works for any Bitcoin Runes spec: arbitrary `BLOCK:TX` IDs, divisibility `0..=38`,
/// optional Unicode/emoji symbols, and full `u128` `unit_subunits` serialized as a
/// decimal string so JSON/JavaScript consumers never lose precision above `2^53`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuneAsset {
    /// Canonical Rune ID (`BLOCK:TX`, e.g. `"840000:3"`).
    pub id: String,
    /// Spaced Rune name (e.g. `"DOG•GO•TO•THE•MOON"`).
    pub spaced_rune: String,
    /// Protocol divisibility (`0..=38`).
    pub divisibility: u8,
    /// Optional Unicode symbol (defaults to `"¤"` per Runes spec when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Raw Runes subunits per 1 Licash contract unit (`>= 1`, decimal string for exact `u128`).
    pub unit_subunits: String,
}

impl RuneAsset {
    /// Parse `unit_subunits` as exact `u128`.
    pub fn unit_subunits_u128(&self) -> Option<u128> {
        self.unit_subunits.parse::<u128>().ok().filter(|&v| v > 0)
    }

    /// Format a whole number of contract units into human-readable Rune amount + symbol.
    pub fn format_units(&self, units: u64) -> Option<String> {
        let subunits = u128::from(units).checked_mul(self.unit_subunits_u128()?)?;
        Some(licash::rune::format_subunits(
            subunits,
            self.divisibility,
            self.symbol.as_deref(),
        ))
    }
}

impl Info {
    /// The most outputs of a branch the hub accepts: what it tells, at most
    /// [`licash::spend::MAX_OUTPUTS`], and [`licash::spend::LEGACY_MAX_OUTPUTS`]
    /// if it tells none.
    pub fn outputs_allowed(&self) -> usize {
        let told = self
            .max_outputs
            .map_or(licash::spend::LEGACY_MAX_OUTPUTS, |n| n as usize);
        told.min(licash::spend::MAX_OUTPUTS)
    }

    pub fn new(keysets: &[Keyset], address: Address, fees: Fees, locks: Option<Locks>) -> Self {
        Self {
            protocol: Some(PROTOCOL),
            software: None,
            keysets: keysets.iter().map(|k| Hex(k.to_bytes())).collect(),
            address,
            fees,
            locks,
            nostr: None,
            tweaks: None,
            relays: Vec::new(),
            contracts: None,
            urls: Vec::new(),
            proof: None,
            features: Vec::new(),
            keeping: None,
            max_outputs: None,
            backups: None,
            rune: None,
        }
    }

    /// Its [`Info::relays`] a wallet on `network` reaches: those a wallet
    /// may reach as another named them ([`host::remote_relay`]), any on
    /// regtest, whose relays run on the machine itself.
    pub fn mailbox_relays(&self, network: ChainProfile) -> Vec<String> {
        let local = network == ChainProfile::Core30DefaultRegtest;
        (self.relays.iter())
            .filter(|relay| local || host::remote_relay(relay))
            .cloned()
            .collect()
    }

    /// What [`Info::proof`] signs: on `network`, the hub's address, the
    /// key it announces itself under on Nostr and its keysets, in order. A
    /// payer knowing a hub by its address only tells by it the hub's
    /// keysets from those another server says under the same address.
    ///
    /// It authenticates which keysets are the hub's, not that the hub
    /// holds their keys or uses no other: that each note is issued under
    /// its keyset is proved by each grant and issuance itself (their seal
    /// and issuance proofs), which wallets verify before they sign or keep
    /// anything.
    pub fn identity(&self, network: ChainProfile) -> Result<[u8; 32], Problem> {
        let ids: Vec<[u8; 32]> = self.keysets()?.iter().map(|k| *k.id()).collect();
        identity(network, &self.address, self.nostr.as_deref(), &ids)
    }

    /// Whether [`Info::proof`] proves the hub's [`Info::identity`] on
    /// `network`: false if it has none, an error if it has one that does
    /// not.
    pub fn proved(&self, network: ChainProfile) -> Result<bool, Problem> {
        let Some(proof) = &self.proof else {
            return Ok(false);
        };
        proves(&self.address, &self.identity(network)?, proof)?;
        Ok(true)
    }

    pub fn keysets(&self) -> Result<Vec<Keyset>, Problem> {
        self.keysets
            .iter()
            .map(|k| Keyset::from_bytes(&k.0).map_err(Problem::from))
            .collect()
    }
}

/// [`Info::identity`] of its parts: the keysets by their ids, in order.
fn identity(
    network: ChainProfile,
    address: &Address,
    nostr: Option<&str>,
    keysets: &[[u8; 32]],
) -> Result<[u8; 32], Problem> {
    let (named, nostr) = match nostr {
        Some(key) => {
            let bytes = hex::decode(key).map_err(|e| Problem::invalid(format!("nostr: {e}")))?;
            ([1u8], Hex(bytes).array::<32>("nostr")?)
        }
        None => ([0], [0; 32]),
    };
    let count = u32::try_from(keysets.len())
        .map_err(|_| Problem::invalid("too many keysets"))?
        .to_be_bytes();
    let (tag, address) = ([network.tag()], address.to_bytes());
    let mut parts: Vec<&[u8]> = vec![&tag, &address, &named, &nostr, &count];
    parts.extend(keysets.iter().map(|id| id.as_slice()));
    Ok(tagged_hash("licash/hub/identity/v1", &parts))
}

/// Refused unless `proof` is the signature of `identity` by the spend key
/// of the hub at `address`.
fn proves(address: &Address, identity: &[u8; 32], proof: &Hex) -> Result<(), Problem> {
    let signature = Signature(proof.array::<64>("proof")?);
    let key = address.spend().x_only();
    schnorr_verify(&key, identity, &signature)
        .map_err(|_| Problem::invalid("the proof is not the hub's: it does not sign its identity"))
}

/// The most keysets a [`Pinned`] names.
pub const MAX_PINNED: usize = 64;

/// A hub's keysets as another party keeps them, by their ids, with the
/// hub's own proof that it said so ([`Info::identity`], [`Info::proof`]):
/// what a swap provider tells of each hub it swaps at, so that a wallet
/// can tell whether the hub showed it the keysets it showed others.
///
/// Its proof makes it the hub's word, whoever relays it: a list that
/// differs from one the same hub proved elsewhere is the hub's own
/// evidence that it told two parties two things.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pinned {
    /// The keysets' ids, in the hub's order.
    pub keysets: Vec<Hex>,
    /// The hub's Nostr key as it said it ([`Info::nostr`]), which its
    /// proof also signs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nostr: Option<String>,
    pub proof: Hex,
}

impl Pinned {
    /// What `info` says of the hub's keysets, with its proof: none if it
    /// has none.
    pub fn of(info: &Info) -> Result<Option<Self>, Problem> {
        let Some(proof) = info.proof.clone() else {
            return Ok(None);
        };
        let keysets = (info.keysets()?.iter())
            .map(|k| Hex(k.id().to_vec()))
            .collect();
        Ok(Some(Self {
            keysets,
            nostr: info.nostr.clone(),
            proof,
        }))
    }

    /// The keysets' ids, in order: refused past [`MAX_PINNED`].
    pub fn ids(&self) -> Result<Vec<[u8; 32]>, Problem> {
        if self.keysets.len() > MAX_PINNED {
            return Err(Problem::invalid(format!("at most {MAX_PINNED} keysets")));
        }
        self.keysets
            .iter()
            .map(|id| id.array("keyset id"))
            .collect()
    }

    /// Refused unless its proof is the hub's at `address` on `network`.
    pub fn verify(&self, address: &Address, network: ChainProfile) -> Result<(), Problem> {
        let identity = identity(network, address, self.nostr.as_deref(), &self.ids()?)?;
        proves(address, &identity, &self.proof)
    }
}

/// The blocks of [`TWEAKS`]: `count` from height `from`, at most
/// [`MAX_TWEAK_BLOCKS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TweaksQuery {
    pub from: u32,
    pub count: u32,
}

/// A block's silent payment tweaks (BIP352): one for each of its
/// transactions that may pay a silent payment, in the block's order. A
/// light wallet derives from each the output that would pay it, and looks
/// for it in the block's compact filter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockTweaks {
    pub height: u32,
    /// The block's hash, as Bitcoin shows it.
    pub hash: String,
    /// Each a compressed point.
    pub tweaks: Vec<Hex>,
}

/// Ask for a grant on `proposal`, whose inputs `witness` shows issued and
/// whose branches it shows balanced: signed by each input's hold key, in
/// their order, if `holds`, the owner's offer, which a hub counts apart
/// from those of anyone else knowing the notes ([`licash::offer`]).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Offer {
    pub proposal: Hex,
    /// The proposal's [`SpendWitness`], as its `to_bytes` writes it.
    pub witness: Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holds: Option<Vec<Hex>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Offered {
    pub grant: Hex,
}

/// Ask for the unlock of the grant that `signed` authorizes. `keyset` is
/// the one its proposal names, `witness` the proposal's [`SpendWitness`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Release {
    pub keyset: Hex,
    pub signed: Hex,
    pub witness: Hex,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Released {
    pub unlock: Hex,
}

/// A released spend and its unlock, as its payer hands it to a payee at
/// the hub `hub`: the payee opens the outputs to its address. Only an
/// output's owner can open it, so a payment is safe to send in the clear.
/// The witness stays with the hub: the payee relies on the grant's unlock.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Payment {
    pub hub: String,
    /// The keyset the spend names.
    pub keyset: Hex,
    pub signed: Hex,
    pub unlock: Hex,
    /// A note for the payee, sealed under the receipt secret
    /// ([`inbox::Keep::note`]): one of any other size says nothing, and the
    /// payment stands without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<Hex>,
}

/// Ask what the hub holds against notes of one keyset, at most
/// [`licash::inquiry::MAX_NOTES`]: each named by its identity `P ‖ Q` and
/// asked about under its hold key's signature, so that only a holder who
/// can sign for a note learns anything of it ([`licash::inquiry`]). The hub
/// learns that one party holds them all.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inquire {
    pub keyset: Hex,
    /// When it was signed, in unix seconds.
    pub at: u64,
    pub notes: Vec<Inquired>,
}

/// A note an [`Inquire`] asks about, and its hold key's signature.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Inquired {
    pub note: Hex,
    pub signature: Hex,
}

/// What the hub holds against each note asked about, in the order asked: its
/// evidence, as [`licash::recovery::evidence_to_bytes`] writes it, none for a
/// note nothing is held against. The asker verifies it
/// ([`licash::recovery::voids_note`]) and takes no word of the hub's.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evidenced {
    pub evidence: Vec<Hex>,
}

/// Lock the inputs of `signed`, a plainly authorized timed spend, as it
/// makes them. `keyset` is the one its proposal names, `witness` the
/// proposal's [`SpendWitness`], which covers both branches. A lock of a
/// transaction's terms carries `transaction`, the transaction's bytes
/// without witnesses, which the hub watches the chain for; a hash lock or
/// a point lock carries none.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lock {
    pub keyset: Hex,
    pub signed: Hex,
    pub witness: Hex,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<Hex>,
}

/// The hub's certificate of a lock: its acknowledgment of the debt.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Locked {
    pub certificate: Hex,
}

/// A lock as its hub holds it. The preimage, of a point lock the scalar of
/// its point, is known once the lock was paid or activated on Bitcoin.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockState {
    pub proposal: Hex,
    pub certificate: Hex,
    pub settled: Option<Settled>,
    pub preimage: Option<Hex>,
    /// Its payer's owner signatures, which with its certificate prove it on
    /// Bitcoin to its payee, the hub's own for a lock of its own notes:
    /// none from a hub older than them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<Hex>,
    /// The checkpoint its terms name, which anchors its proof on Bitcoin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Hex>,
    /// What its Pay waits for, left out of a hash lock's (and of a hub's
    /// before transaction locks and point locks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<LockKind>,
    /// Of a transaction lock, the branch its hub's chain decided: the one
    /// issued if it was, else the one it would issue now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Settled>,
}

/// What a lock's Pay waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockKind {
    /// The preimage of a hash.
    Hash,
    /// A Bitcoin transaction, or a conflict of it.
    Tx,
    /// The scalar of a point, which is the lock's `preimage` once known.
    Point,
}

/// The branch of a lock its hub issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Settled {
    Pay,
    Refund,
}

/// A [`LockState`], decoded and checked.
#[derive(Clone, Debug)]
pub struct LockView {
    pub proposal: Proposal,
    pub certificate: Certificate,
    pub settled: Option<Settled>,
    pub preimage: Option<[u8; 32]>,
    /// Its payer's owner signatures, checked against its certificate, if
    /// its hub gave them ([`LockState::signatures`]).
    pub signatures: Option<Vec<Signature>>,
    /// The checkpoint its terms name, checked to be that one, if its hub
    /// gave it ([`LockState::checkpoint`]).
    pub checkpoint: Option<Checkpoint>,
}

/// Issue the pay branch of `lock` for `preimage`. Anyone holding the
/// preimage may ask it, with no signature: the outputs were fixed when the
/// lock was made, so issuing them pays only its payee.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Settle {
    pub lock: Hex,
    pub preimage: Hex,
}

/// Issue the refund branch of `lock`, once it expired unactivated.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Refund {
    pub lock: Hex,
}

/// A transaction lock decided: its `branch` and that branch's issuances, as
/// [`Issued`] has them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Decided {
    pub branch: Settled,
    pub issuances: Vec<Hex>,
}

/// Issue the refund branch of `lock` before it expires: `releases`, each as
/// [`licash::release::Release::to_bytes`] writes it, give up every one of
/// its Pay outputs between them, for a hub naming
/// [`FEATURE_REFUND_RELEASED`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefundReleased {
    pub lock: Hex,
    pub releases: Vec<Hex>,
}

/// The issuances of a branch, in output order: each a plain
/// [`value::Issued`](licash::value::Issued), `(U, V′, π_is)`, that the
/// payee turns into a note with the opening it derived.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Issued {
    pub issuances: Vec<Hex>,
}

/// Why a hub did not serve a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// The request does not decode or verify.
    Invalid,
    UnknownKeyset,
    UnknownOffer,
    NotIssued,
    UnknownLock,
    /// A timed spend, served at [`LOCK`] only.
    Timed,
    /// An input is already spent.
    Spent,
    /// An output is already issued.
    Reissued,
    /// A branch's public fee is below the hub's fees ([`Info::fees`]).
    Fee,
    /// Not a plainly authorized timed spend.
    NotALock,
    /// The lock names a checkpoint the hub does not follow.
    Checkpoint,
    /// The lock's expiry or depth is outside [`Info::locks`].
    Timing,
    /// Not the preimage of the lock's hash.
    Preimage,
    /// The lock was settled the other way.
    Settled,
    /// The lock expired before it was paid: it is refunded.
    LockExpired,
    /// The lock has not expired at depth: retry later.
    Unexpired,
    /// The lock was activated on Bitcoin in time: it pays.
    Activated,
    /// The hub cannot serve now, or is behind the chain; retry later.
    Unavailable,
    /// A swap provider takes no such swap: outside its limits, its hubs or
    /// what it holds.
    Declined,
    /// A spend pays less than the request costs ([`backups::Terms`]): 402.
    Unpaid,
    /// An object's id or its payment is used for another object
    /// ([`backups`]).
    Taken,
    /// The hub keeps all the objects it will ([`backups`]): 507.
    Full,
    /// No object is kept under the id, or none now: 404.
    UnknownObject,
    /// A code of a later version of the protocol: a refusal, read by its
    /// message alone.
    #[serde(other)]
    Unknown,
}

impl Code {
    /// The HTTP status a hub answers with.
    pub fn status(self) -> u16 {
        match self {
            Self::Invalid => 400,
            Self::UnknownKeyset
            | Self::UnknownOffer
            | Self::NotIssued
            | Self::UnknownLock
            | Self::UnknownObject => 404,
            Self::Unpaid => 402,
            Self::Unavailable => 503,
            Self::Full => 507,
            _ => 409,
        }
    }
}

/// What a hub or provider refused with. One read from the wire has its
/// message cleaned by [`text::remote`]: whoever said it is not trusted, and
/// the message is shown to people and kept.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(from = "WireProblem")]
#[error("{code:?}: {message}")]
pub struct Problem {
    pub code: Code,
    pub message: String,
}

#[derive(Deserialize)]
struct WireProblem {
    code: Code,
    message: String,
}

impl From<WireProblem> for Problem {
    fn from(wire: WireProblem) -> Self {
        Self {
            code: wire.code,
            message: text::remote(&wire.message),
        }
    }
}

impl Problem {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(Code::Invalid, message)
    }
}

impl From<licash::Error> for Problem {
    fn from(e: licash::Error) -> Self {
        Self::invalid(e.to_string())
    }
}

/// The most characters of a memo: well within the 639 bytes of an
/// invoice's description.
pub const MAX_MEMO: usize = 100;

/// `text` as a memo: its words, one space apart, of 1 to [`MAX_MEMO`]
/// characters, none a control character.
pub fn memo(text: &str) -> Result<String, Problem> {
    let memo = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if memo.is_empty() || memo.chars().count() > MAX_MEMO {
        return Err(Problem::invalid(format!(
            "a memo of 1 to {MAX_MEMO} characters"
        )));
    }
    if memo.chars().any(char::is_control) {
        return Err(Problem::invalid("a memo of no control characters"));
    }
    Ok(memo)
}

/// The invoice to hand the payer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receiving {
    pub request: String,
}

/// Where a receipt over Lightning stands: once the invoice is paid, its
/// `lock` of the hub's notes, which the payee claims with the preimage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiveStatus {
    pub state: ReceiveState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<Hex>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiveState {
    /// Not paid yet.
    Open,
    /// Paid, and the hub's notes locked to the payee.
    Locked,
    /// The preimage is out and the lock paid its payee, whether or not the
    /// provider's own invoice or deposit is settled yet, or was lost to it.
    Settled,
    /// Expired or canceled unpaid, or the lock refunded.
    Canceled,
    /// A state of a later version of the protocol: read as under way,
    /// nothing of it final.
    #[serde(other)]
    Unknown,
}

impl ReceiveStatus {
    pub fn lock(&self) -> Result<Option<ProposalId>, Problem> {
        self.lock
            .as_ref()
            .map(|l| Ok(ProposalId::from_bytes(l.array("lock")?)))
            .transpose()
    }
}

/// The recovery contracts a hub opens, in its info, as it offers them
/// now: the terms an opening binds are those of its quote then.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contracts {
    /// Under the mock authority, for regtest only: anyone "proves"
    /// anything, and a contract protects nothing.
    pub mock: bool,
    /// The caps and durations a holder chooses her contract's among, and
    /// what each costs.
    pub range: ContractRange,
    /// The most of one contract's cap the hub lends now, in sat: the part
    /// of it its holder does not fund. None if not known. Below
    /// [`MIN_REST`], the hub lends none but what rounds her part up to a
    /// cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funds: Option<u32>,
    /// Whether it refuses new openings now: as many live or under way as
    /// it takes, or its wallet short of its own reserve for one more. Not
    /// said while it opens them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub full: bool,
    /// The windows of a recovery without the hub, as it quotes them now:
    /// none said by hubs before they chose their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<ContractWindows>,
}

/// The windows of a recovery without a hub, in blocks, as it quotes its
/// contracts now: each hub chooses its own, longer to be sure to respond
/// and prove in, shorter to recover its holders sooner. A hint to choose a
/// hub by: its offer is what binds, and each contract keeps the windows it
/// opened with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractWindows {
    /// Blocks the hub has to respond to her request in, at least: she may
    /// give it more.
    pub response: u32,
    /// Blocks she has to contest its response in.
    pub contest: u32,
    /// Blocks from its response to its assertion's deadline: its proof
    /// made and its assertion confirmed.
    pub assert: u32,
    /// Blocks she has to challenge its assertion in.
    pub challenge: u32,
    /// Blocks it has to answer her challenge in.
    pub answer: u32,
}

impl ContractWindows {
    /// The most blocks a recovery's dispute lasts from her request: each
    /// window in turn, run to its end.
    pub fn exit_blocks(&self) -> u32 {
        [
            self.response,
            self.contest,
            self.assert,
            self.challenge,
            self.answer,
        ]
        .into_iter()
        .fold(0, u32::saturating_add)
    }
}

/// Whether a hub has room for a new contract now, as its info says: a
/// hint to choose a hub by, a minute old or more, and no promise. Its
/// offer is what binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    /// It opens them, and lends to them, as far as it says: also what a
    /// hub saying nothing of it reads as.
    Open,
    /// It refuses new openings now ([`Contracts::full`]).
    Full,
    /// It lends nothing now: only a contract its holder funds whole, but
    /// for what rounds her part up to a cap, opens there.
    Unfunded,
}

impl Room {
    /// Of a hub saying it is `full` or not, lending `funds` sat of a
    /// contract at most if it says.
    pub fn of(full: bool, funds: Option<u32>) -> Self {
        match funds {
            _ if full => Self::Full,
            Some(funds) if funds < MIN_REST => Self::Unfunded,
            _ => Self::Open,
        }
    }
}

impl Contracts {
    /// Whether the hub has room for a new contract now, as it says.
    pub fn room(&self) -> Room {
        Room::of(self.full, self.funds)
    }
}

/// Blocks in a year of Bitcoin's, 144 a day: what a contract's price counts
/// a year by, unless its hub says another ([`ContractRange::year_blocks`]).
pub const YEAR_BLOCKS: u32 = 144 * 365;

fn bitcoins_year() -> u32 {
    YEAR_BLOCKS
}

fn is_bitcoins_year(year: &u32) -> bool {
    *year == YEAR_BLOCKS
}

/// The least and most notes a contract protects, its cap, in sat: a
/// graph of 17 bits all ones, and of 31.
pub const MIN_CAP: u32 = (1 << 17) - 1;
pub const MAX_CAP: u32 = (1 << 31) - 1;

/// The least a contract's payout pays in one output of the rest of its
/// cap ([`payout_bits`]), in sat: its graph's least bit, `2^low_bits`.
pub const MIN_REST: u32 = 1 << 9;

/// The bits of the payout of a contract of `cap` sat: the most whose
/// outputs, `2^i` sat each, pay at most the cap all together; one output
/// more, of the rest, pays what they leave of it (`cap - (2^bits - 1)`,
/// below `2^bits`).
pub fn payout_bits(cap: u32) -> u8 {
    (u64::from(cap) + 1).ilog2() as u8
}

/// What the payout's binary outputs leave of a contract of `cap` sat,
/// paid by one output more: 0 where they pay it all.
pub fn payout_rest(cap: u32) -> u32 {
    let binary = ((1u64 << payout_bits(cap)) - 1) as u32;
    cap - binary
}

/// Whether a contract may be of `cap` sat: from [`MIN_CAP`] to [`MAX_CAP`],
/// and the rest its binary outputs leave none, or an output of
/// [`MIN_REST`] at least (one below would be dust, or near it). Any other
/// cap is one: the payout pays exactly what the hub locks.
pub fn is_cap(cap: u32) -> bool {
    let rest = payout_rest(cap);
    (MIN_CAP..=MAX_CAP).contains(&cap) && (rest == 0 || rest >= MIN_REST)
}

/// The smallest cap of at least `sat` ([`is_cap`]): `sat` itself, or
/// [`MIN_CAP`], or up to [`MIN_REST`] sat more. None past [`MAX_CAP`].
pub fn cap_at_least(sat: u64) -> Option<u32> {
    let cap = u32::try_from(sat.max(u64::from(MIN_CAP))).ok()?;
    let cap = match payout_rest(cap) {
        rest if rest > 0 && rest < MIN_REST => cap - rest + MIN_REST,
        _ => cap,
    };
    (cap <= MAX_CAP).then_some(cap)
}

/// The largest cap of at most `sat` ([`is_cap`]): `sat` itself, or
/// [`MAX_CAP`], or up to [`MIN_REST`] sat less. None below [`MIN_CAP`].
pub fn cap_at_most(sat: u64) -> Option<u32> {
    let cap = u32::try_from(sat.min(u64::from(MAX_CAP))).ok()?;
    let cap = match payout_rest(cap) {
        rest if rest > 0 && rest < MIN_REST => cap - rest,
        _ => cap,
    };
    (cap >= MIN_CAP).then_some(cap)
}

/// What a contract's opening costs its holder, besides her reserve,
/// itemized: the hub's fixed fee and its interest by the year on the
/// part of the contract it funds, and on hers if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContractFee {
    /// The fixed part.
    pub opening: u64,
    /// Interest on the hub's part: `ppm_year` of it by the year.
    pub interest: u64,
    /// Interest on the part she funds herself, if any.
    pub interest_funded: u64,
}

impl ContractFee {
    pub fn total(&self) -> u64 {
        self.opening
            .saturating_add(self.interest)
            .saturating_add(self.interest_funded)
    }
}

/// The caps and durations a hub lets holders choose, and what each costs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractRange {
    /// The notes a contract protects, in sat: at least, at most, each a
    /// cap ([`is_cap`]), and any cap between.
    pub min_cap: u32,
    pub max_cap: u32,
    /// Blocks from its opening to its close: at least, at most.
    pub min_blocks: u32,
    pub max_blocks: u32,
    /// Its cap at most this many times the value of the coin its holder
    /// deposits: a bound hubs before none was announce and enforce. Hubs
    /// since announce `u32::MAX`, none, what she pays pricing their part;
    /// kept for wallets that read it, which need it there.
    pub per_coin: u32,
    /// Her reserve, from her deposit, returned as it closes.
    pub reserve: u64,
    /// The hub's fixed fee for an opening, from her deposit.
    pub fee: u64,
    /// Millionths of the part of its cap the hub funds for each year of
    /// blocks ([`year_blocks`](Self::year_blocks)) it lasts, rounded down.
    pub ppm_year: u32,
    /// Millionths of the part she funds herself, likewise.
    pub ppm_year_funded: u32,
    /// The blocks in the year its interest counts by, those of its
    /// network's time: [`YEAR_BLOCKS`] on Bitcoin's, and left out of its
    /// info then, as hubs before it said none. The same real year of
    /// interest is many more blocks on a chain of quicker ones.
    #[serde(default = "bitcoins_year", skip_serializing_if = "is_bitcoins_year")]
    pub year_blocks: u32,
    /// What the hub charges besides [`fee`](Self::fee) for opening a
    /// contract whose proofs verify under its holder's own Groth16 setup,
    /// its proving key kept and proven with: none if it opens none. Left
    /// out of its info then, as hubs before it said none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_setup_fee: Option<u64>,
}

impl ContractRange {
    /// The range of a contract under its holder's own Groth16 setup: its
    /// fee [`own_setup_fee`](Self::own_setup_fee) more. None if the hub
    /// opens none.
    pub fn own_setup(&self) -> Option<ContractRange> {
        let more = self.own_setup_fee?;
        Some(ContractRange {
            fee: self.fee.saturating_add(more),
            own_setup_fee: None,
            ..*self
        })
    }

    /// The blocks a contract lasts unless its holder chooses otherwise: half
    /// a year of its network's blocks ([`year_blocks`](Self::year_blocks)),
    /// within the bounds the hub advertises.
    pub fn suggested_blocks(&self) -> u32 {
        (self.year_blocks / 2)
            .max(self.min_blocks)
            .min(self.max_blocks)
    }

    /// The hub's fee for a contract of `cap` sat over `blocks`, `funded`
    /// sat of it funded by its holder.
    pub fn fee(&self, cap: u32, blocks: u32, funded: u32) -> ContractFee {
        let funded = funded.min(cap);
        ContractFee {
            opening: self.fee,
            interest: rate(self.ppm_year, cap - funded, blocks, self.year_blocks),
            interest_funded: rate(self.ppm_year_funded, funded, blocks, self.year_blocks),
        }
    }

    /// What opening a contract of `cap` sat over `blocks` costs, `funded`
    /// of it hers: her reserve and the hub's fee (not what she funds,
    /// paid back to her in notes).
    pub fn price(&self, cap: u32, blocks: u32, funded: u32) -> u64 {
        self.reserve
            .saturating_add(self.fee(cap, blocks, funded).total())
    }

    /// Whether a holder may choose a contract of `cap` sat: a cap
    /// ([`is_cap`]) within the range.
    pub fn allows_cap(&self, cap: u32) -> bool {
        (self.min_cap..=self.max_cap).contains(&cap) && is_cap(cap)
    }

    /// The smallest cap a holder may choose of at least `sat`: none past
    /// the most.
    pub fn cap_at_least(&self, sat: u64) -> Option<u32> {
        cap_at_least(sat.max(u64::from(self.min_cap))).filter(|&c| c <= self.max_cap)
    }

    /// The largest cap a contract may have, its holder depositing a
    /// coin of `coin` sat: none less than the least.
    pub fn max_cap_for(&self, coin: u64) -> Option<u32> {
        let most = coin
            .saturating_mul(u64::from(self.per_coin))
            .min(u64::from(self.max_cap));
        cap_at_most(most).filter(|&s| s >= self.min_cap)
    }
}

/// `ppm` millionths of `cap` for each year of `blocks`, a year being
/// `year_blocks` of them, rounded down.
pub fn rate(ppm: u32, cap: u32, blocks: u32, year_blocks: u32) -> u64 {
    let n = u128::from(ppm) * u128::from(cap) * u128::from(blocks);
    let year = 1_000_000 * u128::from(year_blocks.max(1));
    u64::try_from(n / year).unwrap_or(u64::MAX)
}

/// A deposit's terms: pay exactly `amount` to `address`, in a block up to
/// `fund_by`. The address is that of the taproot output a hub claims with
/// the preimage of the hash and its key `claim`, x-only, and its payer
/// takes back with the key `refund` after block `timeout`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Depositing {
    pub address: String,
    pub amount: u64,
    pub claim: Hex,
    pub timeout: u32,
    pub fund_by: u32,
}

/// A deposit's payment: output `vout` of transaction `txid`, confirmed in
/// the block at `height`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Funding {
    pub txid: String,
    pub vout: u32,
    pub height: u32,
}

/// The decoded [`SpendWitness`] of `proposal`.
fn witness(proposal: &Proposal, bytes: &Hex) -> Result<SpendWitness, Problem> {
    Ok(SpendWitness::from_bytes(proposal, &bytes.0)?)
}

impl Offer {
    pub fn new(proposal: &Proposal, witness: &SpendWitness) -> Self {
        Self {
            proposal: Hex(proposal.commitment_bytes()),
            witness: Hex(witness.to_bytes()),
            holds: None,
        }
    }

    /// [`Offer::new`], signed by each input's hold key: `holds`, in their
    /// order ([`licash::offer::sign`]).
    pub fn held(proposal: &Proposal, witness: &SpendWitness, holds: &[Signature]) -> Self {
        Self {
            holds: Some(holds.iter().map(|s| Hex(s.0.to_vec())).collect()),
            ..Self::new(proposal, witness)
        }
    }

    /// Its inputs' hold keys' signatures, if signed: not verified, and as
    /// many as the proposal has inputs once [`Offer::decode`]d.
    pub fn holds(&self) -> Result<Option<Vec<Signature>>, Problem> {
        let Some(holds) = &self.holds else {
            return Ok(None);
        };
        let holds = holds.iter().map(|h| {
            let bytes = <[u8; 64]>::try_from(h.0.as_slice())
                .map_err(|_| Problem::invalid("an offer's hold is not a signature"))?;
            Ok(Signature(bytes))
        });
        Ok(Some(holds.collect::<Result<_, Problem>>()?))
    }

    /// The proposal and its witness, the keyset the proposal names among
    /// `keysets`, whose existence it checks: the witness's proofs are the
    /// hub's to verify ([`SpendWitness::verify`]).
    pub fn decode<'k>(
        &self,
        keysets: impl Fn(&[u8; 32]) -> Option<&'k Keyset>,
    ) -> Result<(Proposal, SpendWitness), Problem> {
        let proposal = Proposal::from_commitment_bytes(&self.proposal.0)?;
        keysets(proposal.keyset_id())
            .ok_or_else(|| Problem::new(Code::UnknownKeyset, "unknown keyset"))?;
        if self
            .holds
            .as_ref()
            .is_some_and(|holds| holds.len() != proposal.inputs().len())
        {
            return Err(Problem::invalid(
                "an offer's holds are not one for each input",
            ));
        }
        let witness = witness(&proposal, &self.witness)?;
        Ok((proposal, witness))
    }
}

impl Offered {
    pub fn new(grant: &Grant) -> Result<Self, Problem> {
        Ok(Self {
            grant: Hex(grant.to_bytes()?),
        })
    }

    pub fn decode(&self) -> Result<Grant, Problem> {
        Ok(Grant::from_bytes(&self.grant.0)?)
    }
}

impl Release {
    pub fn new(signed: &SignedProposal, witness: &SpendWitness) -> Self {
        Self {
            keyset: Hex(signed.proposal().keyset_id().to_vec()),
            signed: Hex(signed.to_bytes()),
            witness: Hex(witness.to_bytes()),
        }
    }

    /// The signed proposal and its witness, under `keyset` among `keysets`.
    pub fn decode<'k>(
        &self,
        keysets: impl Fn(&[u8; 32]) -> Option<&'k Keyset>,
    ) -> Result<(SignedProposal, SpendWitness), Problem> {
        signed(&self.keyset, &self.signed, &self.witness, keysets)
    }
}

fn signed<'k>(
    keyset: &Hex,
    signed: &Hex,
    witness_bytes: &Hex,
    keysets: impl Fn(&[u8; 32]) -> Option<&'k Keyset>,
) -> Result<(SignedProposal, SpendWitness), Problem> {
    let (signed, _) = signed_only(keyset, signed, keysets)?;
    let witness = witness(signed.proposal(), witness_bytes)?;
    Ok((signed, witness))
}

/// The signed proposal under `keyset` among `keysets`, and that keyset.
fn signed_only<'k>(
    keyset: &Hex,
    signed: &Hex,
    keysets: impl Fn(&[u8; 32]) -> Option<&'k Keyset>,
) -> Result<(SignedProposal, &'k Keyset), Problem> {
    let keyset = keysets(&keyset.array("keyset")?)
        .ok_or_else(|| Problem::new(Code::UnknownKeyset, "unknown keyset"))?;
    let signed = SignedProposal::from_bytes(keyset, &signed.0)?;
    Ok((signed, keyset))
}

impl Payment {
    pub fn new(hub: &str, signed: &SignedProposal, unlock: &Unlock) -> Self {
        Self {
            hub: hub.to_owned(),
            keyset: Hex(signed.proposal().keyset_id().to_vec()),
            signed: Hex(signed.to_bytes()),
            unlock: Hex(unlock.to_vec()),
            note: None,
        }
    }

    /// The same, with the sealed `note`.
    pub fn with_note(self, note: Option<Vec<u8>>) -> Self {
        Self {
            note: note.map(Hex),
            ..self
        }
    }

    /// The granted spend and its unlock, under `keyset` among `keysets`:
    /// the unlock checked to open every output of the grant.
    pub fn decode<'k>(
        &self,
        keysets: impl Fn(&[u8; 32]) -> Option<&'k Keyset>,
    ) -> Result<(SignedProposal, Unlock), Problem> {
        let (signed, keyset) = signed_only(&self.keyset, &self.signed, keysets)?;
        let Authorization::Granted(grant) = signed.authorization() else {
            return Err(Problem::invalid("not a granted spend"));
        };
        let unlock = self.unlock.array("unlock")?;
        grant.verify_unlock(keyset, &unlock)?;
        Ok((signed, unlock))
    }
}

impl Released {
    pub fn new(unlock: &Unlock) -> Self {
        Self {
            unlock: Hex(unlock.to_vec()),
        }
    }

    pub fn decode(&self) -> Result<Unlock, Problem> {
        self.unlock.array("unlock")
    }
}

impl Inquire {
    /// An inquiry of `keyset` at `at`, of `notes` each with its signature.
    pub fn new(keyset: &[u8; 32], at: u64, notes: &[(Message, Signature)]) -> Self {
        Self {
            keyset: Hex(keyset.to_vec()),
            at,
            notes: notes
                .iter()
                .map(|(note, signature)| Inquired {
                    note: Hex(note.to_bytes().to_vec()),
                    signature: Hex(signature.0.to_vec()),
                })
                .collect(),
        }
    }

    /// The keyset, the time and each note with its signature, unchecked.
    #[allow(clippy::type_complexity)]
    pub fn decode(&self) -> Result<([u8; 32], u64, Vec<(Message, Signature)>), Problem> {
        if self.notes.len() > licash::inquiry::MAX_NOTES {
            return Err(Problem::invalid(format!(
                "at most {} notes an inquiry",
                licash::inquiry::MAX_NOTES
            )));
        }
        let notes = self
            .notes
            .iter()
            .map(|n| {
                Ok((
                    Message::from_bytes(&n.note.0)?,
                    Signature(n.signature.array("signature")?),
                ))
            })
            .collect::<Result<_, Problem>>()?;
        Ok((self.keyset.array("keyset")?, self.at, notes))
    }
}

impl Evidenced {
    pub fn new(evidence: &[Vec<Evidence>]) -> Self {
        Self {
            evidence: evidence
                .iter()
                .map(|e| Hex(licash::recovery::evidence_to_bytes(e)))
                .collect(),
        }
    }

    /// The evidence of each of `asked` notes under `keyset`, each piece
    /// decoded and its notes and signatures checked, not yet what it shows.
    pub fn decode(&self, keyset: &Keyset, asked: usize) -> Result<Vec<Vec<Evidence>>, Problem> {
        if self.evidence.len() != asked {
            return Err(Problem::invalid("it answered other notes than asked"));
        }
        self.evidence
            .iter()
            .map(|e| {
                Ok(licash::recovery::evidence_from_bytes(
                    keyset,
                    licash::recovery::WIDE_FROM,
                    &e.0,
                )?)
            })
            .collect()
    }
}

impl Lock {
    pub fn new(signed: &SignedProposal, witness: &SpendWitness) -> Self {
        Self {
            keyset: Hex(signed.proposal().keyset_id().to_vec()),
            signed: Hex(signed.to_bytes()),
            witness: Hex(witness.to_bytes()),
            transaction: None,
        }
    }

    /// With `transaction`, the bytes without witnesses of the one a
    /// transaction lock's terms name.
    pub fn with_transaction(mut self, transaction: &[u8]) -> Self {
        self.transaction = Some(Hex(transaction.to_vec()));
        self
    }

    /// The transaction a transaction lock names, as sent.
    pub fn transaction(&self) -> Option<&[u8]> {
        self.transaction.as_ref().map(|t| t.0.as_slice())
    }

    /// The signed lock and its witness, under `keyset` among `keysets`.
    pub fn decode<'k>(
        &self,
        keysets: impl Fn(&[u8; 32]) -> Option<&'k Keyset>,
    ) -> Result<(SignedProposal, SpendWitness), Problem> {
        signed(&self.keyset, &self.signed, &self.witness, keysets)
    }
}

impl Locked {
    pub fn new(certificate: &Certificate) -> Self {
        Self {
            certificate: Hex(certificate.to_bytes()),
        }
    }

    /// The certificate, checked to be `keyset`'s of the lock `signed`.
    pub fn decode(&self, keyset: &Keyset, signed: &SignedProposal) -> Result<Certificate, Problem> {
        let certificate = Certificate::from_bytes(keyset, &self.certificate.0)?;
        certificate.verify_source(keyset, signed)?;
        Ok(certificate)
    }
}

impl LockState {
    pub fn new(
        proposal: &Proposal,
        certificate: &Certificate,
        settled: Option<Settled>,
        preimage: Option<[u8; 32]>,
    ) -> Self {
        Self {
            proposal: Hex(proposal.commitment_bytes()),
            certificate: Hex(certificate.to_bytes()),
            settled,
            preimage: preimage.map(|p| Hex(p.to_vec())),
            signatures: vec![],
            checkpoint: None,
            kind: None,
            decision: None,
        }
    }

    /// Of a transaction lock, with its `decision` ([`LockState::decision`]).
    pub fn of_transaction(mut self, decision: Option<Settled>) -> Self {
        self.kind = Some(LockKind::Tx);
        self.decision = decision;
        self
    }

    /// Of a point lock ([`LockKind::Point`]).
    pub fn of_point(mut self) -> Self {
        self.kind = Some(LockKind::Point);
        self
    }

    /// With `checkpoint`, the one its terms name ([`LockState::checkpoint`]).
    pub fn with_checkpoint(mut self, checkpoint: &Checkpoint) -> Self {
        self.checkpoint = Some(Hex(checkpoint.to_bytes()));
        self
    }

    /// With its payer's owner `signatures` ([`LockState::signatures`]).
    pub fn with_signatures(mut self, signatures: &[Signature]) -> Self {
        self.signatures = signatures.iter().map(|s| Hex(s.0.to_vec())).collect();
        self
    }

    /// The lock under the keyset its proposal names among `keysets`, its
    /// certificate checked to be that keyset's of it and its preimage to
    /// be of its hash.
    pub fn decode<'k>(
        &self,
        keysets: impl Fn(&[u8; 32]) -> Option<&'k Keyset>,
    ) -> Result<LockView, Problem> {
        let proposal = Proposal::from_commitment_bytes(&self.proposal.0)?;
        let terms = proposal
            .lock()
            .ok_or_else(|| Problem::invalid("not a lock"))?
            .terms();
        let anchor = match terms {
            licash::spend::LockTerms::Hash(terms) => *terms.checkpoint(),
            licash::spend::LockTerms::Tx(terms) => *terms.checkpoint(),
            licash::spend::LockTerms::Point(terms) => *terms.checkpoint(),
        };
        let checkpoint = match &self.checkpoint {
            Some(bytes) => {
                let checkpoint = Checkpoint::from_bytes(&bytes.0)?;
                if checkpoint.commitment() != anchor {
                    return Err(Problem::invalid("not the checkpoint the lock names"));
                }
                Some(checkpoint)
            }
            None => None,
        };
        let keyset = keysets(proposal.keyset_id())
            .ok_or_else(|| Problem::new(Code::UnknownKeyset, "unknown keyset"))?;
        let certificate = Certificate::from_bytes(keyset, &self.certificate.0)?;
        certificate.verify(keyset)?;
        if certificate.metadata().source_id() != proposal.id() {
            return Err(Problem::invalid("the certificate is of another proposal"));
        }
        let preimage = match &self.preimage {
            Some(p) => Some(p.array("preimage")?),
            None => None,
        };
        if preimage.is_some_and(|p| !terms.pays(&p)) {
            return Err(Problem::invalid(
                "not the preimage of the lock's hash, nor the scalar of its point",
            ));
        }
        let signatures = match self.signatures.is_empty() {
            true => None,
            false => {
                let signatures = (self.signatures.iter())
                    .map(|s| s.array::<64>("signature").map(Signature))
                    .collect::<Result<Vec<_>, _>>()?;
                certificate.authenticate_source(keyset, &proposal, &signatures)?;
                Some(signatures)
            }
        };
        Ok(LockView {
            proposal,
            certificate,
            settled: self.settled,
            preimage,
            signatures,
            checkpoint,
        })
    }
}

impl Settle {
    pub fn new(lock: &ProposalId, preimage: &[u8; 32]) -> Self {
        Self {
            lock: Hex(lock.as_bytes().to_vec()),
            preimage: Hex(preimage.to_vec()),
        }
    }

    pub fn decode(&self) -> Result<(ProposalId, [u8; 32]), Problem> {
        let lock = ProposalId::from_bytes(self.lock.array("lock")?);
        Ok((lock, self.preimage.array("preimage")?))
    }
}

impl Refund {
    pub fn new(lock: &ProposalId) -> Self {
        Self {
            lock: Hex(lock.as_bytes().to_vec()),
        }
    }

    pub fn decode(&self) -> Result<ProposalId, Problem> {
        Ok(ProposalId::from_bytes(self.lock.array("lock")?))
    }
}

impl RefundReleased {
    pub fn new(lock: &ProposalId, releases: &[licash::release::Release]) -> Self {
        Self {
            lock: Hex(lock.as_bytes().to_vec()),
            releases: releases.iter().map(|r| Hex(r.to_bytes())).collect(),
        }
    }

    /// The lock and the releases, structure checked only: that they give up
    /// its outputs is the hub's to verify.
    pub fn decode(&self) -> Result<(ProposalId, Vec<licash::release::Release>), Problem> {
        if self.releases.len() > licash::spend::MAX_OUTPUTS {
            return Err(Problem::invalid("more releases than a lock has outputs"));
        }
        let lock = ProposalId::from_bytes(self.lock.array("lock")?);
        let releases = self
            .releases
            .iter()
            .map(|r| licash::release::Release::from_bytes(&r.0).map_err(Problem::from))
            .collect::<Result<_, _>>()?;
        Ok((lock, releases))
    }
}

impl Issued {
    pub fn new(issued: &[Issuance]) -> Self {
        Self {
            issuances: issued.iter().map(|i| Hex(i.to_bytes())).collect(),
        }
    }

    /// The issuances, not yet checked: that each is the issuance of its
    /// output's commitment is [`licash::note::Note::new`]'s to verify.
    pub fn decode(&self) -> Result<Vec<Issuance>, Problem> {
        self.issuances
            .iter()
            .map(|i| Issuance::from_bytes(&i.0).map_err(Problem::from))
            .collect()
    }
}
