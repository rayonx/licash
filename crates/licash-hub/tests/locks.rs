//! Timed locks: admission, settlement, refunds and the scan that decides
//! between them, on self-mined regtest blocks.

mod common;

use bitcoin::{
    absolute::LockTime,
    block::{Header, Version},
    hashes::Hash,
    pow::CompactTarget,
    transaction, Amount, Block, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Witness,
};
use common::*;
use licash::{
    address::{self, Address, Ephemeral, OwnerKeys},
    amount::Msat,
    authorization::{Authorization, SignedProposal},
    chain::{activation_script, Checkpoint},
    claim::{Branch, Context, Item, Parts, UnsignedClaim},
    note::{Derivation, Keyset, Note},
    recovery::{voids_note, Evidence},
    release::Release,
    spend::{
        lock_hash, ChainProfile, FundedOutput, Output, Proposal, ProposalId, SpendWitness,
        TimedLock, TimedTerms,
    },
    value::{public_prove, Issued},
};
use licash_api::SpendFee;
use licash_hub::{
    own_lock_context, Error, Hub, Ledger, MovementKind, Notice, Policy, Refusal, Settled, Timing,
};

const SECRET: [u8; 32] = [7; 32];

fn policy() -> Policy {
    Policy {
        lock: SpendFee { base: sats(1) },
        refund: SpendFee {
            base: Msat::from_msat(500),
        },
        output_msat: Msat::from_msat(100),
        timing: Timing {
            window: 50,
            reaction: 2,
            min_depth: 1,
            tx_min_depth: 1,
            max_headers: 1000,
            bury: 3,
            max_lag: 3600,
        },
        ..Policy::default()
    }
}

/// The regtest chain the hub scans, genesis first.
struct Chain {
    blocks: Vec<Block>,
    /// Makes each block's coinbase unique, across forks too.
    mined: u32,
}

impl Chain {
    fn new() -> Self {
        Self {
            blocks: vec![bitcoin::constants::genesis_block(Network::Regtest)],
            mined: 0,
        }
    }

    fn height(&self) -> u32 {
        self.blocks.len() as u32 - 1
    }

    fn block(&mut self, activation: Option<[u8; 32]>) -> Block {
        self.block_with(activation, vec![])
    }

    /// A block after the last, with `txs` after its coinbase.
    fn block_with(&mut self, activation: Option<[u8; 32]>, txs: Vec<Transaction>) -> Block {
        self.mined += 1;
        let previous = self.blocks.last().unwrap().header;
        let mut output = vec![TxOut {
            value: Amount::from_sat(50),
            script_pubkey: ScriptBuf::new_op_return(self.mined.to_be_bytes()),
        }];
        if let Some(secret) = activation {
            output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(activation_script(&secret)),
            });
        }
        let coinbase = Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x01, 0x01]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output,
        };
        let mut block = Block {
            header: Header {
                version: Version::from_consensus(0x2000_0000),
                prev_blockhash: previous.block_hash(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: previous.time + 600,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata: std::iter::once(coinbase).chain(txs).collect(),
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        block
    }

    /// Mine `n` blocks and have the hub scan them.
    fn mine(&mut self, hub: &Hub, n: u32) {
        for _ in 0..n {
            let block = self.block(None);
            hub.observe(self.height() + 1, &block).unwrap();
            self.blocks.push(block);
        }
    }

    /// Mine a block of `txs`, scanned by the hub: its height.
    fn include(&mut self, hub: &Hub, txs: Vec<Transaction>) -> u32 {
        let block = self.block_with(None, txs);
        hub.observe(self.height() + 1, &block).unwrap();
        self.blocks.push(block);
        self.height()
    }

    /// Mine a block that activates `secret`: its height.
    fn activate(&mut self, hub: &Hub, secret: [u8; 32]) -> u32 {
        let block = self.block(Some(secret));
        hub.observe(self.height() + 1, &block).unwrap();
        self.blocks.push(block);
        self.height()
    }

    /// Tell the hub the backend's tip is this chain's.
    fn sync(&self, hub: &Hub) {
        let tip = self.blocks.last().unwrap().block_hash().to_byte_array();
        assert!(hub.synced(self.height(), &tip).unwrap());
    }

    /// Drop the blocks from `height` on, for the hub too.
    fn reorg(&mut self, hub: &Hub, height: u32) {
        hub.rewind(height).unwrap();
        self.blocks.truncate(height as usize);
    }

    /// The checkpoint at `height`.
    fn checkpoint(&self, height: u32) -> Checkpoint {
        let headers = &self.blocks[..=height as usize];
        let times = headers
            .iter()
            .rev()
            .take(11)
            .rev()
            .map(|b| b.header.time)
            .collect();
        let bytes = bitcoin::consensus::serialize(&headers[height as usize].header);
        Checkpoint::new(
            ChainProfile::Core30DefaultRegtest,
            height,
            bytes.try_into().unwrap(),
            times,
            None,
        )
        .unwrap()
    }
}

/// A hub following a chain from genesis, scanned to height 10.
fn setup(policy: Policy) -> (Files, Hub, Chain) {
    let files = files();
    let hub = Hub::open(&files.seed, &files.db, policy).unwrap();
    let mut chain = Chain::new();
    hub.add_checkpoint(&chain.checkpoint(0)).unwrap();
    chain.mine(&hub, 10);
    chain.sync(&hub);
    (files, hub, chain)
}

/// A payer's lock and the derivations of its two branches.
struct Locking {
    signed: SignedProposal,
    witness: SpendWitness,
    pay: Vec<Derivation>,
    refund: Vec<Derivation>,
    input: Coin,
}

impl Locking {
    fn id(&self) -> ProposalId {
        self.signed.proposal().id()
    }
}

/// A lock of one note of the payer's that makes up `pay` and `pay_fee`, and
/// `refund` and `refund_fee`.
fn locking(
    files: &Files,
    pay: &[(Address, Msat)],
    pay_fee: Msat,
    refund: &[(Address, Msat)],
    refund_fee: Msat,
    terms: impl Into<licash::spend::LockTerms>,
) -> Locking {
    let keys = issuer(files);
    let keyset = keys.keyset().clone();
    let payer = owner(1);
    let total = |outs: &[(Address, Msat)], fee: Msat| outs.iter().fold(fee, |t, (_, a)| t + *a);
    let value = total(pay, pay_fee);
    assert_eq!(value, total(refund, refund_fee), "both branches balance");
    let coin = mint(&keys, &payer, value);
    let e = Ephemeral::random();
    let derive = |outputs: &[(Address, Msat)], branch| -> Vec<Derivation> {
        (0..)
            .zip(outputs)
            .map(|(i, (to, amount))| e.derive(to, *amount, branch, i).unwrap())
            .collect()
    };
    let (pay, refund) = (derive(pay, Branch::Pay), derive(refund, Branch::Refund));
    let outputs = |ds: &[Derivation]| -> Vec<Output> {
        ds.iter()
            .map(|d| Output::from_derivation(&keyset, d).unwrap())
            .collect()
    };
    let lock = TimedLock::new(terms, outputs(&refund), refund_fee).unwrap();
    let proposal = Proposal::new(
        &keyset,
        vec![coin.note.message().clone()],
        e.public(),
        outputs(&pay),
        pay_fee,
        Some(lock),
    )
    .unwrap();
    let openings: Vec<_> = pay
        .iter()
        .chain(&refund)
        .map(|d| d.opening().clone())
        .collect();
    let witness = SpendWitness::prove(
        &keyset,
        &proposal,
        &[coin.note.to_value().unwrap()],
        &openings,
    )
    .unwrap();
    let secret = coin
        .derivation
        .ownership()
        .owner_secret(payer.spend_secret())
        .unwrap();
    let signed = SignedProposal::sign(&keyset, proposal, Authorization::Plain, &[secret]).unwrap();
    Locking {
        signed,
        witness,
        pay,
        refund,
        input: coin,
    }
}

/// What the policy's pay branch owes for `outputs` outputs, and its refund
/// branch.
fn due(outputs: usize) -> (Msat, Msat) {
    let fees = policy().fees();
    (fees.locking().due(outputs), fees.refunding().due(outputs))
}

/// Bob 2 and 1 if it pays; the payer the rest if it refunds, each branch
/// at the fee it owes.
fn standard(files: &Files, terms: impl Into<licash::spend::LockTerms>) -> Locking {
    let (bob, payer) = (owner(2).address(), owner(1).address());
    let pay = [(bob, sats(2)), (bob, sats(1))];
    let (pay_fee, _) = due(2);
    let (_, refund_fee) = due(1);
    let value = sats(3) + pay_fee;
    locking(
        files,
        &pay,
        pay_fee,
        &[(payer, value - refund_fee)],
        refund_fee,
        terms,
    )
}

fn terms(hub: &Hub, expiry: u32, depth: u32) -> TimedTerms {
    let checkpoint = hub.checkpoint().unwrap().commitment();
    TimedTerms::new(
        ChainProfile::Core30DefaultRegtest,
        checkpoint,
        expiry,
        depth,
        lock_hash(&SECRET),
    )
    .unwrap()
}

/// The notes of `ds` the hub issued for lock `id`, verified.
fn opened(
    keyset: &Keyset,
    id: &ProposalId,
    branch: Branch,
    issued: &[Issued],
    ds: &[Derivation],
) -> Vec<Note> {
    assert_eq!(issued.len(), ds.len());
    issued
        .iter()
        .zip(ds)
        .enumerate()
        .map(|(i, (issued, d))| {
            Note::new(
                keyset,
                d.opening(),
                *id.as_bytes(),
                address::index(branch, i).unwrap(),
                *issued,
            )
            .unwrap()
        })
        .collect()
}

fn kinds(hub: &Hub) -> Vec<String> {
    let events = hub.events(0, 100).unwrap();
    events.into_iter().map(|e| e.kind).collect()
}

#[test]
fn a_lock_is_certified_once_and_paid_on_its_preimage() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let l = standard(&files, terms(&hub, chain.height() + 5, 1));
    let certificate = hub.lock(&l.signed, &l.witness).unwrap();
    certificate.verify(&keyset).unwrap();
    assert_eq!(certificate.metadata().source_id(), l.id());
    // Asked again, the same certificate; the input is spent.
    let again = hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(again.to_bytes(), certificate.to_bytes());
    assert_eq!(
        hub.spent(&[l.input.note.message().clone()]).unwrap(),
        [true]
    );
    let lock = hub.locked(&l.id()).unwrap();
    assert_eq!((lock.settled, lock.preimage, lock.own), (None, None, false));
    assert!(lock.proposal == *l.signed.proposal());

    assert_eq!(refused(hub.settle(&l.id(), &[8; 32])), Refusal::Preimage);
    let paid = hub.settle(&l.id(), &SECRET).unwrap();
    let notes = opened(&keyset, &l.id(), Branch::Pay, &paid, &l.pay);
    assert_eq!(notes.iter().map(Note::amount).sum::<Msat>(), sats(3));
    // Settled again, the same issuances; never refunded.
    let replayed = hub.settle(&l.id(), &SECRET).unwrap();
    assert_eq!(
        replayed.iter().map(Issued::to_bytes).collect::<Vec<_>>(),
        paid.iter().map(Issued::to_bytes).collect::<Vec<_>>()
    );
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Settled);
    let lock = hub.locked(&l.id()).unwrap();
    assert_eq!(
        (lock.settled, lock.preimage),
        (Some(Settled::Pay), Some(SECRET))
    );

    let stats = Ledger::open(&files.db).unwrap().stats().unwrap();
    assert_eq!((stats.locks, stats.open_locks, stats.spent), (1, 0, 1));
    // Two outputs to Bob; the refund branch stays reserved. The pay
    // branch's flat fee is the income.
    assert_eq!((stats.issued, stats.income), (2, due(2).0));
    assert_eq!(kinds(&hub), ["started", "locked", "settled"]);
    // What a lock moves is hidden from the hub, as it pays others.
    let settled = hub.events(0, 10).unwrap()[2].notice();
    assert_eq!(
        settled,
        Some(Notice::Settled {
            proposal: hex::encode(l.id().as_bytes()),
            amount: None,
            fee: due(2).0,
            branch: Settled::Pay
        })
    );
}

#[test]
fn whoever_holds_the_preimage_settles_a_lock_and_it_pays_only_its_payee() {
    let (files, hub, mut chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let l = standard(&files, terms(&hub, chain.height() + 5, 1));
    let late = standard(&files, terms(&hub, chain.height() + 5, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    hub.lock(&late.signed, &late.witness).unwrap();

    let paid = hub.settle(&l.id(), &SECRET).unwrap();
    let paid_to = |who: u8| -> Msat {
        owner(who)
            .scan_key()
            .receive(&keyset, l.signed.proposal())
            .unwrap()
            .iter()
            .filter(|r| r.branch == Branch::Pay)
            .map(|r| r.derivation.amount())
            .sum()
    };
    assert_eq!(paid.len(), l.pay.len());
    assert_eq!(paid_to(2), sats(3));
    assert_eq!(paid_to(3), Msat::ZERO);
    assert_eq!(
        bytes(&hub.settle(&l.id(), &SECRET).unwrap()),
        bytes(&paid),
        "asked again, the same issuances"
    );

    chain.mine(&hub, 5);
    chain.sync(&hub);
    assert_eq!(
        refused(hub.settle(&late.id(), &SECRET)),
        Refusal::LockExpired
    );
}

#[test]
fn each_branch_owes_its_flat_fee_and_is_counted_when_issued() {
    let (files, hub, chain) = setup(policy());
    let (bob, payer) = (owner(2).address(), owner(1).address());
    let (pay_due, _) = due(1);
    let (_, refund_due) = due(1);
    let short = Msat::from_msat(1);
    let make = |pay_fee: Msat, refund_fee: Msat| {
        let value = sats(2) + pay_fee;
        locking(
            &files,
            &[(bob, sats(2))],
            pay_fee,
            &[(payer, value - refund_fee)],
            refund_fee,
            terms(&hub, chain.height() + 5, 1),
        )
    };
    // The pay branch short of what it owes.
    let l = make(pay_due - short, refund_due);
    assert_eq!(
        refused(hub.lock(&l.signed, &l.witness)),
        Refusal::Fee {
            due: pay_due,
            paid: pay_due - short
        }
    );
    // The refund branch short of what it owes.
    let l = make(pay_due, refund_due - short);
    assert_eq!(
        refused(hub.lock(&l.signed, &l.witness)),
        Refusal::Fee {
            due: refund_due,
            paid: refund_due - short
        }
    );
    let stats = Ledger::open(&files.db).unwrap().stats().unwrap();
    assert_eq!((stats.locks, stats.spent), (0, 0));
    // Both branches at their fees: only the branch settled counts.
    let l = make(pay_due, refund_due);
    hub.lock(&l.signed, &l.witness).unwrap();
    hub.settle(&l.id(), &SECRET).unwrap();
    assert_eq!(
        Ledger::open(&files.db).unwrap().stats().unwrap().income,
        pay_due
    );
}

/// A lock of `pay` outputs of 1 sat on its pay branch and one on its refund
/// branch, each at the fee it owes, less `short` on the pay branch's.
fn wide_locking(files: &Files, hub: &Hub, chain: &Chain, pay: usize, short: Msat) -> Locking {
    let (bob, payer) = (owner(2).address(), owner(1).address());
    let (pay_fee, _) = due(pay);
    let (_, refund_fee) = due(1);
    let value = sats(pay as u64) + pay_fee;
    locking(
        files,
        &vec![(bob, sats(1)); pay],
        pay_fee - short,
        &[(payer, value - refund_fee - short)],
        refund_fee,
        terms(hub, chain.height() + 5, 1),
    )
}

/// A lock whose branch has more than 16 outputs is refused while the
/// contracts allow no more, before its witness is read, and certified once
/// they do.
#[test]
fn a_lock_of_more_than_16_outputs_waits_for_the_contracts_and_is_refused_before_its_witness() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let sixteen = wide_locking(&files, &hub, &chain, 16, Msat::ZERO);
    hub.lock(&sixteen.signed, &sixteen.witness).unwrap();

    let seventeen = wide_locking(&files, &hub, &chain, 17, Msat::ZERO);
    assert_eq!(
        refused(hub.lock(&seventeen.signed, &seventeen.witness)),
        Refusal::Outputs { most: 16 }
    );
    // Not read: a witness of another lock changes nothing.
    assert_eq!(
        refused(hub.lock(&seventeen.signed, &sixteen.witness)),
        Refusal::Outputs { most: 16 }
    );

    hub.read_with(std::sync::Arc::new(|| licash_hub::Reads::outputs(64)));
    let certificate = hub.lock(&seventeen.signed, &seventeen.witness).unwrap();
    certificate.verify(&keyset).unwrap();
}

/// A fee short on a branch is refused whatever the witness: it is not
/// verified first.
#[test]
fn a_lock_short_of_its_fee_is_refused_before_its_witness_is_verified() {
    let (files, hub, chain) = setup(policy());
    let short = Msat::from_msat(1);
    let l = wide_locking(&files, &hub, &chain, 2, short);
    let other = wide_locking(&files, &hub, &chain, 3, Msat::ZERO);
    let (pay_due, _) = due(2);
    assert_eq!(
        refused(hub.lock(&l.signed, &other.witness)),
        Refusal::Fee {
            due: pay_due,
            paid: pay_due - short
        }
    );
    // At its fees, the witness of another lock is what is refused.
    let paying = wide_locking(&files, &hub, &chain, 2, Msat::ZERO);
    let invalid = hub.lock(&paying.signed, &other.witness);
    assert!(matches!(invalid, Err(Error::Invalid(_))), "{invalid:?}");
}

/// A transaction lock is not a hash lock: the hub refuses it whole and
/// retires nothing of it, until it serves them.
#[test]
fn a_transaction_lock_is_refused_and_retires_nothing() {
    let (files, hub, chain) = setup(policy());
    let (bob, payer) = (owner(2).address(), owner(1).address());
    let (pay_fee, _) = due(1);
    let (_, refund_fee) = due(1);
    let terms = licash::spend::TxTerms::new(
        ChainProfile::Core30DefaultRegtest,
        hub.checkpoint().unwrap().commitment(),
        chain.height(),
        chain.height() + 5,
        1,
        [43; 32],
    )
    .unwrap();
    let l = locking(
        &files,
        &[(bob, sats(2))],
        pay_fee,
        &[(payer, sats(2) + pay_fee - refund_fee)],
        refund_fee,
        terms,
    );
    assert_eq!(refused(hub.lock(&l.signed, &l.witness)), Refusal::TxLock);
    assert_eq!(
        hub.spent(&[l.input.note.message().clone()]).unwrap(),
        [false]
    );
    assert!(hub.locked(&l.id()).is_err());
}

#[test]
fn a_refund_waits_for_the_expiry_at_depth_and_excludes_payment() {
    let (files, hub, mut chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let l = standard(&files, terms(&hub, chain.height() + 5, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Unexpired);
    chain.mine(&hub, 5);
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Unexpired);
    chain.mine(&hub, 1);
    let refunded = hub.refund(&l.id()).unwrap();
    let notes = opened(&keyset, &l.id(), Branch::Refund, &refunded, &l.refund);
    assert_eq!(notes[0].amount(), l.refund[0].amount());
    // The branch not paid: never both.
    assert_eq!(refused(hub.settle(&l.id(), &SECRET)), Refusal::Settled);
    assert_eq!(hub.locked(&l.id()).unwrap().settled, Some(Settled::Refund));
    // Only the refund branch's fee is counted.
    assert_eq!(
        Ledger::open(&files.db).unwrap().stats().unwrap().income,
        due(1).1
    );
}

#[test]
fn an_activation_in_time_pays_and_forbids_the_refund() {
    let (files, hub, mut chain) = setup(policy());
    let l = standard(&files, terms(&hub, chain.height() + 5, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    chain.activate(&hub, SECRET);
    chain.mine(&hub, 6);
    chain.sync(&hub);
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Activated);
    hub.settle(&l.id(), &SECRET).unwrap();
    assert!(notices(&hub).iter().any(|n| matches!(
        n,
        Notice::Activated {
            refunded: false,
            ..
        }
    )));
}

#[test]
fn admission_checks_the_terms_against_the_chain_and_the_timing() {
    let (files, hub, chain) = setup(policy());
    let h = chain.height();
    let make = |expiry, depth| standard(&files, terms(&hub, expiry, depth));
    let timing = |e: Error| matches!(e, Error::Refused(Refusal::Timing(_)));
    // Beyond the window the hub answers within.
    let l = make(h + 60, 1);
    assert!(timing(hub.lock(&l.signed, &l.witness).unwrap_err()));
    // A depth below the hub's least.
    let strict = Policy {
        timing: Timing {
            min_depth: 2,
            ..policy().timing
        },
        ..policy()
    };
    let (files2, hub2, chain2) = setup(strict);
    let l = standard(&files2, terms(&hub2, chain2.height() + 5, 1));
    assert!(timing(hub2.lock(&l.signed, &l.witness).unwrap_err()));
    // A checkpoint the hub does not follow.
    let other = TimedTerms::new(
        ChainProfile::Core30DefaultRegtest,
        [9; 32],
        h + 5,
        1,
        lock_hash(&SECRET),
    )
    .unwrap();
    let l = standard(&files, other);
    assert!(matches!(
        hub.lock(&l.signed, &l.witness),
        Err(Error::Refused(Refusal::Checkpoint(_)))
    ));
    // Nothing of these was kept, and their note is not spent.
    assert_eq!(
        hub.spent(&[l.input.note.message().clone()]).unwrap(),
        [false]
    );
    // A lock plainly authorized only.
    let l = make(h + 5, 1);
    hub.lock(&l.signed, &l.witness).unwrap();
}

/// A wallet's outputs of the hub's own lock, as its payee derived them,
/// with the public proofs of their amounts at the context the hub checks.
fn funded(
    keyset: &Keyset,
    to: &Address,
    amounts: &[Msat],
    hash: &[u8; 32],
) -> (
    Ephemeral,
    Vec<Derivation>,
    Vec<(FundedOutput, u64, licash::value::PublicProof)>,
) {
    let e = Ephemeral::random();
    let ctx = own_lock_context(hash);
    let ds: Vec<_> = (0..)
        .zip(amounts)
        .map(|(i, a)| e.derive(to, *a, Branch::Pay, i).unwrap())
        .collect();
    let outputs = ds
        .iter()
        .enumerate()
        .map(|(i, d)| {
            (
                FundedOutput::from_opening(keyset, d.opening()).unwrap(),
                d.masked_amount(),
                public_prove(keyset.value(), &ctx, i as u32, d.opening()),
            )
        })
        .collect();
    (e, ds, outputs)
}

/// A deposit's note is a public-amount issuance: the amount proven public
/// at the context of its hash, issued once the hub's own lock pays, and
/// verified as any note is.
#[test]
fn a_deposit_issues_its_public_amount_notes_at_the_lock_of_its_hash() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let bob = owner(2).address();
    let t = terms(&hub, chain.height() + 5, 1);
    let (e, ds, outputs) = funded(&keyset, &bob, &[sats(5), sats(2)], t.hash());
    let lock = hub
        .lock_own(keyset.id(), e.public(), outputs.clone(), t.clone())
        .unwrap();
    assert!(lock.own);
    let id = lock.proposal.id();
    assert_eq!(hub.live_own_locks().unwrap().len(), 1);
    // Its outputs carry the masked amounts their builder gave, so that its
    // payee finds them as it finds any output.
    let found = owner(2)
        .scan_key()
        .receive(&keyset, &lock.proposal)
        .unwrap();
    let amounts: Vec<_> = found.iter().map(|r| r.derivation.amount()).collect();
    assert_eq!(amounts, [sats(5), sats(2)]);
    // The same request, the same lock; another one under its hash, none.
    assert_eq!(
        hub.lock_own(keyset.id(), e.public(), outputs.clone(), t.clone())
            .unwrap()
            .proposal
            .id(),
        id
    );
    let (e2, _, other) = funded(&keyset, &bob, &[sats(5)], t.hash());
    assert_eq!(
        refused(hub.lock_own(keyset.id(), e2.public(), other, t.clone())),
        Refusal::Exists
    );
    // Issued at the lock's id and each output's position, they verify.
    let paid = hub.settle(&id, &SECRET).unwrap();
    let notes = opened(&keyset, &id, Branch::Pay, &paid, &ds);
    assert_eq!(notes[0].amount(), sats(5));
    assert_eq!(notes[1].amount(), sats(2));
    for note in &notes {
        note.verify(&keyset).unwrap();
    }
    // A public amount is the lock's, which the hub knows and tells.
    assert_eq!(
        notices(&hub).iter().find_map(|n| match n {
            Notice::Locked {
                amount, own: true, ..
            } => *amount,
            _ => None,
        }),
        Some(sats(7))
    );
    // No fee on a lock of the hub's own, and its pay is value issued.
    let totals = Ledger::open(&files.db).unwrap().totals().unwrap();
    assert_eq!((totals.issued, totals.fees), (sats(7), Msat::ZERO));
    assert!(Ledger::open(&files.db)
        .unwrap()
        .movements()
        .unwrap()
        .iter()
        .any(|m| m.kind == MovementKind::Issued && m.amount == sats(7)));
    assert!(hub.live_own_locks().unwrap().is_empty());
}

#[test]
fn a_public_amount_that_is_not_proven_is_not_issued() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let bob = owner(2).address();
    let t = terms(&hub, chain.height() + 5, 1);
    let invalid = |r: Result<_, Error>| matches!(r, Err(Error::Invalid(_)));
    // A proof of another amount than the output names.
    let (e, _, mut outputs) = funded(&keyset, &bob, &[sats(5)], t.hash());
    outputs[0].0 = FundedOutput::new(outputs[0].0.commitment(), sats(6)).unwrap();
    assert!(invalid(hub.lock_own(
        keyset.id(),
        e.public(),
        outputs,
        t.clone()
    )));
    // A proof under another hash's context.
    let (e, _, outputs) = funded(&keyset, &bob, &[sats(5)], &[1; 32]);
    assert!(invalid(hub.lock_own(
        keyset.id(),
        e.public(),
        outputs,
        t.clone()
    )));
    // A proof at another position.
    let (e, _, mut outputs) = funded(&keyset, &bob, &[sats(5), sats(1)], t.hash());
    outputs.swap(0, 1);
    assert!(invalid(hub.lock_own(
        keyset.id(),
        e.public(),
        outputs,
        t.clone()
    )));
    // An amount out of a note's range, or none.
    let (e, _, outputs) = funded(&keyset, &bob, &[sats(5)], t.hash());
    let huge = FundedOutput::new(outputs[0].0.commitment(), Msat::from_msat(1 << 48));
    if let Ok(huge) = huge {
        assert!(invalid(hub.lock_own(
            keyset.id(),
            e.public(),
            vec![(huge, outputs[0].1, outputs[0].2)],
            t.clone()
        )));
    }
    assert!(hub.own_lock_of(t.hash()).unwrap().is_none());
}

#[test]
fn own_locks_refund_nothing_and_count_no_fee() {
    let (files, hub, mut chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let bob = owner(2).address();
    let t = terms(&hub, chain.height() + 5, 1);
    let (e, _, outputs) = funded(&keyset, &bob, &[sats(5)], t.hash());
    let lock = hub.lock_own(keyset.id(), e.public(), outputs, t).unwrap();
    let id = lock.proposal.id();
    assert_eq!(hub.live_own_locks().unwrap().len(), 1);
    chain.mine(&hub, 6);
    chain.sync(&hub);
    // The refund returns to the hub, which issues nothing on it.
    assert!(hub.refund(&id).unwrap().is_empty());
    assert!(hub.live_own_locks().unwrap().is_empty());
    let stats = Ledger::open(&files.db).unwrap().stats().unwrap();
    assert_eq!((stats.issued, stats.income), (0, Msat::ZERO));
}

#[test]
fn minted_notes_pay_their_address_once_within_the_bound() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let bob = owner(2);
    let t = terms(&hub, chain.height() + 5, 1);
    let lock = hub
        .mint(&bob.address(), sats(5), &SECRET, t.clone(), Some(sats(8)))
        .unwrap();
    assert_eq!(hub.minted_total().unwrap(), sats(5));
    let minted = hub.minted(t.hash()).unwrap().unwrap();
    assert_eq!((minted.amount, minted.preimage), (sats(5), SECRET));
    // Settled at once: Bob reads his note off the lock and opens it.
    let id = lock.proposal.id();
    assert_eq!(lock.proposal.id(), hub.locked(&id).unwrap().proposal.id());
    let received = bob.scan_key().receive(&keyset, &lock.proposal).unwrap();
    assert_eq!(received.len(), 1);
    let issued = hub.settle(&id, &SECRET).unwrap();
    let note = opened(
        &keyset,
        &id,
        Branch::Pay,
        &issued,
        &[received[0].derivation.clone()],
    );
    assert_eq!(note[0].amount(), sats(5));
    // Again under the same preimage, the same lock, minted once.
    let again = hub
        .mint(&bob.address(), sats(5), &SECRET, t.clone(), Some(sats(8)))
        .unwrap();
    assert_eq!(again.proposal.id(), id);
    assert_eq!(hub.minted_total().unwrap(), sats(5));
    // Past the bound: refused, with what was minted.
    let t2 = TimedTerms::new(
        ChainProfile::Core30DefaultRegtest,
        hub.checkpoint().unwrap().commitment(),
        chain.height() + 5,
        1,
        lock_hash(&[9; 32]),
    )
    .unwrap();
    assert_eq!(
        refused(hub.mint(&bob.address(), sats(4), &[9; 32], t2.clone(), Some(sats(8)))),
        Refusal::Allowance {
            minted: sats(5),
            bound: sats(8)
        }
    );
    // Nothing, or more than a note holds, is no mint.
    assert!(hub
        .mint(&bob.address(), Msat::ZERO, &[9; 32], t2.clone(), None)
        .is_err());
    assert!(hub
        .mint(&bob.address(), Msat::from_msat(1 << 48), &[9; 32], t2, None)
        .is_err());
}

/// A lock that pays the hub alone is paid by a payment outside the ledger:
/// its amount is what the hub, and it alone, reads in its outputs.
fn to_hub(files: &Files, hub: &Hub, terms: impl Into<licash::spend::LockTerms>) -> Locking {
    let payer = owner(1).address();
    let (pay_fee, _) = due(1);
    let (_, refund_fee) = due(1);
    let value = sats(3) + pay_fee;
    locking(
        files,
        &[(hub.info().address, sats(3))],
        pay_fee,
        &[(payer, value - refund_fee)],
        refund_fee,
        terms,
    )
}

#[test]
fn a_lock_paying_the_hub_tells_its_amount_and_settles_on_its_preimage() {
    let (files, hub, chain) = setup(policy());
    let l = to_hub(&files, &hub, terms(&hub, chain.height() + 8, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert!(notices(&hub).iter().any(|n| matches!(
        n,
        Notice::Locked { amount: Some(a), own: false, .. } if *a == sats(3)
    )));
    hub.settle(&l.id(), &SECRET).unwrap();
    assert_eq!(hub.locked(&l.id()).unwrap().settled, Some(Settled::Pay));
    let ledger = Ledger::open(&files.db).unwrap();
    assert_eq!(ledger.totals().unwrap().fees, due(1).0);
    assert_eq!(ledger.locks().unwrap()[0].amount, Some(sats(3)));
}

#[test]
fn settlements_and_refunds_replay_after_a_restart() {
    let (files, hub, chain) = setup(policy());
    let paid = standard(&files, terms(&hub, chain.height() + 5, 1));
    hub.lock(&paid.signed, &paid.witness).unwrap();
    let issued = hub.settle(&paid.id(), &SECRET).unwrap();
    drop(hub);
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    let replayed = hub.settle(&paid.id(), &SECRET).unwrap();
    assert_eq!(
        replayed.iter().map(Issued::to_bytes).collect::<Vec<_>>(),
        issued.iter().map(Issued::to_bytes).collect::<Vec<_>>()
    );
    assert_eq!(
        hub.checkpoint().unwrap().commitment(),
        chain.checkpoint(0).commitment()
    );
    chain.sync(&hub);
}

#[test]
fn a_hub_proves_its_identity_once_it_follows_a_chain() {
    let files = files();
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    assert!(hub.advertise().unwrap().proof.is_none());
    let chain = Chain::new();
    hub.add_checkpoint(&chain.checkpoint(0)).unwrap();
    let advertised = hub.advertise().unwrap();
    assert!(advertised
        .proved(ChainProfile::Core30DefaultRegtest)
        .unwrap());
}

#[test]
fn a_refunded_lock_activated_in_time_after_a_reorganization_is_alerted() {
    let (files, hub, mut chain) = setup(policy());
    let h = chain.height();
    let l = standard(&files, terms(&hub, h + 5, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    chain.mine(&hub, 6);
    chain.sync(&hub);
    hub.refund(&l.id()).unwrap();
    // The chain the hub refunded on is replaced by one that activated the
    // lock in time: it owes both branches, and tells its operator.
    chain.reorg(&hub, h + 1);
    chain.activate(&hub, SECRET);
    assert!(notices(&hub)
        .iter()
        .any(|n| matches!(n, Notice::Activated { refunded: true, .. })));
}

#[test]
fn a_settle_or_refund_asked_again_commits_nothing() {
    let (files, hub, mut chain) = setup(policy());
    let expiry = chain.height() + 5;
    let paid = standard(&files, terms(&hub, expiry, 1));
    hub.lock(&paid.signed, &paid.witness).unwrap();
    let settled = hub.settle(&paid.id(), &SECRET).unwrap();
    let back = standard(&files, terms(&hub, expiry, 1));
    hub.lock(&back.signed, &back.witness).unwrap();
    chain.mine(&hub, expiry + 1 - chain.height());
    let refunded = hub.refund(&back.id()).unwrap();

    let seq = || -> i64 {
        rusqlite::Connection::open(&files.db)
            .unwrap()
            .query_row("SELECT seq FROM meta", [], |r| r.get(0))
            .unwrap()
    };
    let bytes =
        |issued: &[Issued]| -> Vec<Vec<u8>> { issued.iter().map(Issued::to_bytes).collect() };
    let before = seq();
    assert_eq!(
        bytes(&hub.settle(&paid.id(), &SECRET).unwrap()),
        bytes(&settled)
    );
    assert_eq!(bytes(&hub.refund(&back.id()).unwrap()), bytes(&refunded));
    assert_eq!(refused(hub.refund(&paid.id())), Refusal::Settled);
    assert_eq!(refused(hub.settle(&back.id(), &SECRET)), Refusal::Settled);
    assert_eq!(refused(hub.settle(&paid.id(), &[9; 32])), Refusal::Preimage);
    assert_eq!(seq(), before);
}

// Transaction locks: what the scan sees of a transaction decides them.

fn spending(prevs: &[(u8, u32)], tag: u8, pad: usize) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: prevs
            .iter()
            .map(|(p, v)| TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([*p; 32]),
                    vout: *v,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(1000 + u64::from(tag)),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51; 1 + pad]),
        }],
    }
}

/// The transaction a lock waits for.
fn x_tx() -> Transaction {
    spending(&[(1, 0), (2, 0)], 1, 0)
}

/// A transaction that spends one of `x_tx`'s inputs, `pad` bytes larger.
fn y_tx(pad: usize) -> Transaction {
    spending(&[(2, 0), (3, 0)], 2, pad)
}

fn unsigned(tx: &Transaction) -> Vec<u8> {
    bitcoin::consensus::serialize(tx)
}

fn tx_terms(
    hub: &Hub,
    start: u32,
    expiry: u32,
    depth: u32,
    x: &Transaction,
) -> licash::spend::TxTerms {
    licash::spend::TxTerms::new(
        ChainProfile::Core30DefaultRegtest,
        hub.checkpoint().unwrap().commitment(),
        start,
        expiry,
        depth,
        x.compute_txid().to_byte_array(),
    )
    .unwrap()
}

fn wide(hub: &Hub, bytes: usize) {
    hub.read_with(std::sync::Arc::new(move || licash_hub::Reads::wide(bytes)));
}

/// A hub scanned to height 10 that reads transaction locks, and one such
/// lock on `x_tx` from 10 to 20, of `depth`, admitted.
fn tx_locked(depth: u32) -> (Files, Hub, Chain, Locking) {
    let (files, hub, chain) = setup(policy());
    wide(&hub, 100_000);
    let l = standard(&files, tx_terms(&hub, chain.height(), 20, depth, &x_tx()));
    hub.lock_tx(&l.signed, &l.witness, &unsigned(&x_tx()))
        .unwrap();
    (files, hub, chain, l)
}

fn decided(hub: &Hub, l: &Locking) -> Result<Settled, Refusal> {
    match hub.decide(&l.id()) {
        Ok(d) => Ok(d.branch),
        Err(e) => Err(refused::<()>(Err(e))),
    }
}

fn sightings(files: &Files) -> String {
    sql(&files.db)
        .query_row(
            "SELECT coalesce(group_concat(kind || height), '') FROM tx_sightings",
            [],
            |r| r.get(0),
        )
        .unwrap()
}

#[test]
fn a_transaction_lock_is_admitted_only_with_its_transaction_and_a_hub_that_reads_it() {
    let (files, hub, chain) = setup(Policy {
        timing: Timing {
            tx_min_depth: 3,
            ..policy().timing
        },
        ..policy()
    });
    let x = x_tx();
    let l = |terms| standard(&files, terms);
    let spent = |l: &Locking| hub.spent(&[l.input.note.message().clone()]).unwrap();
    let start = chain.height();
    let good = l(tx_terms(&hub, start, 20, 3, &x));

    // No contract reads it yet.
    assert_eq!(
        refused(hub.lock_tx(&good.signed, &good.witness, &unsigned(&x))),
        Refusal::TxLockClosed
    );
    hub.read_with(std::sync::Arc::new(|| licash_hub::Reads::outputs(16)));
    assert_eq!(
        refused(hub.lock_tx(&good.signed, &good.witness, &unsigned(&x))),
        Refusal::TxLockClosed
    );
    assert_eq!(spent(&good), [false]);
}

#[test]
fn a_hub_advertises_the_least_depth_of_its_transaction_locks() {
    let (_files, hub, _chain) = setup(Policy {
        timing: Timing {
            min_depth: 2,
            tx_min_depth: 5,
            ..policy().timing
        },
        ..policy()
    });
    let locks = hub.advertise().unwrap().locks.unwrap();
    assert_eq!((locks.min_depth, locks.tx_min_depth), (2, Some(5)));
    assert_eq!(locks.tx_depth(), 5);
}

#[test]
fn a_transaction_lock_the_hub_cannot_watch_is_refused_and_retires_nothing() {
    let (files, hub, chain) = setup(Policy {
        timing: Timing {
            tx_min_depth: 3,
            ..policy().timing
        },
        ..policy()
    });
    wide(&hub, 300);
    let x = x_tx();
    let start = chain.height();
    let spent = |l: &Locking| hub.spent(&[l.input.note.message().clone()]).unwrap();
    let refuse = |l: &Locking, bytes: &[u8]| refused(hub.lock_tx(&l.signed, &l.witness, bytes));
    let mut witnessed = x.clone();
    witnessed.input[0].witness = Witness::from_slice(&[vec![1u8]]);
    let coinbase = Transaction {
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![1, 1]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        ..x.clone()
    };
    let large = spending(&[(1, 0)], 5, 400);

    for (what, terms, bytes, expected) in [
        (
            "another transaction",
            tx_terms(&hub, start, 20, 3, &x),
            unsigned(&y_tx(0)),
            Refusal::TxTransaction("not the transaction of the terms' txid"),
        ),
        (
            "with witnesses",
            tx_terms(&hub, start, 20, 3, &x),
            bitcoin::consensus::serialize(&witnessed),
            Refusal::TxTransaction("not a transaction in its canonical form without witnesses"),
        ),
        (
            "a coinbase",
            tx_terms(&hub, start, 20, 3, &coinbase),
            unsigned(&coinbase),
            Refusal::TxTransaction("a coinbase"),
        ),
        (
            "larger than the contracts read",
            tx_terms(&hub, start, 20, 3, &large),
            unsigned(&large),
            Refusal::TxTransaction("larger than the contracts read"),
        ),
        (
            "start below the scanned tip",
            tx_terms(&hub, start - 1, 20, 3, &x),
            unsigned(&x),
            Refusal::Timing("start below the block the hub scanned"),
        ),
        (
            "depth below the least",
            tx_terms(&hub, start, 20, 2, &x),
            unsigned(&x),
            Refusal::Timing("depth below the hub's least"),
        ),
        (
            "expiry past the window",
            tx_terms(&hub, start, start + 60, 3, &x),
            unsigned(&x),
            Refusal::Timing("expiry outside the hub's response window"),
        ),
    ] {
        let l = standard(&files, terms);
        assert_eq!(refuse(&l, &bytes), expected, "{what}");
        assert_eq!(spent(&l), [false], "{what}");
        assert!(hub.tx_locked(&l.id()).unwrap().is_none(), "{what}");
    }

    // A hash lock names no transaction, and a transaction lock no hash path.
    let hash = standard(&files, terms(&hub, start + 5, 3));
    assert_eq!(
        refuse(&hash, &unsigned(&x)),
        Refusal::TxTransaction("a hash lock names no transaction")
    );
    let good = standard(&files, tx_terms(&hub, start, 20, 3, &x));
    assert_eq!(
        refused(hub.lock(&good.signed, &good.witness)),
        Refusal::TxLock
    );
    let first = hub
        .lock_tx(&good.signed, &good.witness, &unsigned(&x))
        .unwrap();
    let again = hub
        .lock_tx(&good.signed, &good.witness, &unsigned(&x))
        .unwrap();
    assert_eq!(first.to_bytes(), again.to_bytes());
    assert_eq!(spent(&good), [true]);
    let id = good.id();
    assert_eq!(refused(hub.settle(&id, &SECRET)), Refusal::TxLock);
    assert_eq!(refused(hub.refund(&id)), Refusal::TxLock);
    assert_eq!(refused(hub.locked(&id)), Refusal::UnknownLock);
    assert_eq!(refused(hub.decide(&hash.id())), Refusal::UnknownLock);
    hub.lock(&hash.signed, &hash.witness).unwrap();
    assert_eq!(refused(hub.decide(&hash.id())), Refusal::TxLock);
    let state = hub.tx_locked(&id).unwrap().unwrap();
    assert_eq!((state.settled, state.decision), (None, None));
}

#[test]
fn a_transaction_in_the_window_pays_once_buried_at_depth() {
    let (files, hub, mut chain, l) = tx_locked(2);
    let before = kinds(&hub);
    assert_eq!(decided(&hub, &l), Err(Refusal::Unexpired));
    chain.include(&hub, vec![x_tx()]);
    assert_eq!(sightings(&files), "included11");
    assert_eq!(decided(&hub, &l), Err(Refusal::Unexpired));
    chain.mine(&hub, 1);
    assert_eq!(
        hub.tx_locked(&l.id()).unwrap().unwrap().decision,
        Some(Settled::Pay)
    );
    let paid = hub.decide(&l.id()).unwrap();
    assert_eq!(paid.branch, Settled::Pay);
    assert_eq!(paid.issued.len(), 2);
    let keyset = issuer(&files).keyset().clone();
    assert_eq!(
        opened(&keyset, &l.id(), Branch::Pay, &paid.issued, &l.pay).len(),
        2
    );

    let after = kinds(&hub);
    assert_eq!(after[before.len()..], ["settled"]);
    // Asked again, and after a restart, it commits nothing.
    let seq = || -> i64 {
        sql(&files.db)
            .query_row("SELECT seq FROM meta", [], |r| r.get(0))
            .unwrap()
    };
    let at = seq();
    let again = hub.decide(&l.id()).unwrap();
    assert_eq!(again.branch, Settled::Pay);
    assert_eq!(
        again
            .issued
            .iter()
            .map(Issued::to_bytes)
            .collect::<Vec<_>>(),
        paid.issued.iter().map(Issued::to_bytes).collect::<Vec<_>>()
    );
    assert_eq!(seq(), at);
    assert_eq!(kinds(&hub), after);
    drop(hub);
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    let at = seq();
    assert_eq!(hub.decide(&l.id()).unwrap().branch, Settled::Pay);
    assert_eq!(seq(), at);
}

#[test]
fn a_conflict_in_the_window_refunds_once_buried_at_depth() {
    let (files, hub, mut chain, l) = tx_locked(2);
    chain.include(&hub, vec![y_tx(0)]);
    assert_eq!(sightings(&files), "conflict11");
    assert_eq!(decided(&hub, &l), Err(Refusal::Unexpired));
    chain.mine(&hub, 1);
    let refunded = hub.decide(&l.id()).unwrap();
    assert_eq!(refunded.branch, Settled::Refund);
    assert_eq!(refunded.issued.len(), 1);
    // The lock stays refunded, and its conflict cited whatever comes after.
    chain.mine(&hub, 15);
    assert_eq!(decided(&hub, &l), Ok(Settled::Refund));
}

#[test]
fn what_the_hub_cannot_cite_or_is_not_a_conflict_decides_nothing() {
    // The transaction alone is no conflict of itself.
    let (files, hub, mut chain, l) = tx_locked(1);
    chain.include(&hub, vec![x_tx()]);
    assert_eq!(sightings(&files), "included11");
    chain.mine(&hub, 1);
    assert_eq!(decided(&hub, &l), Ok(Settled::Pay));

    // A conflict too large for the contracts to read is ignored.
    let (files, hub, mut chain) = {
        let (files, hub, chain) = setup(policy());
        wide(&hub, 200);
        (files, hub, chain)
    };
    let l = standard(&files, tx_terms(&hub, chain.height(), 20, 1, &x_tx()));
    hub.lock_tx(&l.signed, &l.witness, &unsigned(&x_tx()))
        .unwrap();
    chain.include(&hub, vec![y_tx(300)]);
    assert_eq!(sightings(&files), "");
    chain.mine(&hub, 11);
    assert_eq!(chain.height(), 22);
    assert_eq!(decided(&hub, &l), Ok(Settled::Pay));
}

#[test]
fn a_transaction_or_conflict_outside_the_window_is_ignored() {
    let (files, hub, mut chain, l) = tx_locked(2);
    // Blocks 11 to 19 are in the window: 20, its expiry, is not.
    chain.mine(&hub, 9);
    assert_eq!(chain.height(), 19);
    chain.include(&hub, vec![y_tx(0)]);
    assert_eq!(chain.height(), 20);
    assert_eq!(sightings(&files), "");
    chain.mine(&hub, 1);
    assert_eq!(decided(&hub, &l), Err(Refusal::Unexpired));
    chain.mine(&hub, 1);
    assert_eq!(chain.height(), 22);
    assert_eq!(decided(&hub, &l), Ok(Settled::Pay));
}

#[test]
fn with_neither_by_expiry_and_depth_the_lock_pays_but_not_a_block_earlier_nor_with_a_gap() {
    let (files, hub, mut chain, l) = tx_locked(2);
    chain.mine(&hub, 11);
    assert_eq!(chain.height(), 21);
    assert_eq!(decided(&hub, &l), Err(Refusal::Unexpired));
    chain.mine(&hub, 1);
    // A block of the scan the hub no longer holds: nothing is judged.
    sql(&files.db)
        .execute("DELETE FROM blocks WHERE height = 15", [])
        .unwrap();
    assert_eq!(decided(&hub, &l), Err(Refusal::Unexpired));
    sql(&files.db)
        .execute(
            "INSERT INTO blocks (height, hash, prev) VALUES (15, ?1, ?2)",
            rusqlite::params![
                chain.blocks[15].block_hash().to_byte_array().to_vec(),
                chain.blocks[14].block_hash().to_byte_array().to_vec()
            ],
        )
        .unwrap();
    assert_eq!(decided(&hub, &l), Ok(Settled::Pay));
}

#[test]
fn a_reorganization_takes_the_sightings_of_its_blocks_and_the_decision_follows_the_chain() {
    let (files, hub, mut chain, l) = tx_locked(2);
    chain.include(&hub, vec![x_tx()]);
    chain.mine(&hub, 1);
    assert_eq!(sightings(&files), "included11");
    chain.reorg(&hub, 11);
    assert_eq!(sightings(&files), "");
    assert_eq!(decided(&hub, &l), Err(Refusal::Unexpired));
    chain.include(&hub, vec![y_tx(0)]);
    chain.mine(&hub, 1);
    assert_eq!(sightings(&files), "conflict11");
    assert_eq!(decided(&hub, &l), Ok(Settled::Refund));
}

#[test]
fn a_sighting_survives_a_restart_and_decides_after_it() {
    let (files, hub, mut chain, l) = tx_locked(2);
    chain.include(&hub, vec![x_tx()]);
    chain.mine(&hub, 1);
    drop(hub);
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    // Blocks scanned already are ignored, and the sighting stays.
    for h in 1..=chain.height() {
        hub.observe(h, &chain.blocks[h as usize]).unwrap();
    }
    assert_eq!(sightings(&files), "included11");
    assert_eq!(decided(&hub, &l), Ok(Settled::Pay));
}

#[test]
fn a_ledger_before_transaction_locks_is_given_their_tables_when_opened() {
    let (files, hub, chain) = setup(policy());
    let hash = standard(&files, terms(&hub, chain.height() + 5, 1));
    hub.lock(&hash.signed, &hash.witness).unwrap();
    drop(hub);
    sql(&files.db)
        .execute_batch(
            "DROP TABLE tx_sightings; DROP TABLE tx_lock_inputs; DROP TABLE tx_locks;
             DELETE FROM schema_versions WHERE component = 'tx_locks';",
        )
        .unwrap();
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    chain.sync(&hub);
    let version: i64 = sql(&files.db)
        .query_row(
            "SELECT version FROM schema_versions WHERE component = 'tx_locks'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, 1);
    assert_eq!(rows(&files.db, "tx_locks"), 0);
    assert_eq!(hub.settle(&hash.id(), &SECRET).unwrap().len(), 2);
    wide(&hub, 100_000);
    let l = standard(&files, tx_terms(&hub, chain.height(), 20, 1, &x_tx()));
    hub.lock_tx(&l.signed, &l.witness, &unsigned(&x_tx()))
        .unwrap();
    assert_eq!(rows(&files.db, "tx_locks"), 1);
}

#[test]
fn the_hub_cites_the_conflict_it_saw_against_the_default_pay_of_a_claim() {
    use licash::{
        chain::{Chain as Headers, Conflict},
        claim::{Context, Item, Parts, Source, UnsignedClaim},
        recovery::Evidence,
    };
    let (files, hub, mut chain, l) = tx_locked(2);
    let keyset = issuer(&files).keyset().clone();
    let source = Source::Admitted(hub.tx_locked(&l.id()).unwrap().unwrap().certificate);
    let items: Vec<_> = l
        .pay
        .iter()
        .enumerate()
        .map(|(i, d)| Item::Pending {
            message: d.message().clone(),
            amount: d.amount(),
            blinding: d.blinding(),
            source: l.id(),
            branch: Branch::Pay,
            index: i as u32,
            preimage: None,
        })
        .collect();
    let mut authorizations: Vec<_> = items.iter().map(|i| i.message().clone()).collect();
    authorizations.sort();
    let claim = UnsignedClaim::new(
        Context {
            base: [3; 32],
            deposit: [8; 36],
            cap: 1_000,
        },
        &keyset,
        1,
        Parts {
            items,
            sources: vec![source],
            activations: vec![],
            authorizations,
        },
        128,
    )
    .unwrap();

    let conflicts = |hub: &Hub| -> Vec<Evidence> {
        let found = hub.found(&claim).unwrap().evidence;
        found
            .into_iter()
            .filter(|e| matches!(e, Evidence::Conflict { .. }))
            .collect()
    };
    chain.include(&hub, vec![y_tx(0)]);
    assert!(conflicts(&hub).is_empty());
    chain.mine(&hub, 1);
    let found = conflicts(&hub);
    let [Evidence::Conflict {
        source,
        conflict,
        anchor,
    }] = &found[..]
    else {
        panic!("one conflict, not {} items", found.len());
    };
    assert_eq!(*source, l.id());
    let headers = chain.blocks[1..]
        .iter()
        .map(|b| bitcoin::consensus::serialize(&b.header).try_into().unwrap())
        .collect();
    let checkpoint = chain.checkpoint(0);
    let headers =
        Headers::verify(checkpoint.clone(), &checkpoint.commitment(), headers, 100).unwrap();
    let terms = tx_terms(&hub, 10, 20, 2, &x_tx());
    Conflict::verify(conflict, &headers, anchor, &terms, 100_000).unwrap();
    assert_eq!(anchor.commitment(), checkpoint.commitment());

    // Once the hub paid it nothing is cited against its pay.
    let (_, hub, mut chain, l) = tx_locked(2);
    chain.include(&hub, vec![x_tx()]);
    chain.mine(&hub, 1);
    hub.decide(&l.id()).unwrap();
    assert!(conflicts(&hub).is_empty());
}

/// A base of graph 20 under the hub's keyset, of valid keys.
fn tx_base(keyset: Keyset) -> licash::base::Base {
    use licash::base::{Base, ChainTerms, Close, Fees, GraphTerms, Limits, Parts, Party, Recipe};
    let key = |n: u8| licash::crypto::x_only_pub(owner(n).spend_secret());
    let party = |n: u8| Party {
        funding: key(n),
        payment: key(n + 1),
        delayed: key(n + 2),
        payout_script: [&[0x51, 0x20][..], &key(n + 3)[..]].concat(),
    };
    let id = licash::recovery::TX_LOCK_FROM;
    let slim = licash::recovery::reserve_free(id);
    let mut deposit = [31; 36];
    deposit[32..].copy_from_slice(&7u32.to_le_bytes());
    Base::new(Parts {
        nonce: [53; 32],
        holder_wots: [5; 32],
        funded: [1; 32],
        claim_key: key(30),
        keyset,
        deposit,
        cap: 1_000,
        parties: [party(10), party(20)],
        graph: GraphTerms {
            id,
            unit_sats: 1,
            bits: 21,
            low_bits: 9,
            deposit_units: 4,
            close_height: 1_000,
            reserve_alice: if slim { 0 } else { 20_000 },
            reserve_hub: 100_000,
            to_self_delay: 6,
            commit_fee: 1_000,
            presign_fee: 1_000,
            dust: 330,
            delta: 6,
            delta_prime: 6,
            deadline_margin: 8,
            request_height: 800,
            response_window: 12,
            publication_window: 3,
            contest_window: 12,
            assert_window: 12,
            challenge_window: 24,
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
            work_depth: 6,
            max_headers: 1_000,
        },
        limits: Limits {
            max_transaction_bytes: 100_000,
            max_publication_bytes: 64_000,
            max_authorizations: 128,
            max_source_inputs: 128,
        },
        fees: Fees {
            max_rate_sat_per_kvb: 10_000,
            opening_fee_quote: 3_000,
        },
        close: match slim {
            true => licash::base::Close {
                script: vec![],
                fee: 0,
            },
            false => Close {
                script: vec![0x51, 0x20, 3, 3, 3],
                fee: 1_000,
            },
        },
        rune: None,
    })
    .unwrap()
}

/// The conflict the hub cites, read by the statement's own decision
/// ([`licash::recovery::owed`]) of the claim it is cited against: the
/// default Pay it advertises no inclusion of is owed in full without it
/// and nothing with it.
#[test]
fn the_conflict_the_hub_cites_voids_a_default_pay_in_the_statements_decision() {
    use licash::{
        chain::Chain as Headers,
        claim::{Context, Item, Parts, Source, UnsignedClaim},
        recovery::{self, Filing, Format, Publication, SourceWitness, TxWitness, Witness},
        request::Request,
    };
    let (files, hub, mut chain, l) = tx_locked(2);
    let keyset = issuer(&files).keyset().clone();
    let base = tx_base(keyset.clone());
    let certificate = hub.tx_locked(&l.id()).unwrap().unwrap().certificate;
    let payee = owner(2);
    let items: Vec<_> = l
        .pay
        .iter()
        .enumerate()
        .map(|(i, d)| Item::Pending {
            message: d.message().clone(),
            amount: d.amount(),
            blinding: d.blinding(),
            source: l.id(),
            branch: Branch::Pay,
            index: i as u32,
            preimage: None,
        })
        .collect();
    let keys: Vec<_> = l
        .pay
        .iter()
        .map(|d| (d.message().clone(), d.hold_key(payee.hold_root()).unwrap()))
        .collect();
    let mut authorizations: Vec<_> = keys.iter().map(|(m, _)| m.clone()).collect();
    authorizations.sort();
    let parts = base.parts();
    let claim = UnsignedClaim::new(
        Context {
            base: base.digest(),
            deposit: parts.deposit,
            cap: parts.cap,
        },
        &keyset,
        3,
        Parts {
            items,
            sources: vec![Source::Admitted(certificate)],
            activations: vec![],
            authorizations,
        },
        128,
    )
    .unwrap();
    let publication = Publication::sign(claim, &keys, 128).unwrap();
    let request = Request {
        amount: 3,
        claim_digest: *publication.claim().digest(),
    };
    let witness = Witness {
        notes: vec![],
        sources: vec![SourceWitness::Certified {
            proposal: l.signed.proposal().clone(),
            signatures: l.signed.signatures().to_vec(),
        }],
        activations: vec![],
        funded: vec![],
    };
    let anchor = chain.checkpoint(0);
    let filing = Filing::with_tx(
        publication,
        witness,
        vec![TxWitness {
            anchor,
            proof: None,
        }],
    )
    .unwrap();
    let filed = filing.to_bytes(Format::of(&base));

    chain.include(&hub, vec![y_tx(0)]);
    chain.mine(&hub, 14);
    let evidence = hub.found(filing.publication().claim()).unwrap().evidence;
    // The hub cites what lowers what her claim is owed, as its service
    // selects it: of its ledger's findings, the conflict.
    let evidence: Vec<_> = evidence
        .into_iter()
        .filter(|e| matches!(e, Evidence::Conflict { .. }))
        .collect();
    assert_eq!(evidence.len(), 1);
    let headers = chain.blocks[1..]
        .iter()
        .map(|b| bitcoin::consensus::serialize(&b.header).try_into().unwrap())
        .collect();
    let checkpoint = chain.checkpoint(0);
    let read = Headers::verify(checkpoint.clone(), &checkpoint.commitment(), headers, 100).unwrap();
    // The chain is past the lock's expiry at depth: its default Pay is owed
    // but for what the hub cites.
    let owed = |evidence: &[Evidence]| {
        recovery::owed(&base, &request, &filed, evidence, &read)
            .unwrap()
            .owed
    };
    assert_eq!(owed(&[]), 3);
    assert_eq!(owed(&evidence), 0);
}

/// A lock paying Bob 2 and Carol 1, refunding the payer the rest.
fn shared(files: &Files, terms: TimedTerms) -> Locking {
    let (bob, carol, payer) = (owner(2).address(), owner(3).address(), owner(1).address());
    let (pay_fee, _) = due(2);
    let (_, refund_fee) = due(1);
    let value = sats(3) + pay_fee;
    locking(
        files,
        &[(bob, sats(2)), (carol, sats(1))],
        pay_fee,
        &[(payer, value - refund_fee)],
        refund_fee,
        terms,
    )
}

/// The release of the Pay outputs of `l` that `who` owns, signed by her.
fn released_by(keyset: &Keyset, l: &Locking, who: &OwnerKeys) -> Release {
    let proposal = l.signed.proposal();
    let received: Vec<_> = who
        .scan_key()
        .receive(keyset, proposal)
        .unwrap()
        .into_iter()
        .filter(|r| r.branch == Branch::Pay)
        .collect();
    Release::sign(keyset, proposal, who.spend_secret(), &received).unwrap()
}

fn invalid<T>(result: Result<T, Error>) -> bool {
    matches!(result, Err(Error::Invalid(_)))
}

fn bytes(issued: &[Issued]) -> Vec<Vec<u8>> {
    issued.iter().map(Issued::to_bytes).collect()
}

fn seq(files: &Files) -> i64 {
    rusqlite::Connection::open(&files.db)
        .unwrap()
        .query_row("SELECT seq FROM meta", [], |r| r.get(0))
        .unwrap()
}

#[test]
fn a_lock_released_by_all_its_pay_owners_is_refunded_at_once() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let l = shared(&files, terms(&hub, chain.height() + 20, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Unexpired);
    let releases = [
        released_by(&keyset, &l, &owner(2)),
        released_by(&keyset, &l, &owner(3)),
    ];
    let refunded = hub.refund_released(&l.id(), &releases).unwrap();
    let notes = opened(&keyset, &l.id(), Branch::Refund, &refunded, &l.refund);
    assert_eq!(notes[0].amount(), l.refund[0].amount());
    assert_eq!(hub.locked(&l.id()).unwrap().settled, Some(Settled::Refund));
    assert_eq!(refused(hub.settle(&l.id(), &SECRET)), Refusal::Settled);
    assert_eq!(
        (rows(&files.db, "releases"), rows(&files.db, "released")),
        (2, 2)
    );
    assert_eq!(
        Ledger::open(&files.db).unwrap().stats().unwrap().income,
        due(1).1
    );
    assert!(notices(&hub).iter().any(|n| matches!(
        n,
        Notice::Settled {
            branch: Settled::Refund,
            ..
        }
    )));
}

#[test]
fn a_release_missing_an_output_owner_or_of_another_lock_is_refused() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let expiry = chain.height() + 20;
    let l = shared(&files, terms(&hub, expiry, 1));
    let other = shared(&files, terms(&hub, expiry, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    hub.lock(&other.signed, &other.witness).unwrap();
    let (bob, carol) = (
        released_by(&keyset, &l, &owner(2)),
        released_by(&keyset, &l, &owner(3)),
    );
    assert!(invalid(
        hub.refund_released(&l.id(), std::slice::from_ref(&bob))
    ));
    assert!(invalid(hub.refund_released(&l.id(), &[])));
    assert!(invalid(
        hub.refund_released(&l.id(), &[bob.clone(), bob.clone()])
    ));
    // Carol's release of another lock is none of this one's.
    let elsewhere = released_by(&keyset, &other, &owner(3));
    assert!(invalid(
        hub.refund_released(&l.id(), &[bob.clone(), elsewhere])
    ));
    // Signed under a spend root that is not hers.
    let proposal = l.signed.proposal();
    let received: Vec<_> = owner(3)
        .scan_key()
        .receive(&keyset, proposal)
        .unwrap()
        .into_iter()
        .filter(|r| r.branch == Branch::Pay)
        .collect();
    let forged = Release::sign(&keyset, proposal, owner(4).spend_secret(), &received).unwrap();
    assert!(invalid(
        hub.refund_released(&l.id(), &[bob.clone(), forged])
    ));
    assert_eq!(hub.locked(&l.id()).unwrap().settled, None);
    assert_eq!(rows(&files.db, "releases"), 0);
    let unknown = ProposalId::from_bytes([9; 32]);
    assert_eq!(
        refused(hub.refund_released(&unknown, &[bob.clone(), carol.clone()])),
        Refusal::UnknownLock
    );
    hub.refund_released(&l.id(), &[carol, bob]).unwrap();
}

#[test]
fn an_own_lock_and_one_paying_the_hub_are_not_refunded_on_a_release() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let expiry = chain.height() + 20;
    let elsewhere = standard(&files, terms(&hub, expiry, 1));
    hub.lock(&elsewhere.signed, &elsewhere.witness).unwrap();
    let release = released_by(&keyset, &elsewhere, &owner(2));
    let bob = owner(2).address();
    let t = terms(&hub, expiry, 1);
    let (e, _, outputs) = funded(&keyset, &bob, &[sats(5)], t.hash());
    let own = hub.lock_own(keyset.id(), e.public(), outputs, t).unwrap();
    let kept = |hub: &Hub, id: &ProposalId| {
        assert!(matches!(
            refused(hub.refund_released(id, std::slice::from_ref(&release))),
            Refusal::NotReleasable(_)
        ));
        assert_eq!(hub.locked(id).unwrap().settled, None);
    };
    kept(&hub, &own.proposal.id());
    let to_hub = to_hub(&files, &hub, terms(&hub, expiry + 1, 1));
    hub.lock(&to_hub.signed, &to_hub.witness).unwrap();
    kept(&hub, &to_hub.id());
    assert_eq!(rows(&files.db, "releases"), 0);
}

#[test]
fn a_release_and_a_settlement_exclude_each_other_in_either_order() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let expiry = chain.height() + 20;
    let released = standard(&files, terms(&hub, expiry, 1));
    let paid = standard(&files, terms(&hub, expiry, 1));
    hub.lock(&released.signed, &released.witness).unwrap();
    hub.lock(&paid.signed, &paid.witness).unwrap();
    let release = |l: &Locking| [released_by(&keyset, l, &owner(2))];

    hub.refund_released(&released.id(), &release(&released))
        .unwrap();
    assert_eq!(
        refused(hub.settle(&released.id(), &SECRET)),
        Refusal::Settled
    );
    hub.settle(&paid.id(), &SECRET).unwrap();
    assert_eq!(
        refused(hub.refund_released(&paid.id(), &release(&paid))),
        Refusal::Settled
    );
    assert_eq!(hub.locked(&paid.id()).unwrap().settled, Some(Settled::Pay));
    assert_eq!(rows(&files.db, "releases"), 1);
    let stats = Ledger::open(&files.db).unwrap().stats().unwrap();
    assert_eq!(stats.income, due(1).1 + due(2).0);
}

#[test]
fn a_release_asked_again_answers_the_same_refund_and_commits_nothing() {
    let (files, hub, chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let l = standard(&files, terms(&hub, chain.height() + 20, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    let release = [released_by(&keyset, &l, &owner(2))];
    let refunded = hub.refund_released(&l.id(), &release).unwrap();
    let before = seq(&files);
    assert_eq!(
        bytes(&hub.refund_released(&l.id(), &release).unwrap()),
        bytes(&refunded)
    );
    assert_eq!(bytes(&hub.refund(&l.id()).unwrap()), bytes(&refunded));
    assert_eq!(seq(&files), before);
    drop(hub);
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    let before = seq(&files);
    assert_eq!(
        bytes(&hub.refund_released(&l.id(), &release).unwrap()),
        bytes(&refunded)
    );
    assert_eq!(seq(&files), before);
    assert_eq!(rows(&files.db, "releases"), 1);
}

#[test]
fn a_lock_refunded_on_a_release_and_activated_in_time_raises_no_alert() {
    let (files, hub, mut chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let expiry = chain.height() + 20;
    let released = standard(&files, terms(&hub, expiry, 1));
    let plain = standard(&files, terms(&hub, expiry, 1));
    hub.lock(&released.signed, &released.witness).unwrap();
    hub.lock(&plain.signed, &plain.witness).unwrap();
    hub.refund_released(
        &released.id(),
        &[released_by(&keyset, &released, &owner(2))],
    )
    .unwrap();
    chain.activate(&hub, SECRET);
    let alerted: Vec<_> = notices(&hub)
        .into_iter()
        .filter_map(|n| match n {
            Notice::Activated {
                proposal, refunded, ..
            } => Some((proposal, refunded)),
            _ => None,
        })
        .collect();
    assert_eq!(alerted, [(hex::encode(plain.id().as_bytes()), false)]);
}

/// A claim of the notes `ds` as items, in a contract of no consequence.
fn claim_of(keyset: &Keyset, ds: &[&Derivation]) -> UnsignedClaim {
    let items: Vec<_> = ds
        .iter()
        .map(|d| Item::Settled {
            message: d.message().clone(),
            amount: d.amount(),
            blinding: d.blinding(),
        })
        .collect();
    let mut authorizations: Vec<_> = items.iter().map(|i| i.message().clone()).collect();
    authorizations.sort();
    let context = Context {
        base: [5; 32],
        deposit: [8; 36],
        cap: 1_000,
    };
    let parts = Parts {
        items,
        sources: vec![],
        activations: vec![],
        authorizations,
    };
    UnsignedClaim::new(context, keyset, 1, parts, 128).unwrap()
}

fn signed_releases(found: &[Evidence]) -> Vec<&Evidence> {
    found
        .iter()
        .filter(|e| matches!(e, Evidence::Signed { .. }))
        .collect()
}

#[test]
fn a_claim_of_a_released_note_meets_the_release_even_after_an_activation() {
    let (files, hub, mut chain) = setup(policy());
    let keyset = issuer(&files).keyset().clone();
    let l = shared(&files, terms(&hub, chain.height() + 20, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    let (bob, carol) = (owner(2), owner(3));
    let bobs = &l.pay[0];
    let carols = &l.pay[1];
    let claim = claim_of(&keyset, &[bobs, carols]);
    let at = unix();
    let hold = bobs.hold_key(bob.hold_root()).unwrap();
    let asked = [(
        bobs.message().clone(),
        licash::inquiry::sign(keyset.id(), at, bobs.message(), &hold).unwrap(),
    )];

    // Nothing is held against either note before the release.
    assert!(signed_releases(&hub.found(&claim).unwrap().evidence).is_empty());
    assert!(hub.inquire(keyset.id(), at, &asked).unwrap()[0].is_empty());

    chain.activate(&hub, SECRET);
    hub.refund_released(
        &l.id(),
        &[
            released_by(&keyset, &l, &bob),
            released_by(&keyset, &l, &carol),
        ],
    )
    .unwrap();

    let found = hub.found(&claim).unwrap();
    assert!(found.unread.is_empty());
    let cited = signed_releases(&found.evidence);
    assert_eq!(cited.len(), 2);
    for note in [bobs.message(), carols.message()] {
        let voided = cited
            .iter()
            .filter(|e| voids_note(&keyset, note, e).unwrap())
            .count();
        assert_eq!(voided, 1);
    }
    let told = hub.inquire(keyset.id(), at, &asked).unwrap();
    let cited = signed_releases(&told[0]);
    assert_eq!(cited.len(), 1);
    assert!(voids_note(&keyset, bobs.message(), cited[0]).unwrap());
    assert!(!voids_note(&keyset, carols.message(), cited[0]).unwrap());
}

// Point locks: paid by a scalar of a point, which an activation reveals.

/// The scalar the point locks below are paid by.
const SCALAR: [u8; 32] = [11; 32];

fn point_of(secret: &[u8; 32]) -> licash::crypto::Point {
    let t = licash::crypto::ScalarBytes(*secret).to_nonzero().unwrap();
    licash::crypto::Point::from_projective(&licash::crypto::generator_mul(&t))
}

fn point_terms(hub: &Hub, expiry: u32, depth: u32) -> licash::spend::PointTerms {
    point_terms_of(hub, &SCALAR, expiry, depth)
}

fn point_terms_of(
    hub: &Hub,
    scalar: &[u8; 32],
    expiry: u32,
    depth: u32,
) -> licash::spend::PointTerms {
    licash::spend::PointTerms::new(
        ChainProfile::Core30DefaultRegtest,
        hub.checkpoint().unwrap().commitment(),
        expiry,
        depth,
        point_of(scalar),
    )
    .unwrap()
}

/// What a hub reads once every contract of it is of graph 21 or later.
fn points(hub: &Hub) {
    hub.read_with(std::sync::Arc::new(|| {
        licash_hub::Reads::wide(100_000).with_point_locks()
    }));
}

/// A hub scanned to height 10 that admits point locks.
fn pointed() -> (Files, Hub, Chain) {
    let (files, hub, chain) = setup(policy());
    points(&hub);
    (files, hub, chain)
}

fn features(hub: &Hub) -> Vec<String> {
    hub.advertise().unwrap().features
}

#[test]
fn a_point_lock_is_refused_until_every_contract_reads_it_and_retires_nothing() {
    // No contract is known to read it, nor any that reads transaction
    // locks: the hub names no such feature and retires nothing.
    for reads in [None, Some(licash_hub::Reads::wide(100_000))] {
        let (files, hub, chain) = setup(policy());
        if let Some(reads) = reads {
            hub.read_with(std::sync::Arc::new(move || reads));
        }
        let l = standard(&files, point_terms(&hub, chain.height() + 5, 1));
        assert!(!features(&hub).contains(&"point-locks".to_owned()));
        assert_eq!(
            refused(hub.lock(&l.signed, &l.witness)),
            Refusal::PointLockClosed
        );
        assert_eq!(
            hub.spent(&[l.input.note.message().clone()]).unwrap(),
            [false]
        );
        assert!(hub.locked(&l.id()).is_err());
        assert_eq!(rows(&files.db, "locks"), 0);
    }

    let (files, hub, chain) = pointed();
    assert!(features(&hub).contains(&"point-locks".to_owned()));
    assert!(features(&hub).contains(&"tx-locks".to_owned()));
    let l = standard(&files, point_terms(&hub, chain.height() + 5, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(
        hub.spent(&[l.input.note.message().clone()]).unwrap(),
        [true]
    );
    assert_eq!(rows(&files.db, "locks"), 1);
}

#[test]
fn a_point_lock_is_certified_once_and_paid_on_its_scalar_alone() {
    let (files, hub, chain) = pointed();
    let keyset = issuer(&files).keyset().clone();
    let point = point_terms(&hub, chain.height() + 5, 1);
    let l = standard(&files, point.clone());
    let certificate = hub.lock(&l.signed, &l.witness).unwrap();
    certificate.verify(&keyset).unwrap();
    assert_eq!(certificate.metadata().source_id(), l.id());
    assert_eq!(certificate.metadata().terms().point(), Some(&point));
    assert!(certificate.to_bytes().starts_with(b"LICASH-SRC\x05"));
    assert_eq!(
        hub.lock(&l.signed, &l.witness).unwrap().to_bytes(),
        certificate.to_bytes()
    );
    let lock = hub.locked(&l.id()).unwrap();
    assert_eq!((lock.settled, lock.preimage, lock.own), (None, None, false));
    assert_eq!(lock.lock_terms().point(), Some(&point));
    assert_eq!(lock.checkpoint(), point.checkpoint());
    assert_eq!(hub.lock_signatures(&l.id()).unwrap().len(), 1);

    // A hash lock of the hub's is paid by a preimage, a point lock by a
    // scalar, and neither by the other's secret.
    let hashed = standard(&files, terms(&hub, chain.height() + 5, 1));
    hub.lock(&hashed.signed, &hashed.witness).unwrap();
    assert_eq!(refused(hub.settle(&l.id(), &[8; 32])), Refusal::Preimage);
    assert_eq!(refused(hub.settle(&l.id(), &[0; 32])), Refusal::Preimage);
    assert_eq!(
        refused(hub.settle(&l.id(), &lock_hash(&SCALAR))),
        Refusal::Preimage
    );
    assert_eq!(
        refused(hub.settle(&hashed.id(), &SCALAR)),
        Refusal::Preimage
    );
    assert_eq!(
        refused(hub.settle(&l.id(), &SECRET)),
        Refusal::Preimage,
        "the preimage of a hash lock's hash"
    );
    assert_eq!(hub.locked(&l.id()).unwrap().settled, None);

    let paid = hub.settle(&l.id(), &SCALAR).unwrap();
    let notes = opened(&keyset, &l.id(), Branch::Pay, &paid, &l.pay);
    assert_eq!(notes.iter().map(Note::amount).sum::<Msat>(), sats(3));
    let replayed = hub.settle(&l.id(), &SCALAR).unwrap();
    assert_eq!(bytes(&replayed), bytes(&paid));
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Settled);
    let lock = hub.locked(&l.id()).unwrap();
    assert_eq!(
        (lock.settled, lock.preimage),
        (Some(Settled::Pay), Some(SCALAR))
    );
    let stats = Ledger::open(&files.db).unwrap().stats().unwrap();
    assert_eq!((stats.locks, stats.open_locks), (2, 1));
    assert_eq!(stats.income, due(2).0);
    assert_eq!(kinds(&hub), ["started", "locked", "locked", "settled"]);
}

#[test]
fn a_point_lock_is_refunded_at_expiry_at_depth_and_not_once_activated() {
    let (files, hub, mut chain) = pointed();
    let keyset = issuer(&files).keyset().clone();
    let expiry = chain.height() + 5;
    let l = standard(&files, point_terms(&hub, expiry, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Unexpired);
    chain.mine(&hub, 5);
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Unexpired);
    chain.mine(&hub, 1);
    let refunded = hub.refund(&l.id()).unwrap();
    let notes = opened(&keyset, &l.id(), Branch::Refund, &refunded, &l.refund);
    assert_eq!(notes[0].amount(), l.refund[0].amount());
    assert_eq!(bytes(&hub.refund(&l.id()).unwrap()), bytes(&refunded));
    assert_eq!(refused(hub.settle(&l.id(), &SCALAR)), Refusal::Settled);
    assert_eq!(
        Ledger::open(&files.db).unwrap().stats().unwrap().income,
        due(1).1
    );

    // One the scalar of which an activation revealed in time is not refunded.
    let active = standard(&files, point_terms(&hub, chain.height() + 5, 1));
    hub.lock(&active.signed, &active.witness).unwrap();
    chain.activate(&hub, SCALAR);
    chain.mine(&hub, 6);
    chain.sync(&hub);
    assert_eq!(refused(hub.refund(&active.id())), Refusal::Activated);
    hub.settle(&active.id(), &SCALAR).unwrap();
}

#[test]
fn a_point_lock_is_released_early_as_a_hash_lock_is() {
    let (files, hub, chain) = pointed();
    let keyset = issuer(&files).keyset().clone();
    let l = shared_pay(&files, point_terms(&hub, chain.height() + 20, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Unexpired);
    let one = [released_by(&keyset, &l, &owner(2))];
    assert!(invalid(hub.refund_released(&l.id(), &one)));
    let releases = [
        released_by(&keyset, &l, &owner(2)),
        released_by(&keyset, &l, &owner(3)),
    ];
    let refunded = hub.refund_released(&l.id(), &releases).unwrap();
    opened(&keyset, &l.id(), Branch::Refund, &refunded, &l.refund);
    assert_eq!(hub.locked(&l.id()).unwrap().settled, Some(Settled::Refund));
    assert_eq!(refused(hub.settle(&l.id(), &SCALAR)), Refusal::Settled);
    let before = seq(&files);
    assert_eq!(
        bytes(&hub.refund_released(&l.id(), &releases).unwrap()),
        bytes(&refunded)
    );
    assert_eq!(seq(&files), before);
    assert_eq!(rows(&files.db, "releases"), 2);
}

fn shared_pay(files: &Files, terms: impl Into<licash::spend::LockTerms>) -> Locking {
    let (bob, carol, payer) = (owner(2).address(), owner(3).address(), owner(1).address());
    let (pay_fee, _) = due(2);
    let (_, refund_fee) = due(1);
    let value = sats(3) + pay_fee;
    locking(
        files,
        &[(bob, sats(2)), (carol, sats(1))],
        pay_fee,
        &[(payer, value - refund_fee)],
        refund_fee,
        terms,
    )
}

/// The proposals the notices alerted an activation of, with whether the hub
/// had refunded them.
fn activations(hub: &Hub) -> Vec<(String, bool)> {
    notices(hub)
        .into_iter()
        .filter_map(|n| match n {
            Notice::Activated {
                proposal, refunded, ..
            } => Some((proposal, refunded)),
            _ => None,
        })
        .collect()
}

#[test]
fn an_activation_of_a_scalar_is_found_by_its_point_and_by_no_hash() {
    let (files, hub, mut chain) = pointed();
    let expiry = chain.height() + 20;
    let point = standard(&files, point_terms(&hub, expiry, 1));
    let hashed = standard(&files, terms(&hub, expiry, 1));
    hub.lock(&point.signed, &point.witness).unwrap();
    hub.lock(&hashed.signed, &hashed.witness).unwrap();
    // A hash lock's secret reveals nothing of a point lock, nor does bytes
    // that are no scalar.
    chain.activate(&hub, [0xff; 32]);
    chain.activate(&hub, [0; 32]);
    chain.activate(&hub, SECRET);
    assert_eq!(
        activations(&hub),
        [(hex::encode(hashed.id().as_bytes()), false)]
    );
    assert_eq!(hub.locked(&point.id()).unwrap().preimage, None);
    // The scalar is the point lock's alone.
    chain.activate(&hub, SCALAR);
    assert_eq!(
        activations(&hub),
        [
            (hex::encode(hashed.id().as_bytes()), false),
            (hex::encode(point.id().as_bytes()), false)
        ]
    );
    assert_eq!(hub.locked(&point.id()).unwrap().preimage, Some(SCALAR));
    assert_eq!(hub.locked(&hashed.id()).unwrap().preimage, Some(SECRET));
    // Paid in time even where the lock expired on a chain the hub has not
    // scanned: the activation is its proof.
    chain.mine(&hub, 30);
    assert_eq!(
        refused(hub.settle(&hashed.id(), &SCALAR)),
        Refusal::Preimage
    );
    hub.settle(&point.id(), &SCALAR).unwrap();
    hub.settle(&hashed.id(), &SECRET).unwrap();
}

#[test]
fn a_point_lock_refunded_and_activated_in_time_after_a_reorganization_is_alerted() {
    let (files, hub, mut chain) = pointed();
    let h = chain.height();
    let l = standard(&files, point_terms(&hub, h + 5, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    chain.mine(&hub, 6);
    chain.sync(&hub);
    hub.refund(&l.id()).unwrap();
    chain.reorg(&hub, h + 1);
    chain.activate(&hub, SCALAR);
    chain.sync(&hub);
    assert_eq!(activations(&hub), [(hex::encode(l.id().as_bytes()), true)]);
}

#[test]
fn a_point_lock_refunded_on_a_release_and_activated_in_time_raises_no_alert() {
    let (files, hub, mut chain) = pointed();
    let keyset = issuer(&files).keyset().clone();
    let expiry = chain.height() + 20;
    let released = standard(&files, point_terms(&hub, expiry, 1));
    let plain = standard(&files, point_terms(&hub, expiry, 1));
    hub.lock(&released.signed, &released.witness).unwrap();
    hub.lock(&plain.signed, &plain.witness).unwrap();
    hub.refund_released(
        &released.id(),
        &[released_by(&keyset, &released, &owner(2))],
    )
    .unwrap();
    chain.activate(&hub, SCALAR);
    assert_eq!(
        activations(&hub),
        [(hex::encode(plain.id().as_bytes()), false)]
    );
}

#[test]
fn an_activation_scanned_before_the_lock_or_before_point_locks_is_its_proof() {
    let (files, hub, mut chain) = pointed();
    chain.activate(&hub, SCALAR);
    chain.mine(&hub, 1);
    chain.sync(&hub);
    let l = standard(&files, point_terms(&hub, chain.height() + 5, 1));
    // Scanned before the lock, the activation is its secret at once.
    hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(hub.locked(&l.id()).unwrap().preimage, Some(SCALAR));
    drop(hub);

    // A ledger from before point locks: no activation of it has its point
    // read, and the first point lock admitted reads them all.
    let (files, hub, mut chain) = pointed();
    chain.activate(&hub, SCALAR);
    chain.activate(&hub, [0xff; 32]);
    chain.mine(&hub, 1);
    chain.sync(&hub);
    drop(hub);
    sql(&files.db)
        .execute("UPDATE activations SET point = NULL", [])
        .unwrap();
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    points(&hub);
    chain.sync(&hub);
    let l = standard(&files, point_terms(&hub, chain.height() + 5, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert_eq!(hub.locked(&l.id()).unwrap().preimage, Some(SCALAR));
    let unread: i64 = sql(&files.db)
        .query_row(
            "SELECT count(*) FROM activations WHERE point IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(unread, 0);
    chain.mine(&hub, 6);
    chain.sync(&hub);
    assert_eq!(refused(hub.refund(&l.id())), Refusal::Activated);
}

#[test]
fn a_point_lock_paying_the_hub_is_not_an_own_lock() {
    let (files, hub, chain) = pointed();
    let l = to_hub(&files, &hub, point_terms(&hub, chain.height() + 8, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    assert!(notices(&hub).iter().any(|n| matches!(
        n,
        Notice::Locked { amount: Some(a), own: false, .. } if *a == sats(3)
    )));
    assert_eq!(hub.locked(&l.id()).unwrap().settled, None);
    assert!(hub.own_lock_of(&lock_hash(&SCALAR)).unwrap().is_none());
}

#[test]
fn point_locks_settle_and_refund_again_after_a_restart() {
    let (files, hub, mut chain) = pointed();
    let expiry = chain.height() + 5;
    let paid = standard(&files, point_terms(&hub, expiry, 1));
    let back = standard(&files, point_terms(&hub, expiry, 1));
    let open = standard(&files, point_terms(&hub, expiry, 1));
    for l in [&paid, &back, &open] {
        hub.lock(&l.signed, &l.witness).unwrap();
    }
    let issued = hub.settle(&paid.id(), &SCALAR).unwrap();
    chain.mine(&hub, 6);
    chain.sync(&hub);
    let refunded = hub.refund(&back.id()).unwrap();
    let certificate = hub.locked(&open.id()).unwrap().certificate;
    drop(hub);

    // Reopened where no contract is known to read point locks yet: what was
    // admitted is still served.
    let hub = Hub::open(&files.seed, &files.db, policy()).unwrap();
    chain.sync(&hub);
    assert!(!features(&hub).contains(&"point-locks".to_owned()));
    assert_eq!(
        bytes(&hub.settle(&paid.id(), &SCALAR).unwrap()),
        bytes(&issued)
    );
    assert_eq!(bytes(&hub.refund(&back.id()).unwrap()), bytes(&refunded));
    assert_eq!(
        hub.lock(&open.signed, &open.witness).unwrap().to_bytes(),
        certificate.to_bytes()
    );
    assert_eq!(hub.locked(&paid.id()).unwrap().preimage, Some(SCALAR));
    assert_eq!(
        hub.locked(&back.id()).unwrap().settled,
        Some(Settled::Refund)
    );
    assert_eq!(refused(hub.refund(&paid.id())), Refusal::Settled);
    // A scalar revealed after the restart is read for the lock still open.
    chain.activate(&hub, SCALAR);
    assert_eq!(hub.locked(&open.id()).unwrap().preimage, Some(SCALAR));
}

#[test]
fn the_hub_cites_the_scalar_of_a_point_lock_against_the_refund_of_a_claim() {
    use licash::claim::Source;
    let (files, hub, mut chain) = pointed();
    let keyset = issuer(&files).keyset().clone();
    let expiry = chain.height() + 5;
    let l = standard(&files, point_terms(&hub, expiry, 1));
    let other = standard(&files, point_terms(&hub, expiry, 1));
    hub.lock(&l.signed, &l.witness).unwrap();
    hub.lock(&other.signed, &other.witness).unwrap();
    let source = |l: &Locking| Source::Admitted(hub_certificate(&hub, l));
    let claim = |l: &Locking, branch: Branch, scalar: [u8; 32]| -> UnsignedClaim {
        let derivations = match branch {
            Branch::Pay => &l.pay,
            Branch::Refund => &l.refund,
        };
        let items: Vec<_> = derivations
            .iter()
            .enumerate()
            .map(|(i, d)| Item::Pending {
                message: d.message().clone(),
                amount: d.amount(),
                blinding: d.blinding(),
                source: l.id(),
                branch,
                index: i as u32,
                preimage: (branch == Branch::Pay).then_some(scalar),
            })
            .collect();
        let mut authorizations: Vec<_> = items.iter().map(|i| i.message().clone()).collect();
        authorizations.sort();
        UnsignedClaim::new(
            Context {
                base: [3; 32],
                deposit: [8; 36],
                cap: 1_000,
            },
            &keyset,
            1,
            Parts {
                items,
                sources: vec![source(l)],
                activations: vec![],
                authorizations,
            },
            128,
        )
        .unwrap()
    };
    let cited = |claim: &UnsignedClaim| -> Vec<Evidence> {
        hub.found(claim)
            .unwrap()
            .evidence
            .into_iter()
            .filter(|e| matches!(e, Evidence::PayPreimage { .. } | Evidence::Expired { .. }))
            .collect()
    };
    let scalar = |e: &Evidence| match e {
        Evidence::PayPreimage { source, preimage } => Some((*source, *preimage)),
        _ => None,
    };

    // Unsettled and not yet refundable: nothing of its scalar is known, and
    // its expiry is what the statement checks.
    let found = cited(&claim(&l, Branch::Pay, SCALAR));
    assert!(matches!(&found[..], [Evidence::Expired { source }] if *source == l.id()));

    // Paid by the scalar the hub was shown: cited against its Refund.
    hub.settle(&l.id(), &SCALAR).unwrap();
    let found = cited(&claim(&l, Branch::Refund, SCALAR));
    assert_eq!(
        found.iter().filter_map(scalar).collect::<Vec<_>>(),
        [(l.id(), SCALAR)]
    );

    // Activated on Bitcoin and unsettled, the scalar the activation showed.
    chain.activate(&hub, SCALAR);
    let found = cited(&claim(&other, Branch::Refund, SCALAR));
    assert_eq!(
        found.iter().filter_map(scalar).collect::<Vec<_>>(),
        [(other.id(), SCALAR)]
    );

    // Refunded: its expiry voids the Pay a claim names, whatever was seen.
    let refunded = standard(
        &files,
        point_terms_of(&hub, &[12; 32], chain.height() + 5, 1),
    );
    hub.lock(&refunded.signed, &refunded.witness).unwrap();
    chain.mine(&hub, 7);
    chain.sync(&hub);
    hub.refund(&refunded.id()).unwrap();
    let found = cited(&claim(&refunded, Branch::Pay, [12; 32]));
    assert!(matches!(&found[..], [Evidence::Expired { source }] if *source == refunded.id()));
}

fn hub_certificate(hub: &Hub, l: &Locking) -> licash::source::Certificate {
    hub.locked(&l.id()).unwrap().certificate
}
