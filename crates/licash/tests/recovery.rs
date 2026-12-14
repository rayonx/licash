//! Recovery without Bitcoin Core: the publication of the most items, its filing, and
//! what the Hub's statement decides it is owed.

use bitcoin::{
    absolute,
    block::{Header, Version},
    consensus::{deserialize, serialize},
    hashes::{sha256, sha256d, Hash},
    pow::CompactTarget,
    transaction, Amount, Block, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
};
use k256::Scalar;
use licash::Msat;
mod common;
use licash::{
    authorization::{Authorization, PreparedGrant, SignedProposal},
    base::{Base, ChainTerms, Close, Fees, GraphTerms, Limits, Parts, Party, Recipe},
    chain::{self, Activation, ActivationRef, Chain, Checkpoint, Conflict, Inclusion, TxReference},
    claim::{
        self, ActivationRecord, Branch, Item, OwnTerms, Source, TxFact, TxRecord, UnsignedClaim,
    },
    crypto::{self, Point},
    hold,
    note::{Derivation, HoldRoot, IssuerKeys, Keyset, Note},
    recovery::{
        self, disclosures, evidence_from_bytes, evidence_to_bytes, ActivationWitness, Evidence,
        Filing, Format, Owed, Publication, SourceWitness, TxProof, TxWitness, Witness,
    },
    request::Request,
    source::Certificate,
    spend::{
        ChainProfile, FundedOutput, Output, PointTerms, Proposal, ProposalId, TimedLock,
        TimedTerms, TxTerms,
    },
};

const SEED: [u8; 32] = [7; 32];
const SPEND: u64 = 17;
const LIMIT: usize = 128;
/// What a base funds at most: 4 for each of the most items a claim names.
const CAP: u32 = 4 * licash::claim::MAX_ITEMS as u32;
fn point(value: u64) -> Point {
    Point::from_projective(&crypto::generator_mul(&Scalar::from(value)))
}
fn hold() -> HoldRoot {
    HoldRoot::from_seed(&SEED).unwrap()
}
fn party(value: u64) -> Party {
    let mut script = vec![0x51, 0x20];
    script.extend(point(value + 3).x_only());
    Party {
        funding: point(value).x_only(),
        payment: point(value + 1).x_only(),
        delayed: point(value + 2).x_only(),
        payout_script: script,
    }
}
fn base(keyset: Keyset) -> Base {
    base_at(keyset, 7)
}
fn base_at(keyset: Keyset, id: u32) -> Base {
    let mut deposit = [31; 36];
    deposit[32..].copy_from_slice(&7u32.to_le_bytes());
    let slim = recovery::reserve_free(id);
    Base::new(Parts {
        nonce: [53; 32],
        holder_wots: [5; 32],
        funded: [1; 32],
        claim_key: point(19).x_only(),
        keyset,
        deposit,
        cap: CAP,
        parties: [party(23), party(29)],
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
            max_authorizations: LIMIT as u32,
            max_source_inputs: 128,
        },
        fees: Fees {
            max_rate_sat_per_kvb: 10_000,
            opening_fee_quote: 3_000,
        },
        close: match slim {
            true => Close {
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

/// Wallet-side derivation: a holder output at (shared, index).
fn derive(root: u64, hold: &HoldRoot, sats: u64, shared: u8, index: u32) -> Derivation {
    Derivation::derive(
        Msat::sats(sats),
        point(root),
        hold.public(),
        &[shared; 32],
        index,
    )
    .unwrap()
}
fn owner(root: u64, shared: u8, index: u32) -> Scalar {
    Scalar::from(root)
        + licash::note::derive_output(&point(root), &[shared; 32], index)
            .unwrap()
            .tweak
            .to_scalar()
            .unwrap()
}
fn mint(keys: &IssuerKeys, _keyset: &Keyset, d: &Derivation) -> Note {
    common::mint(keys, d)
}

/// The one hub every test is of: outputs are commitments under its keyset.
fn issuer() -> IssuerKeys {
    static KEYS: std::sync::OnceLock<IssuerKeys> = std::sync::OnceLock::new();
    KEYS.get_or_init(IssuerKeys::random).clone()
}
fn outd(d: &Derivation) -> Output {
    Output::from_derivation(issuer().keyset(), d).unwrap()
}
/// The funded output of `d`, whose amount it names in the clear.
fn funded_out(d: &Derivation) -> FundedOutput {
    FundedOutput::from_opening(issuer().keyset(), d.opening()).unwrap()
}
fn settled_item(d: &Derivation) -> Item {
    Item::Settled {
        message: d.message().clone(),
        amount: d.amount(),
        blinding: d.blinding(),
    }
}
fn proposal(
    keyset: &Keyset,
    notes: &[Note],
    eph: Point,
    outputs: Vec<Output>,
    lock: Option<TimedLock>,
) -> Result<Proposal, licash::Error> {
    Proposal::new(
        keyset,
        notes.iter().map(|n| n.message().clone()).collect(),
        eph,
        outputs,
        Msat::ZERO,
        lock,
    )
}
fn sign_with(
    keyset: &Keyset,
    proposal: Proposal,
    _notes: &[Note],
    authorization: Authorization,
    owners: &[Scalar],
) -> Result<SignedProposal, licash::Error> {
    SignedProposal::sign(keyset, proposal, authorization, owners)
}
fn attest(
    keys: &IssuerKeys,
    signed: &SignedProposal,
    _notes: &[Note],
) -> Result<Certificate, licash::Error> {
    Certificate::attest(keys, signed)
}
fn timed_lock(terms: TimedTerms, refund: Vec<Output>) -> Result<TimedLock, licash::Error> {
    TimedLock::new(terms, refund, Msat::ZERO)
}

struct Opened {
    issuer: IssuerKeys,
    base: Base,
}

fn open() -> Opened {
    open_with(3)
}

fn open_with(_max_pow: u32) -> Opened {
    let issuer = issuer();
    let base = base(issuer.keyset().clone());
    Opened { issuer, base }
}

/// The statement's chain with no block after Base's checkpoint.
fn checkpoint_chain() -> Chain {
    let cp = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    Chain::verify(cp.clone(), &cp.commitment(), vec![], 100).unwrap()
}

/// What the Hub's statement decides of `p` filed with `witness` under
/// `request`, against `evidence`, on `chain` (or the checkpoint's alone).
fn decide(
    o: &Opened,
    request: &Request,
    p: &Publication,
    witness: &Witness,
    evidence: &[Evidence],
    chain: Option<&Chain>,
) -> Result<Owed, licash::Error> {
    let filing = Filing::new(p.clone(), witness.clone()).unwrap();
    let chain = chain.cloned().unwrap_or_else(checkpoint_chain);
    recovery::owed(
        &o.base,
        request,
        &filing.to_bytes(Format::of(&o.base)),
        evidence,
        &chain,
    )
}

fn claim(
    o: &Opened,
    items: Vec<Item>,
    sources: Vec<Source>,
    activations: Vec<ActivationRecord>,
    authorizations: &[Derivation],
    amount: u32,
) -> UnsignedClaim {
    let mut authorizations: Vec<_> = authorizations.iter().map(|d| d.message().clone()).collect();
    authorizations.sort();
    let p = o.base.parts();
    UnsignedClaim::new(
        claim::Context {
            base: o.base.digest(),
            deposit: p.deposit,
            cap: p.cap,
        },
        &p.keyset,
        amount,
        claim::Parts {
            items,
            sources,
            activations,
            authorizations,
        },
        LIMIT,
    )
    .unwrap()
}

fn hold_keys(ds: &[Derivation]) -> Vec<(licash::note::Message, crypto::ScalarBytes)> {
    ds.iter()
        .map(|d| (d.message().clone(), d.hold_key(&hold()).unwrap()))
        .collect()
}

fn spend(o: &Opened, notes: &[Note], owners: &[Scalar], to: Vec<Output>) -> SignedProposal {
    let keyset = &o.base.parts().keyset;
    let proposal = proposal(keyset, notes, point(43), to, None).unwrap();
    sign_with(keyset, proposal, notes, Authorization::Plain, owners).unwrap()
}

fn bob(sats: u64, index: u32) -> Output {
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    outd(&derive(41, &bob, sats, 29, index))
}

#[test]
fn publication_codec_is_strict() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let ds: Vec<_> = (0..3).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let items = ds.iter().map(settled_item).collect();
    let publication = Publication::sign(
        claim(&o, items, vec![], vec![], &ds, 12),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let bytes = publication.to_bytes(Format::Legacy);
    assert!(Publication::from_bytes(Format::Legacy, &keyset, LIMIT, &bytes).is_ok());
    for n in 0..bytes.len() {
        assert!(Publication::from_bytes(Format::Legacy, &keyset, LIMIT, &bytes[..n]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Publication::from_bytes(Format::Legacy, &keyset, LIMIT, &trailing).is_err());
    let mut forged = bytes.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1; // a Q signature byte
    assert!(Publication::from_bytes(Format::Legacy, &keyset, LIMIT, &forged).is_err());
    assert!(Publication::from_bytes(Format::Legacy, &keyset, 2, &bytes).is_err());
}

const Z: [u8; 32] = [83; 32];

fn terms() -> TimedTerms {
    let cp = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    TimedTerms::new(
        cp.profile(),
        cp.commitment(),
        4,
        3,
        sha256::Hash::hash(&Z).to_byte_array(),
    )
    .unwrap()
}

fn pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    sha256d::Hash::hash(&[a.as_slice(), b.as_slice()].concat()).to_byte_array()
}
fn merkle(mut hashes: Vec<[u8; 32]>) -> [u8; 32] {
    while hashes.len() > 1 {
        if hashes.len() % 2 == 1 {
            hashes.push(*hashes.last().unwrap());
        }
        hashes = hashes.chunks(2).map(|p| pair(&p[0], &p[1])).collect();
    }
    hashes[0]
}

/// Activation witnesses of locks that name Base's own checkpoint, the
/// genesis block: their inclusions, anchored to it.
fn base_activations(inclusions: Vec<Inclusion>) -> Vec<ActivationWitness> {
    let genesis = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    inclusions
        .into_iter()
        .map(|inclusion| ActivationWitness {
            inclusion,
            anchor: Some(genesis.clone()),
        })
        .collect()
}

/// Seven regtest-difficulty blocks; block 1 carries the Pay activation.
fn activated_chain() -> (Chain, Activation) {
    activated_chain_at(1)
}

/// Seven regtest-difficulty blocks; block `at` carries the Pay activation.
fn activated_chain_at(at: u32) -> (Chain, Activation) {
    let cp = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    let mut previous: Header = deserialize(cp.header()).unwrap();
    let (mut headers, mut activation) = (vec![], None);
    for height in 1..=7u32 {
        let reserved = [7; 32];
        let mut txdata = vec![Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![1, height as u8, 0]),
                witness: bitcoin::Witness::from_slice(&[reserved]),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        }];
        if height == at {
            txdata.push(Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([17; 32]),
                        vout: 1,
                    },
                    witness: bitcoin::Witness::from_slice(&[vec![1; 3], vec![0x51]]),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::from_bytes(chain::activation_script(&Z)),
                }],
            });
        }
        let mut wtxids: Vec<_> = txdata
            .iter()
            .map(|tx| tx.compute_wtxid().to_byte_array())
            .collect();
        wtxids[0] = [0; 32];
        let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        script.extend(pair(&merkle(wtxids), &reserved));
        txdata[0].output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(script),
        });
        let mut block = Block {
            header: Header {
                version: Version::from_consensus(4),
                prev_blockhash: previous.block_hash(),
                merkle_root: previous.merkle_root,
                time: previous.time + 600,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        if height == at {
            let raw = serialize(&block);
            activation = Some(Activation {
                reference: ActivationRef {
                    height: at,
                    block_hash: block.block_hash().to_byte_array(),
                    txid: block.txdata[1].compute_txid().to_byte_array(),
                    output: 0,
                },
                inclusion: Inclusion::capture(&raw, 1, raw.len()).unwrap(),
            });
        }
        headers.push(serialize(&block.header).try_into().unwrap());
        previous = block.header;
    }
    (
        Chain::verify(cp.clone(), &cp.commitment(), headers, 100).unwrap(),
        activation.unwrap(),
    )
}

#[test]
fn pending_sources_follow_activation_refund_and_preimage_rules() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (chain, activation) = activated_chain();
    // Bob pays the holder 4 sats under an issuer-certified timed lock.
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold, 4, 61, 0);
    let lock = timed_lock(terms(), vec![bob(4, 1)]).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(lock),
    )
    .unwrap();
    let bob_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &bob_signed, std::slice::from_ref(&bob_note)).unwrap();
    let bob_id = bob_signed.proposal().id();
    // The holder locked one of her own notes to Carol and claims its refund.
    let own = derive(SPEND, &hold, 4, 23, 40);
    let own_note = mint(&o.issuer, &keyset, &own);
    let refund = derive(SPEND, &hold, 4, 67, 0);
    let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
    let lock = timed_lock(terms(), vec![outd(&refund)]).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&own_note),
        point(47),
        vec![outd(&carol)],
        Some(lock),
    )
    .unwrap();
    let own_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&own_note),
        Authorization::Plain,
        &[owner(SPEND, 23, 40)],
    )
    .unwrap();
    let own_id = own_signed.proposal().id();
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let settled_note = mint(&o.issuer, &keyset, &settled);

    let items = vec![
        settled_item(&settled),
        Item::Pending {
            message: pay.message().clone(),
            source: bob_id,
            branch: Branch::Pay,
            index: 0,
            amount: pay.amount(),
            blinding: pay.blinding(),
            preimage: Some(Z),
        },
        Item::Pending {
            message: refund.message().clone(),
            source: own_id,
            branch: Branch::Refund,
            index: 0,
            amount: refund.amount(),
            blinding: refund.blinding(),
            preimage: None,
        },
    ];
    let sources = vec![
        Source::Admitted(cert),
        Source::OwnInputs {
            id: own_id,
            inputs: vec![own_note.message().clone()],
            terms: terms().into(),
        },
    ];
    let signers = [settled.clone(), pay.clone(), refund.clone(), own];
    let publish = |activations| {
        let unsigned = claim(
            &o,
            items.clone(),
            sources.clone(),
            activations,
            &signers,
            12,
        );
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let p =
            Publication::from_bytes(Format::Legacy, &keyset, LIMIT, &p.to_bytes(Format::Legacy))
                .unwrap();
        let request = Request {
            amount: 12,
            claim_digest: *p.claim().digest(),
        };
        (p, request)
    };
    // The public witness: the settled note, each source's body (in P's
    // source-id order), and the given activations' inclusions.
    let witness = |activations: Vec<Inclusion>| {
        let mut sources = vec![
            (
                bob_id,
                SourceWitness::Certified {
                    proposal: bob_signed.proposal().clone(),
                    signatures: bob_signed.signatures().to_vec(),
                },
            ),
            (
                own_id,
                SourceWitness::Signed {
                    signed: own_signed.clone(),
                    notes: vec![own_note.clone()],
                },
            ),
        ];
        sources.sort_by_key(|(id, _)| *id);
        let sources = sources.into_iter().map(|(_, w)| w).collect();
        Witness {
            notes: vec![settled_note.clone()],
            sources,
            activations: base_activations(activations),
            funded: vec![],
        }
    };
    let bob_elsewhere = spend(
        &o,
        std::slice::from_ref(&bob_note),
        &[owner(41, 29, 0)],
        vec![bob(4, 2)],
    );
    let shared = Evidence::Spend {
        signed: bob_elsewhere,
        unlock: None,
    };
    let counter = |p: &Publication, r: &Request, w: &Witness, e: Evidence| {
        decide(&o, r, p, w, &[e], Some(&chain))
    };

    // Activated certified Pay: expiry and input sharing cannot void it.
    let record = ActivationRecord {
        source: bob_id,
        reference: activation.reference,
    };
    let (p, request) = publish(vec![record]);
    let activated = witness(vec![activation.inclusion.clone()]);
    let uncontested = decide(&o, &request, &p, &activated, &[], Some(&chain)).unwrap();
    assert_eq!((uncontested.owed, uncontested.ineligible), (12, None));
    let expired = || Evidence::Expired { source: bob_id };
    assert!(counter(&p, &request, &activated, expired()).is_err());
    assert!(counter(&p, &request, &activated, shared.clone()).is_err());
    // The Pay preimage voids the holder's own refund; the rest stays owed.
    let preimage = |preimage| Evidence::PayPreimage {
        source: own_id,
        preimage,
    };
    let c = counter(&p, &request, &activated, preimage(Z)).unwrap();
    assert_eq!((c.mask, c.owed), (0b100, 8));
    // Voiding the refund discloses the preimage, which is what the payee of
    // the lock needs to collect.
    let posted = disclosures(&[preimage(Z)]).unwrap();
    assert_eq!((posted.values[0], &c.disclosures), (Z, &posted));
    assert!(counter(&p, &request, &activated, preimage([0; 32])).is_err());

    // Without an advertised activation, input sharing voids the Pay, and
    // expiry is no evidence: the statement can't see one, and a Pay with no
    // activation is owed nothing as it stands.
    let (p, request) = publish(vec![]);
    let plain = witness(vec![]);
    assert!(counter(&p, &request, &plain, expired()).is_err());
    assert_eq!(counter(&p, &request, &plain, shared).unwrap().mask, 0b010);

    // An advertised activation must come with its inclusion.
    let (p, _) = publish(vec![record]);
    assert!(Filing::new(p, witness(vec![])).is_err());
}

/// A lock's Pay is owed only with an activation, anchored to the
/// checkpoint the lock names: any block of the chain the statement reads,
/// after Base's. Expiry is no evidence: without an activation the Pay is
/// owed nothing, whether or not the lock expired.
#[test]
fn a_locks_pay_is_owed_only_on_an_activation_anchored_to_its_checkpoint() {
    let issuer = issuer();
    let o = Opened {
        base: base(issuer.keyset().clone()),
        issuer,
    };
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (chain, activation) = activated_chain_at(3);
    // The lock names block 1, after Base's checkpoint (the genesis block).
    let anchor = |height: u32| {
        let times = (0..=height)
            .map(|h| u32::from_le_bytes(chain.header(h).unwrap()[68..72].try_into().unwrap()))
            .collect();
        Checkpoint::new(
            ChainProfile::Core30DefaultRegtest,
            height,
            *chain.header(height).unwrap(),
            times,
            None,
        )
        .unwrap()
    };
    let lock_cp = anchor(1);
    let terms = TimedTerms::new(
        lock_cp.profile(),
        lock_cp.commitment(),
        5,
        3,
        sha256::Hash::hash(&Z).to_byte_array(),
    )
    .unwrap();
    // Bob pays the holder 4 sats under an issuer-certified timed lock.
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold, 4, 61, 0);
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(timed_lock(terms, vec![bob(4, 1)]).unwrap()),
    )
    .unwrap();
    let bob_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &bob_signed, std::slice::from_ref(&bob_note)).unwrap();
    let bob_id = bob_signed.proposal().id();
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let settled_note = mint(&o.issuer, &keyset, &settled);
    let items = vec![
        settled_item(&settled),
        Item::Pending {
            message: pay.message().clone(),
            source: bob_id,
            branch: Branch::Pay,
            index: 0,
            amount: pay.amount(),
            blinding: pay.blinding(),
            preimage: Some(Z),
        },
    ];
    let signers = [settled.clone(), pay.clone()];
    let publish = |activations| {
        let unsigned = claim(
            &o,
            items.clone(),
            vec![Source::Admitted(cert.clone())],
            activations,
            &signers,
            8,
        );
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let request = Request {
            amount: 8,
            claim_digest: *p.claim().digest(),
        };
        (p, request)
    };
    let witness = |activations| Witness {
        notes: vec![settled_note.clone()],
        sources: vec![SourceWitness::Certified {
            proposal: bob_signed.proposal().clone(),
            signatures: bob_signed.signatures().to_vec(),
        }],
        activations,
        funded: vec![],
    };
    let anchored = |anchor| {
        vec![ActivationWitness {
            inclusion: activation.inclusion.clone(),
            anchor,
        }]
    };
    let record = ActivationRecord {
        source: bob_id,
        reference: activation.reference,
    };

    // Activated and anchored: owed in full, and expiry is no evidence.
    let (p, request) = publish(vec![record]);
    let full = witness(anchored(Some(lock_cp.clone())));
    let c = decide(&o, &request, &p, &full, &[], Some(&chain)).unwrap();
    assert_eq!((c.owed, c.ineligible), (8, None));
    let expired = Evidence::Expired { source: bob_id };
    let error = decide(&o, &request, &p, &full, &[expired], Some(&chain)).unwrap_err();
    assert!(error.to_string().contains("voids nothing"), "{error}");
    // The anchored filing has its own magic, and decodes as it was.
    let bytes = Filing::new(p.clone(), full.clone())
        .unwrap()
        .to_bytes(Format::Legacy);
    assert!(bytes.starts_with(b"LICASH-F\x02"));
    let decoded = Filing::from_bytes(Format::Legacy, &keyset, LIMIT, &bytes).unwrap();
    assert_eq!(decoded.to_bytes(Format::Legacy), bytes);
    for n in [bytes.len() - 1, bytes.len() - 40] {
        assert!(Filing::from_bytes(Format::Legacy, &keyset, LIMIT, &bytes[..n]).is_err());
    }
    // Unanchored, or anchored to another block than the
    // lock names, the activation makes the claim ineligible.
    let ineligible = |w: &Witness| {
        decide(&o, &request, &p, w, &[], Some(&chain))
            .unwrap()
            .ineligible
    };
    assert!(ineligible(&witness(anchored(None)))
        .unwrap()
        .contains("without its lock checkpoint"));
    assert!(ineligible(&witness(anchored(Some(anchor(2))))).is_some());
    // On a chain that doesn't bury the activation at the lock's depth, too.
    let short = Chain::verify(
        chain.checkpoint().clone(),
        &chain.checkpoint().commitment(),
        (1..=4).map(|h| *chain.header(h).unwrap()).collect(),
        100,
    )
    .unwrap();
    assert!(decide(&o, &request, &p, &full, &[], Some(&short))
        .unwrap()
        .ineligible
        .is_some());

    // Without an activation the Pay is owed nothing; the rest is owed, and
    // the lock's checkpoint not being Base's makes nothing ineligible.
    let (p, request) = publish(vec![]);
    let c = decide(&o, &request, &p, &witness(vec![]), &[], Some(&chain)).unwrap();
    assert_eq!((c.owed, c.ineligible), (4, None));
}

/// A chain that shows only some of its blocks judges a claim as the whole
/// chain does when it shows those the judgment reads, and records the ones it
/// was not shown, so that a block left out is never taken for a claim owed
/// nothing: a lock's activation, in the block that holds it and the block its
/// lock's checkpoint is.
#[test]
fn a_sparse_chain_judges_an_anchored_activation_as_the_dense_one_and_records_what_it_lacks() {
    let issuer = issuer();
    let o = Opened {
        base: base(issuer.keyset().clone()),
        issuer,
    };
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (dense, activation) = activated_chain_at(3);
    let header = |h: u32| *dense.header(h).unwrap();
    let times = (0..=1)
        .map(|h| u32::from_le_bytes(header(h)[68..72].try_into().unwrap()))
        .collect();
    let lock_cp = Checkpoint::new(
        ChainProfile::Core30DefaultRegtest,
        1,
        header(1),
        times,
        None,
    )
    .unwrap();
    let terms = TimedTerms::new(
        lock_cp.profile(),
        lock_cp.commitment(),
        5,
        3,
        sha256::Hash::hash(&Z).to_byte_array(),
    )
    .unwrap();
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold, 4, 61, 0);
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(timed_lock(terms, vec![bob(4, 1)]).unwrap()),
    )
    .unwrap();
    let bob_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &bob_signed, std::slice::from_ref(&bob_note)).unwrap();
    let bob_id = bob_signed.proposal().id();
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let settled_note = mint(&o.issuer, &keyset, &settled);
    let items = vec![
        settled_item(&settled),
        Item::Pending {
            message: pay.message().clone(),
            source: bob_id,
            branch: Branch::Pay,
            index: 0,
            amount: pay.amount(),
            blinding: pay.blinding(),
            preimage: Some(Z),
        },
    ];
    let signers = [settled.clone(), pay.clone()];
    let record = ActivationRecord {
        source: bob_id,
        reference: activation.reference,
    };
    let unsigned = claim(
        &o,
        items,
        vec![Source::Admitted(cert)],
        vec![record],
        &signers,
        8,
    );
    let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
    let request = Request {
        amount: 8,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: vec![settled_note],
        sources: vec![SourceWitness::Certified {
            proposal: bob_signed.proposal().clone(),
            signatures: bob_signed.signatures().to_vec(),
        }],
        activations: vec![ActivationWitness {
            inclusion: activation.inclusion.clone(),
            anchor: Some(lock_cp),
        }],
        funded: vec![],
    };
    let sparse = |tip: u32, shown: &[u32]| {
        let shown = shown.iter().map(|h| (*h, header(*h))).collect();
        Chain::sparse(dense.checkpoint().clone(), tip, shown).unwrap()
    };
    let judged = |chain: &Chain| decide(&o, &request, &p, &witness, &[], Some(chain)).unwrap();

    // The dense chain: owed in full.
    let want = judged(&dense);
    assert_eq!((want.owed, want.ineligible.as_deref()), (8, None));
    // Shown the activation's block and the lock's checkpoint: as dense, and
    // nothing asked for that was not shown, wherever its tip is that dense's is.
    let shown = sparse(7, &[1, 3]);
    assert_eq!(judged(&shown), want);
    assert!(shown.unshown().is_empty());
    // Blocks shown that the judgment does not read change nothing.
    let more = sparse(7, &[1, 2, 3, 6]);
    assert_eq!(judged(&more), want);
    assert!(more.unshown().is_empty());
    // The activation's block left out: owed what the judgment makes of a claim
    // with an activation that is not there, which is 0, but the height asked
    // for is recorded: it is the hub that omitted it, not the holder.
    let no_block = sparse(7, &[1]);
    let judged_without = judged(&no_block);
    assert_eq!(judged_without.owed, 0);
    assert!(judged_without.ineligible.is_some());
    assert_eq!(no_block.unshown(), vec![3]);
    // The lock's checkpoint left out, as well.
    let no_anchor = sparse(7, &[3]);
    assert_eq!(judged(&no_anchor).owed, 0);
    assert_eq!(no_anchor.unshown(), vec![1]);
    // Neither: the judgment stops at the first it lacks, so the second is
    // asked for once the first is shown (a hub opens until none is asked for).
    let neither = sparse(7, &[]);
    assert_eq!(judged(&neither).owed, 0);
    assert_eq!(neither.unshown(), vec![1]);
    // The holder's own error is not the hub's omission: a chain that does not
    // bury the activation at the lock's depth, or that ends before its block,
    // is as ineligible on a sparse chain as on a dense one, and nothing was
    // left out of it.
    for tip in [4, 2] {
        let short = sparse(tip, &[1, 3.min(tip)]);
        let short = judged(&short);
        assert!(short.ineligible.is_some(), "tip {tip}");
        let again = sparse(tip, &[1, 3.min(tip)]);
        judged(&again);
        assert!(
            again.unshown().is_empty(),
            "tip {tip}: {:?}",
            again.unshown()
        );
    }
}

/// A lock's Refund is owed only once the chain judged reaches its
/// expiry at depth: before, she could take it and her payee activate the
/// lock later, both owed. Then, as ever, its preimage voids it.
#[test]
fn a_locks_refund_is_owed_only_once_it_expired_at_depth() {
    let issuer = issuer();
    let o = Opened {
        base: base(issuer.keyset().clone()),
        issuer,
    };
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    // Seven blocks: the lock expires at 4, 3 deep at 7.
    let (chain, _) = activated_chain_at(1);
    assert_eq!(chain.tip_height(), 7);
    let to = |top: u32| {
        Chain::verify(
            chain.checkpoint().clone(),
            &chain.checkpoint().commitment(),
            (1..=top).map(|h| *chain.header(h).unwrap()).collect(),
            100,
        )
        .unwrap()
    };
    // The holder locked one of her own notes to Carol and claims its refund.
    let own = derive(SPEND, &hold, 4, 23, 40);
    let own_note = mint(&o.issuer, &keyset, &own);
    let refund = derive(SPEND, &hold, 4, 67, 0);
    let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
    let lock = timed_lock(terms(), vec![outd(&refund)]).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&own_note),
        point(47),
        vec![outd(&carol)],
        Some(lock),
    )
    .unwrap();
    let own_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&own_note),
        Authorization::Plain,
        &[owner(SPEND, 23, 40)],
    )
    .unwrap();
    let own_id = own_signed.proposal().id();
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let settled_note = mint(&o.issuer, &keyset, &settled);
    let items = vec![
        settled_item(&settled),
        Item::Pending {
            message: refund.message().clone(),
            source: own_id,
            branch: Branch::Refund,
            index: 0,
            amount: refund.amount(),
            blinding: refund.blinding(),
            preimage: None,
        },
    ];
    let sources = vec![Source::OwnInputs {
        id: own_id,
        inputs: vec![own_note.message().clone()],
        terms: terms().into(),
    }];
    let signers = [settled.clone(), refund.clone(), own];
    let unsigned = claim(&o, items, sources, vec![], &signers, 8);
    let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
    let request = Request {
        amount: 8,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: vec![settled_note],
        sources: vec![SourceWitness::Signed {
            signed: own_signed,
            notes: vec![own_note.clone()],
        }],
        activations: vec![],
        funded: vec![],
    };
    let owed = |top: u32, evidence: &[Evidence]| {
        decide(&o, &request, &p, &witness, evidence, Some(&to(top))).unwrap()
    };
    // Expired at depth: owed in full.
    assert_eq!((owed(7, &[]).owed, owed(7, &[]).ineligible), (8, None));
    // Short of it, expired or not: the refund is owed nothing, the rest is.
    for top in [3, 4, 6] {
        let c = owed(top, &[]);
        assert_eq!((c.owed, c.ineligible), (4, None), "at {top}");
    }
    // Its preimage voids it, as under v3.
    let preimage = Evidence::PayPreimage {
        source: own_id,
        preimage: Z,
    };
    let c = owed(7, &[preimage]);
    assert_eq!((c.mask, c.owed), (0b10, 4));
    // A lock of hers the hub never admitted, its inputs spent in another
    // the hub holds (one it admitted, say): expired at depth or not, that
    // spend voids its refund.
    let admitted = spend(
        &o,
        std::slice::from_ref(&own_note),
        &[owner(SPEND, 23, 40)],
        vec![outd(&carol)],
    );
    let shared = Evidence::Spend {
        signed: admitted,
        unlock: None,
    };
    let c = owed(7, &[shared]);
    assert_eq!((c.mask, c.owed), (0b10, 4));
}

/// The paper's example at half scale. Alice pays Bob 50 from a 128 note with
/// 78 change, under a grant. The Hub records the spend and withholds the
/// unlock. Alice claims her input with the change as fallbacks.
struct Withheld {
    o: Opened,
    note: Note,
    signed: SignedProposal,
    unlock: [u8; 32],
    paid: Vec<Derivation>,
    change: Vec<Derivation>,
    request: Request,
    publication: Publication,
    witness: Witness,
}

fn withheld() -> Withheld {
    let o = open_with(7);
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let n = derive(SPEND, &hold, 128, 23, 0);
    let note = mint(&o.issuer, &keyset, &n);
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let paid: Vec<_> = [32, 16, 2]
        .iter()
        .enumerate()
        .map(|(i, d)| derive(41, &bob_hold, *d, 29, i as u32))
        .collect();
    let change: Vec<_> = [64, 8, 4, 2]
        .iter()
        .enumerate()
        .map(|(i, d)| derive(SPEND, &hold, *d, 71, i as u32))
        .collect();
    let outputs = paid.iter().chain(&change).map(outd).collect();
    let notes = std::slice::from_ref(&note);
    let proposal = proposal(&keyset, notes, point(43), outputs, None).unwrap();
    let prepared = PreparedGrant::new(&o.issuer, &proposal).unwrap();
    let signed = sign_with(
        &keyset,
        proposal,
        notes,
        Authorization::Granted(Box::new(prepared.offer())),
        &[owner(SPEND, 23, 0)],
    )
    .unwrap();
    let unlock = prepared.release(&keyset, &signed).unwrap();
    let id = signed.proposal().id();
    let mut items = vec![settled_item(&n)];
    items.extend(change.iter().enumerate().map(|(i, d)| Item::Pending {
        message: d.message().clone(),
        source: id,
        branch: Branch::Pay,
        index: (paid.len() + i) as u32,
        amount: d.amount(),
        blinding: d.blinding(),
        preimage: None,
    }));
    let source = Source::Plain {
        id,
        inputs: vec![n.message().clone()],
    };
    let held: Vec<_> = std::iter::once(n.clone()).chain(change.clone()).collect();
    let unsigned = claim(&o, items, vec![source], vec![], &held, 128);
    let publication = Publication::sign(unsigned, &hold_keys(&held), LIMIT).unwrap();
    let request = Request {
        amount: 128,
        claim_digest: *publication.claim().digest(),
    };
    let witness = Witness {
        notes: vec![note.clone()],
        sources: vec![SourceWitness::Signed {
            signed: signed.clone(),
            notes: vec![],
        }],
        activations: vec![],
        funded: vec![],
    };
    Withheld {
        o,
        note,
        signed,
        unlock,
        paid,
        change,
        request,
        publication,
        witness,
    }
}

/// She spends each of the most notes a claim holds in a granted spend of its
/// own and claims every one: the Hub's evidence is one granted spend for each
/// item, each with an unlock its response must disclose. The disclosure has a
/// slot for each, so the Hub can void every item and answer.
#[test]
fn every_item_of_the_most_a_claim_holds_is_voided_by_a_granted_spend_of_its_own() {
    let o = open_with(7);
    let keyset = o.base.parts().keyset.clone();
    let most = licash::claim::MAX_ITEMS as u32;
    let ds: Vec<_> = (0..most)
        .map(|i| derive(SPEND, &hold(), 4, 23, i))
        .collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let evidence: Vec<_> = (0..most)
        .map(|i| {
            let paid = outd(&derive(41, &bob_hold, 4, 29, i));
            let note = std::slice::from_ref(&notes[i as usize]);
            let proposal = proposal(&keyset, note, point(43), vec![paid], None).unwrap();
            let prepared = PreparedGrant::new(&o.issuer, &proposal).unwrap();
            let signed = sign_with(
                &keyset,
                proposal,
                note,
                Authorization::Granted(Box::new(prepared.offer())),
                &[owner(SPEND, 23, i)],
            )
            .unwrap();
            let unlock = prepared.release(&keyset, &signed).unwrap();
            Evidence::Spend {
                signed,
                unlock: Some(unlock),
            }
        })
        .collect();
    let items = ds.iter().map(settled_item).collect();
    let amount = 4 * most;
    let publication = Publication::sign(
        claim(&o, items, vec![], vec![], &ds, amount),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount,
        claim_digest: *publication.claim().digest(),
    };
    let witness = Witness {
        notes,
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    // One slot for each of them, and the claim is owed nothing.
    let posted = disclosures(&evidence).unwrap();
    assert_eq!(posted.used, most as usize);
    let owed = decide(&o, &request, &publication, &witness, &evidence, None).unwrap();
    assert_eq!((owed.owed, owed.mask), (0, u64::MAX >> (64 - most)));
    assert_eq!(owed.disclosures, posted);
    // As many evidence as there are slots at most: none is dropped.
    assert!(evidence.len() <= licash::disclosure::SLOTS);
}

#[test]
fn a_withheld_granted_payment_is_countered_only_by_publishing_its_unlock() {
    let w = withheld();
    let (o, keyset) = (&w.o, w.o.base.parts().keyset.clone());
    let owed = |e: &[Evidence]| decide(o, &w.request, &w.publication, &w.witness, e, None);
    // Unanswered, Alice recovers her input in full.
    assert_eq!(owed(&[]).unwrap().owed, 128);

    let cite = |unlock| Evidence::Spend {
        signed: w.signed.clone(),
        unlock,
    };
    let counter = |e: Evidence| owed(&[e]);
    // The Hub cannot retire her input while keeping the unlock to itself.
    assert!(counter(cite(None)).is_err());
    assert!(counter(cite(Some([5; 32]))).is_err());
    // Nor by presenting the granted spend as a plain one: the owner signed
    // the grant commitment.
    assert!(SignedProposal::from_parts(
        &keyset,
        w.signed.proposal().clone(),
        Authorization::Plain,
        w.signed.signatures().to_vec(),
    )
    .is_err());

    // The valid evidence voids the input, values the change and names the
    // unlock the Hub's response must disclose.
    let c = counter(cite(Some(w.unlock))).unwrap();
    assert_eq!((c.mask, c.owed), (1, 78));
    let posted = disclosures(&[cite(Some(w.unlock))]).unwrap();
    assert_eq!(posted.values[0], w.unlock);
    assert!(posted.values[1..].iter().all(|slot| *slot == [0; 32]));
    assert_eq!(c.disclosures, posted);
    assert_ne!(c.disclosures, disclosures(&[cite(None)]).unwrap());

    // Bob, holding the grant, opens his 50 from the published slots alone;
    // Alice opens her change the same way.
    let Authorization::Granted(grant) = w.signed.authorization() else {
        panic!("granted fixture");
    };
    let found = grant.unlock_in(&posted.values).unwrap();
    let mut opened = Msat::ZERO;
    for (index, d) in w.paid.iter().chain(&w.change).enumerate() {
        let note = w
            .signed
            .open_granted_output(&keyset, index, d, &found)
            .unwrap();
        note.verify(&keyset).unwrap();
        opened += note.amount();
    }
    assert_eq!(opened, Msat::sats(128));
    assert!(grant.unlock_in(&[[0; 32]; 32]).is_none());
}

/// The Hub's evidence travels to its prover as bytes the guest decodes
/// strictly, verifying the notes and the signed spend again.
#[test]
fn evidence_codec_is_strict() {
    let w = withheld();
    let keyset = w.o.base.parts().keyset.clone();
    let id = w.signed.proposal().id();
    let context = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 4,
        claim_digest: [3; 32],
    };
    let record = hold::Envelope::sign(context, &hold_keys(&w.change[..1]), LIMIT)
        .unwrap()
        .records()[0]
        .clone();
    let evidence = vec![
        Evidence::Spend {
            signed: w.signed.clone(),
            unlock: Some(w.unlock),
        },
        Evidence::SecondClaim { context, record },
        Evidence::PayPreimage {
            source: id,
            preimage: [5; 32],
        },
        Evidence::Expired { source: id },
    ];
    let bytes = evidence_to_bytes(&evidence);
    let decoded = evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &bytes).unwrap();
    assert_eq!(evidence_to_bytes(&decoded), bytes);
    let c = decide(
        &w.o,
        &w.request,
        &w.publication,
        &w.witness,
        &decoded[..1],
        None,
    )
    .unwrap();
    assert_eq!((c.mask, c.owed), (1, 78));
    for n in (0..bytes.len()).step_by(7) {
        assert!(evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &bytes[..n]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &trailing).is_err());
    let other = IssuerKeys::random().keyset().clone();
    assert!(evidence_from_bytes(&other, licash::recovery::WIDE_FROM, &bytes).is_err());
    assert_eq!(
        evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &[0; 4])
            .unwrap()
            .len(),
        0
    );
}

/// A claim of the refund of an unsubmitted lock carries Q's authorization for
/// the lock's inputs, because the Hub may never have seen the lock. A note
/// claimed in one contract and the refund of a lock of it in another are then
/// two claims of the same value, and the first voids the second.
#[test]
fn second_claim_of_an_input_voids_the_outputs_of_a_lock_of_the_holders_own_notes() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let own = derive(SPEND, &hold, 4, 23, 40);
    let own_note = mint(&o.issuer, &keyset, &own);
    let refund = derive(SPEND, &hold, 4, 67, 0);
    let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
    let lock = timed_lock(terms(), vec![outd(&refund)]).unwrap();
    let notes = std::slice::from_ref(&own_note);
    let outputs = vec![outd(&carol)];
    let body = proposal(&keyset, notes, point(47), outputs, Some(lock)).unwrap();
    let owners = [owner(SPEND, 23, 40)];
    let signed = sign_with(&keyset, body, notes, Authorization::Plain, &owners).unwrap();
    let id = signed.proposal().id();
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let items = vec![
        settled_item(&settled),
        Item::Pending {
            message: refund.message().clone(),
            source: id,
            branch: Branch::Refund,
            index: 0,
            amount: refund.amount(),
            blinding: refund.blinding(),
            preimage: None,
        },
    ];
    let sources = vec![Source::OwnInputs {
        id,
        inputs: vec![own_note.message().clone()],
        terms: terms().into(),
    }];
    let signers = [settled.clone(), refund.clone(), own.clone()];
    let unsigned = claim(&o, items, sources, vec![], &signers, 8);
    let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
    let request = Request {
        amount: 8,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: vec![mint(&o.issuer, &keyset, &settled)],
        sources: vec![SourceWitness::Signed {
            signed,
            notes: vec![own_note],
        }],
        activations: vec![],
        funded: vec![],
    };
    // Its refund is owed once the chain reaches the lock's expiry at depth.
    let (chain, _) = activated_chain();
    let owed = |e: &[Evidence]| decide(&o, &request, &p, &witness, e, Some(&chain));
    assert_eq!(owed(&[]).unwrap().owed, 8);

    // The locked note was claimed in another contract.
    let elsewhere = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 4,
        claim_digest: [3; 32],
    };
    let second = |signer: &Derivation| Evidence::SecondClaim {
        context: elsewhere,
        record: hold::Envelope::sign(elsewhere, &hold_keys(std::slice::from_ref(signer)), LIMIT)
            .unwrap()
            .records()[0]
            .clone(),
    };
    let c = owed(&[second(&own)]).unwrap();
    assert_eq!((c.mask, c.owed), (0b10, 4));
    // A claim of a note that this one does not rely on is no evidence.
    let unrelated = derive(SPEND, &hold, 4, 23, 41);
    assert!(owed(&[second(&unrelated)]).is_err());
}

/// A note is counted once: as an item, or through the outputs or refund of a
/// lock of her own notes that spends it, never as both. The claim that names
/// it both ways, whatever the lock's branch, its item order or its amount, is
/// not a claim, so no filing of it reaches the statement (a filing decodes
/// through the same constructor); each way alone is owed its value.
#[test]
fn a_note_is_counted_once_as_an_item_or_through_her_own_lock() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let own = derive(SPEND, &hold, 4, 23, 40);
    let own_note = mint(&o.issuer, &keyset, &own);
    let refund = derive(SPEND, &hold, 4, 67, 0);
    let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
    let lock = timed_lock(terms(), vec![outd(&refund)]).unwrap();
    let notes = std::slice::from_ref(&own_note);
    let body = proposal(&keyset, notes, point(47), vec![outd(&carol)], Some(lock)).unwrap();
    let owners = [owner(SPEND, 23, 40)];
    let signed = sign_with(&keyset, body, notes, Authorization::Plain, &owners).unwrap();
    let id = signed.proposal().id();
    let source = || Source::OwnInputs {
        id,
        inputs: vec![own_note.message().clone()],
        terms: terms().into(),
    };
    let pending = |branch, preimage| Item::Pending {
        message: refund.message().clone(),
        source: id,
        branch,
        index: 0,
        amount: refund.amount(),
        blinding: refund.blinding(),
        preimage,
    };
    let build = |items: Vec<Item>, amount: u32, signers: &[&Derivation]| {
        let mut authorizations: Vec<_> = signers.iter().map(|d| d.message().clone()).collect();
        authorizations.sort();
        let p = o.base.parts();
        UnsignedClaim::new(
            claim::Context {
                base: o.base.digest(),
                deposit: p.deposit,
                cap: p.cap,
            },
            &p.keyset,
            amount,
            claim::Parts {
                items,
                sources: vec![source()],
                activations: vec![],
                authorizations,
            },
            LIMIT,
        )
    };

    // The note is a settled item and an input of her own lock in one claim.
    let twice = "overlapping timed claim value";
    for branch_item in [pending(Branch::Refund, None), pending(Branch::Pay, Some(Z))] {
        for amount in [4, 8] {
            for first in [true, false] {
                let mut items = vec![settled_item(&own), branch_item.clone()];
                if !first {
                    items.reverse();
                }
                let err = build(items, amount, &[&own, &refund]).unwrap_err();
                assert_eq!(err, licash::Error::Protocol(twice.into()));
            }
        }
    }

    // Each way alone is owed the note's value, once.
    let (chain, _) = activated_chain();
    let owed_of = |items: Vec<Item>, signers: &[Derivation], witness: Witness| {
        let unsigned = build(items, 4, &signers.iter().collect::<Vec<_>>()).unwrap();
        let p = Publication::sign(unsigned, &hold_keys(signers), LIMIT).unwrap();
        let request = Request {
            amount: 4,
            claim_digest: *p.claim().digest(),
        };
        decide(&o, &request, &p, &witness, &[], Some(&chain))
            .unwrap()
            .owed
    };
    let held = Witness {
        notes: vec![mint(&o.issuer, &keyset, &own)],
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    // As an item (the source is not referenced, so it is no part of it).
    let as_item = Publication::sign(
        claim(
            &o,
            vec![settled_item(&own)],
            vec![],
            vec![],
            std::slice::from_ref(&own),
            4,
        ),
        &hold_keys(std::slice::from_ref(&own)),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 4,
        claim_digest: *as_item.claim().digest(),
    };
    assert_eq!(
        decide(&o, &request, &as_item, &held, &[], Some(&chain))
            .unwrap()
            .owed,
        4
    );
    // Through the lock's refund.
    let through_lock = Witness {
        notes: vec![],
        sources: vec![SourceWitness::Signed {
            signed,
            notes: vec![own_note.clone()],
        }],
        activations: vec![],
        funded: vec![],
    };
    let items = vec![pending(Branch::Refund, None)];
    assert_eq!(
        owed_of(items, &[own.clone(), refund.clone()], through_lock),
        4
    );
}

/// The value left after a counter is capped by the request, whatever the
/// amounts of the surviving items add up to.
#[test]
fn surviving_value_of_the_largest_notes_is_capped_at_the_request() {
    // Three notes of 2^47 msat are worth far more than the request.
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let ds: Vec<_> = (0..3)
        .map(|i| {
            Derivation::derive(
                Msat::from_msat(1 << 47),
                point(SPEND),
                hold().public(),
                &[23; 32],
                i,
            )
            .unwrap()
        })
        .collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items = ds.iter().map(settled_item).collect();
    let unsigned = claim(&o, items, vec![], vec![], &ds, 128);
    let p = Publication::sign(unsigned, &hold_keys(&ds), LIMIT).unwrap();
    let request = Request {
        amount: 128,
        claim_digest: *p.claim().digest(),
    };
    let spent = Evidence::Spend {
        signed: spend(
            &o,
            &notes[..1],
            &[owner(SPEND, 23, 0)],
            vec![outd(
                &Derivation::derive(
                    Msat::from_msat(1 << 47),
                    point(41),
                    HoldRoot::from_seed(&[9; 32]).unwrap().public(),
                    &[29; 32],
                    0,
                )
                .unwrap(),
            )],
        ),
        unlock: None,
    };
    let witness = Witness {
        notes,
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let c = decide(&o, &request, &p, &witness, &[spent], None).unwrap();
    assert_eq!((c.mask, c.owed), (0b1, 128));
}

/// Notes count millisatoshis and a claim whole satoshis: a claim asks at
/// most the whole satoshis of its notes, and is owed the whole satoshis of
/// those no evidence voided, the millisatoshis below one dropped.
#[test]
fn a_claim_of_notes_below_a_satoshi_is_owed_their_whole_satoshis() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let msat = |m| Msat::from_msat(m);
    let ds: Vec<_> = [500, 500, 100, 1_000]
        .into_iter()
        .enumerate()
        .map(|(i, m)| {
            Derivation::derive(msat(m), point(SPEND), hold().public(), &[23; 32], i as u32).unwrap()
        })
        .collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items = || -> Vec<_> { ds.iter().map(settled_item).collect() };
    // 2,100 msat: 2 sat may be asked, not 3.
    let p = o.base.parts();
    let context = claim::Context {
        base: o.base.digest(),
        deposit: p.deposit,
        cap: p.cap,
    };
    let mut authorizations: Vec<_> = ds.iter().map(|d| d.message().clone()).collect();
    authorizations.sort();
    let parts = || claim::Parts {
        items: items(),
        sources: vec![],
        activations: vec![],
        authorizations: authorizations.clone(),
    };
    assert!(UnsignedClaim::new(context, &keyset, 3, parts(), LIMIT).is_err());
    let unsigned = claim(&o, items(), vec![], vec![], &ds, 2);
    let p = Publication::sign(unsigned, &hold_keys(&ds), LIMIT).unwrap();
    let request = Request {
        amount: 2,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: notes.clone(),
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let uncontested = decide(&o, &request, &p, &witness, &[], None).unwrap();
    assert_eq!(uncontested.owed, 2);
    // Spending a 500 msat note leaves 1,600 msat: 1 sat owed.
    let spent = Evidence::Spend {
        signed: spend(
            &o,
            &notes[..1],
            &[owner(SPEND, 23, 0)],
            vec![outd(
                &Derivation::derive(msat(500), point(41), hold().public(), &[29; 32], 0).unwrap(),
            )],
        ),
        unlock: None,
    };
    let c = decide(&o, &request, &p, &witness, &[spent], None).unwrap();
    assert_eq!((c.mask, c.owed), (0b1, 1));
}

#[test]
fn second_claim_signature_cannot_be_assigned_to_a_different_note_with_the_same_q() {
    let o = open();
    let first = derive(SPEND, &hold(), 4, 23, 0);
    let unsigned = claim(
        &o,
        vec![settled_item(&first)],
        vec![],
        vec![],
        std::slice::from_ref(&first),
        4,
    );
    let p = Publication::sign(unsigned, &hold_keys(std::slice::from_ref(&first)), LIMIT).unwrap();
    let request = Request {
        amount: 4,
        claim_digest: *p.claim().digest(),
    };
    let context = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 4,
        claim_digest: [3; 32],
    };
    let envelope =
        hold::Envelope::sign(context, &hold_keys(std::slice::from_ref(&first)), LIMIT).unwrap();
    let mut record = envelope.records()[0].clone();
    // Another note of the same Q: its owner key differs.
    record.message =
        licash::note::Message::new(point(41).x_only(), *first.message().hold()).unwrap();
    let evidence = Evidence::SecondClaim { context, record };
    let witness = Witness {
        notes: vec![mint(&o.issuer, &o.base.parts().keyset, &first)],
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    assert_eq!(
        decide(&o, &request, &p, &witness, &[], None).unwrap().owed,
        4
    );
    assert!(decide(&o, &request, &p, &witness, &[evidence], None).is_err());
}

/// A note is its identity `P ‖ Q`, whatever it is worth: two notes of one
/// identity and two amounts are one note to a spend and to a second claim,
/// so that a claim of one is void once the other is spent or claimed
/// elsewhere.
#[test]
fn notes_of_one_identity_and_two_amounts_void_each_other() {
    let o = open();
    let small = derive(SPEND, &hold(), 4, 23, 0);
    let large = derive(SPEND, &hold(), 8, 23, 0);
    assert_eq!(small.message(), large.message());
    assert_ne!(small.amount(), large.amount());
    let ks = o.base.parts().keyset.clone();
    assert_ne!(small.commitment(&ks), large.commitment(&ks));
    let unsigned = claim(
        &o,
        vec![settled_item(&small)],
        vec![],
        vec![],
        std::slice::from_ref(&small),
        4,
    );
    let p = Publication::sign(unsigned, &hold_keys(std::slice::from_ref(&small)), LIMIT).unwrap();
    let request = Request {
        amount: 4,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: vec![mint(&o.issuer, &ks, &small)],
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    assert_eq!(
        decide(&o, &request, &p, &witness, &[], None).unwrap().owed,
        4
    );
    // A spend of the other note retires the claimed one.
    let spent = Evidence::Spend {
        signed: spend(
            &o,
            &[mint(&o.issuer, &ks, &large)],
            &[owner(SPEND, 23, 0)],
            vec![bob(8, 0)],
        ),
        unlock: None,
    };
    let c = decide(&o, &request, &p, &witness, &[spent], None).unwrap();
    assert_eq!((c.mask, c.owed), (0b1, 0));
    // So does a second claim, signed for the other note, whatever it is
    // worth.
    let context = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 8,
        claim_digest: [3; 32],
    };
    let record = hold::Envelope::sign(context, &hold_keys(std::slice::from_ref(&large)), LIMIT)
        .unwrap()
        .records()[0]
        .clone();
    let second = Evidence::SecondClaim { context, record };
    let c = decide(&o, &request, &p, &witness, &[second], None).unwrap();
    assert_eq!((c.mask, c.owed), (0b1, 0));
}

/// Input Q authority is required only for OwnInputs. Certified outputs belong
/// to their payee and cannot be retired by a signature from the payer's Q key.
/// For OwnInputs, however, even one conflicting input retires every dependent
/// output, on either branch. Such a source must be recovered in one claim.
#[test]
fn input_claim_conflicts_preserve_certified_outputs_but_retire_all_own_outputs() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let inputs: Vec<_> = (0..2).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let notes: Vec<_> = inputs.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let pay: Vec<_> = (0..2).map(|i| derive(SPEND, &hold(), 4, 61, i)).collect();
    let refund: Vec<_> = (0..2).map(|i| derive(SPEND, &hold(), 4, 67, i)).collect();
    let outputs = |ds: &[Derivation]| ds.iter().map(outd).collect();
    let lock = timed_lock(terms(), outputs(&refund)).unwrap();
    let proposal = proposal(&keyset, &notes, point(47), outputs(&pay), Some(lock)).unwrap();
    let owners: Vec<_> = (0..2).map(|i| owner(SPEND, 23, i)).collect();
    let signed = sign_with(&keyset, proposal, &notes, Authorization::Plain, &owners).unwrap();
    let id = signed.proposal().id();
    let cert = attest(&o.issuer, &signed, &notes).unwrap();
    let settled = derive(SPEND, &hold(), 4, 23, 40);
    let (chain, activation) = activated_chain();
    let publish = |branch: Branch, admitted: bool, indices: &[usize]| {
        let ds = if branch == Branch::Pay { &pay } else { &refund };
        let mut items = vec![settled_item(&settled)];
        let mut signers = vec![settled.clone()];
        for i in indices {
            let d = &ds[*i];
            items.push(Item::Pending {
                message: d.message().clone(),
                source: id,
                branch,
                index: *i as u32,
                amount: d.amount(),
                blinding: d.blinding(),
                preimage: (branch == Branch::Pay).then_some(Z),
            });
            signers.push(d.clone());
        }
        let (mut activations, mut inclusions) = (vec![], vec![]);
        let source = if admitted {
            if branch == Branch::Pay {
                activations.push(ActivationRecord {
                    source: id,
                    reference: activation.reference,
                });
                inclusions.push(activation.inclusion.clone());
            }
            Source::Admitted(cert.clone())
        } else {
            signers.extend(inputs.iter().cloned());
            Source::OwnInputs {
                id,
                inputs: {
                    let mut ys = signed.proposal().inputs().to_vec();
                    ys.sort_unstable();
                    ys
                },
                terms: terms().into(),
            }
        };
        let amount = (4 * (1 + indices.len())) as u32;
        let unsigned = claim(&o, items, vec![source], activations, &signers, amount);
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let request = Request {
            amount,
            claim_digest: *p.claim().digest(),
        };
        let body = if admitted {
            SourceWitness::Certified {
                proposal: signed.proposal().clone(),
                signatures: signed.signatures().to_vec(),
            }
        } else {
            SourceWitness::Signed {
                signed: signed.clone(),
                notes: notes.clone(),
            }
        };
        let witness = Witness {
            notes: vec![mint(&o.issuer, &keyset, &settled)],
            sources: vec![body],
            activations: base_activations(inclusions),
            funded: vec![],
        };
        (p, request, witness)
    };
    let elsewhere = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 4,
        claim_digest: [3; 32],
    };
    let e = Evidence::SecondClaim {
        context: elsewhere,
        record: hold::Envelope::sign(elsewhere, &hold_keys(&inputs[..1]), LIMIT)
            .unwrap()
            .records()[0]
            .clone(),
    };
    let e = std::slice::from_ref(&e);
    for branch in [Branch::Pay, Branch::Refund] {
        let (p, r, w) = publish(branch, true, &[0, 1]);
        let eligible = decide(&o, &r, &p, &w, &[], Some(&chain)).unwrap();
        assert_eq!((eligible.owed, eligible.ineligible), (12, None));
        assert!(decide(&o, &r, &p, &w, e, Some(&chain)).is_err());
        let (p, r, w) = publish(branch, false, &[0, 1]);
        let c = decide(&o, &r, &p, &w, e, None).unwrap();
        assert_eq!((c.mask, c.owed), (0b110, 4));
    }
    // Even disjoint outputs of one OwnInputs source share its input Q
    // authorities: splitting this recovery across claims is not supported.
    let (first, r1, w1) = publish(Branch::Refund, false, &[0]);
    let (second, r2, w2) = publish(Branch::Refund, false, &[1]);
    for (here, r, w, other) in [(&first, &r1, &w1, &second), (&second, &r2, &w2, &first)] {
        let evidence = Evidence::SecondClaim {
            context: other.claim().hold_context(),
            record: other
                .envelope()
                .records()
                .iter()
                .find(|record| record.message == *inputs[0].message())
                .unwrap()
                .clone(),
        };
        let c = decide(&o, r, here, w, &[evidence], None).unwrap();
        assert_eq!((c.mask, c.owed), (0b10, 4));
    }
}

// The holder files P with its public witness and proves nothing; the Hub's
// statement (`recovery::owed`) decides what the claim is owed.

/// `bytes` with the unique occurrence of `inside` replaced by `with`.
fn swap(bytes: &[u8], inside: &[u8], with: &[u8]) -> Vec<u8> {
    let at: Vec<_> = bytes
        .windows(inside.len())
        .enumerate()
        .filter(|(_, w)| *w == inside)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 1);
    [&bytes[..at[0]], with, &bytes[at[0] + inside.len()..]].concat()
}

/// `bytes` with the last byte of the unique occurrence of `inside` flipped.
fn flip(bytes: &[u8], inside: &[u8]) -> Vec<u8> {
    let mut with = inside.to_vec();
    *with.last_mut().unwrap() ^= 1;
    swap(bytes, inside, &with)
}

#[test]
fn the_hub_decides_what_a_filed_claim_is_owed() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (chain, _) = activated_chain();
    let ds: Vec<_> = (0..32).map(|i| derive(SPEND, &hold, 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    // After her backup, the holder paid Bob 64 sats from 16 of the notes.
    let owners: Vec<_> = (0..16).map(|i| owner(SPEND, 23, i)).collect();
    let payment = spend(
        &o,
        &notes[..16],
        &owners,
        (0..8).map(|i| bob(8, i)).collect(),
    );
    let items = ds.iter().map(settled_item).collect();
    let p = Publication::sign(
        claim(&o, items, vec![], vec![], &ds, 128),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 128,
        claim_digest: *p.claim().digest(),
    };
    let filing = Filing::new(
        p,
        Witness {
            notes: notes.clone(),
            sources: vec![],
            activations: vec![],
            funded: vec![],
        },
    )
    .unwrap();
    let bytes = filing.to_bytes(Format::Legacy);
    assert!(bytes.len() < 25_000, "{} bytes", bytes.len());
    let owed = |request: &Request, bytes: &[u8], evidence: &[Evidence]| {
        recovery::owed(&o.base, request, bytes, evidence, &chain)
    };

    // Unanswered by evidence, the claim is owed in full: nothing to prove.
    let whole = owed(&request, &bytes, &[]).unwrap();
    assert_eq!((whole.owed, whole.mask, whole.ineligible), (128, 0, None));
    // The stale backup: the Hub's evidence of the spend voids 16 items, as
    // in a counter.
    let spent = Evidence::Spend {
        signed: payment,
        unlock: None,
    };
    let stale = owed(&request, &bytes, std::slice::from_ref(&spent)).unwrap();
    assert_eq!((stale.owed, stale.mask), (64, 0xffff));
    // A Q signature over any other claim, in any contract, voids its item.
    let other = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 4,
        claim_digest: [3; 32],
    };
    let record = hold::Envelope::sign(other, &hold_keys(&ds[20..21]), LIMIT)
        .unwrap()
        .records()[0]
        .clone();
    let second = Evidence::SecondClaim {
        context: other,
        record: record.clone(),
    };
    let both = owed(&request, &bytes, &[spent.clone(), second]).unwrap();
    assert_eq!((both.owed, both.mask), (60, 0xffff | 1 << 20));

    // The Hub's errors: it can't prove with evidence that voids nothing,
    // with this claim cited as its own second claim, or on another chain.
    let unrelated = derive(SPEND, &hold, 4, 23, 40);
    let unrelated_note = mint(&o.issuer, &keyset, &unrelated);
    let unrelated = Evidence::Spend {
        signed: spend(
            &o,
            std::slice::from_ref(&unrelated_note),
            &[owner(SPEND, 23, 40)],
            vec![bob(4, 9)],
        ),
        unlock: None,
    };
    assert!(owed(&request, &bytes, &[unrelated]).is_err());
    let same = Evidence::SecondClaim {
        context: filing.publication().claim().hold_context(),
        record,
    };
    assert!(owed(&request, &bytes, &[same]).is_err());
    let signet = Checkpoint::genesis(ChainProfile::Core30Signet).unwrap();
    let elsewhere = Chain::verify(signet.clone(), &signet.commitment(), vec![], 100).unwrap();
    assert!(recovery::owed(&o.base, &request, &bytes, &[], &elsewhere).is_err());

    // A filing for another request is the holder's error: owed nothing, which
    // the Hub shows with no evidence (and may attach none).
    let wrong = Request {
        amount: 127,
        ..request
    };
    let nothing = owed(&wrong, &bytes, &[]).unwrap();
    assert_eq!((nothing.owed, nothing.mask), (0, 0));
    assert!(nothing.ineligible.is_some());
    assert_eq!(nothing.disclosures, disclosures(&[]).unwrap());
    assert!(owed(&wrong, &bytes, &[spent]).is_err());
}

#[test]
fn a_wallet_tests_a_note_against_evidence_as_the_statement_does() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let ds: Vec<_> = (0..32).map(|i| derive(SPEND, &hold, 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let owners: Vec<_> = (0..16).map(|i| owner(SPEND, 23, i)).collect();
    let payment = spend(
        &o,
        &notes[..16],
        &owners,
        (0..8).map(|i| bob(8, i)).collect(),
    );
    let spent = Evidence::Spend {
        signed: payment,
        unlock: None,
    };
    let message = |i: usize| ds[i].message();
    // A spend shows the notes it consumed spent, and no other.
    assert!(recovery::voids_note(&keyset, message(0), &spent).unwrap());
    assert!(recovery::voids_note(&keyset, message(15), &spent).unwrap());
    assert!(!recovery::voids_note(&keyset, message(16), &spent).unwrap());
    // The hold key's signature of another claim shows that note claimed, and
    // only that one.
    let other = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 4,
        claim_digest: [3; 32],
    };
    let record = hold::Envelope::sign(other, &hold_keys(&ds[20..21]), LIMIT)
        .unwrap()
        .records()[0]
        .clone();
    let second = Evidence::SecondClaim {
        context: other,
        record: record.clone(),
    };
    assert!(recovery::voids_note(&keyset, message(20), &second).unwrap());
    assert!(!recovery::voids_note(&keyset, message(21), &second).unwrap());
    // Proof, not assertion: a signature that is not the hold key's, or of
    // another context than it says, shows nothing and is an error.
    let mut forged = record.clone();
    forged.sig.0[63] ^= 1;
    let forged = Evidence::SecondClaim {
        context: other,
        record: forged,
    };
    assert!(recovery::voids_note(&keyset, message(20), &forged).is_err());
    let misdated = Evidence::SecondClaim {
        context: hold::Context { amount: 5, ..other },
        record,
    };
    assert!(recovery::voids_note(&keyset, message(20), &misdated).is_err());
    // A hub's preimage or expiry speaks of no single note.
    let preimage = Evidence::PayPreimage {
        source: licash::spend::ProposalId::from_bytes([9; 32]),
        preimage: [8; 32],
    };
    assert!(!recovery::voids_note(&keyset, message(0), &preimage).unwrap());
}

#[test]
fn a_note_is_claimed_in_any_contract_its_hold_key_designates() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let (chain, _) = activated_chain();
    // Notes of a wallet whose spend root (41) isn't this contract's.
    let ds: Vec<_> = (0..2).map(|i| derive(41, &hold(), 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items: Vec<_> = ds.iter().map(settled_item).collect();
    let unsigned = claim(&o, items, vec![], vec![], &ds, 8);
    let p = Publication::sign(unsigned.clone(), &hold_keys(&ds), LIMIT).unwrap();
    let request = Request {
        amount: 8,
        claim_digest: *p.claim().digest(),
    };
    // Filed, their Q signatures designate this contract, and they are owed.
    let signatures: Vec<_> = p.envelope().records().iter().map(|r| r.sig.0).collect();
    let filing = Filing::new(
        p,
        Witness {
            notes,
            sources: vec![],
            activations: vec![],
            funded: vec![],
        },
    )
    .unwrap();
    let bytes = filing.to_bytes(Format::Legacy);
    let owed = |bytes: &[u8]| recovery::owed(&o.base, &request, bytes, &[], &chain).unwrap();
    assert_eq!((owed(&bytes).owed, owed(&bytes).ineligible), (8, None));

    // Only the notes' Q keys designate. Another hold root (a payer's, say,
    // who knows the outputs it made) doesn't derive their Q secrets, a key
    // that isn't Q's secret can't sign P, and a forged Q signature leaves the
    // claim owed nothing.
    let payer = HoldRoot::from_seed(&[9; 32]).unwrap();
    assert!(ds.iter().all(|d| d.hold_key(&payer).is_err()));
    let theirs: Vec<_> = ds
        .iter()
        .map(|d| (d.message().clone(), crypto::ScalarBytes([7; 32])))
        .collect();
    assert!(Publication::sign(unsigned, &theirs, LIMIT).is_err());
    for sig in signatures {
        let forged = owed(&flip(&bytes, &sig));
        assert_eq!(forged.owed, 0);
        assert!(forged.ineligible.is_some());
    }
}

/// A claim of notes of two wallets, each authorized by its own hold key:
/// a holder's and those she imported from a bridge of hers.
#[test]
fn a_claim_of_notes_of_two_hold_roots_is_owed_them_all() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let (chain, _) = activated_chain();
    let bridge = HoldRoot::from_seed(&[61; 32]).unwrap();
    let ds = [
        derive(SPEND, &hold(), 4, 23, 0),
        derive(SPEND, &hold(), 4, 23, 1),
        derive(43, &bridge, 4, 31, 0),
    ];
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items = ds.iter().map(settled_item).collect();
    let keys = vec![
        (ds[0].message().clone(), ds[0].hold_key(&hold()).unwrap()),
        (ds[1].message().clone(), ds[1].hold_key(&hold()).unwrap()),
        (ds[2].message().clone(), ds[2].hold_key(&bridge).unwrap()),
    ];
    let p = Publication::sign(claim(&o, items, vec![], vec![], &ds, 12), &keys, LIMIT).unwrap();
    let request = Request {
        amount: 12,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes,
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let bytes = Filing::new(p, witness).unwrap().to_bytes(Format::Legacy);
    let owed = recovery::owed(&o.base, &request, &bytes, &[], &chain).unwrap();
    assert_eq!((owed.owed, owed.ineligible), (12, None));
}

/// A claim of notes a wallet received under its main address and under
/// one-time owners (each a complete `OwnerKeys` of its own seed, as the
/// wallet derives them), each authorized by its own hold key, is owed them
/// all: the statement keeps no one owner per claim.
#[test]
fn a_claim_of_notes_of_one_time_owners_and_the_main_owner_is_owed_them_all() {
    use licash::{address::OwnerKeys, claim::Branch};
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let (chain, _) = activated_chain();
    let main = OwnerKeys::from_seed(&[71; 32]).unwrap();
    let one_time = [
        OwnerKeys::from_seed(&[72; 32]).unwrap(),
        OwnerKeys::from_seed(&[73; 32]).unwrap(),
    ];
    let held = |keys: &OwnerKeys, ephemeral: u64, position: usize| {
        let d = keys
            .scan_key()
            .derive(&point(ephemeral), Msat::sats(4), Branch::Pay, position)
            .unwrap();
        let key = (d.message().clone(), d.hold_key(keys.hold_root()).unwrap());
        (d, key)
    };
    let held = [
        held(&main, 81, 0),
        held(&one_time[0], 82, 0),
        held(&one_time[1], 83, 1),
    ];
    let ds: Vec<_> = held.iter().map(|(d, _)| d.clone()).collect();
    let keys: Vec<_> = held.iter().map(|(_, key)| key.clone()).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items = ds.iter().map(settled_item).collect();
    let p = Publication::sign(claim(&o, items, vec![], vec![], &ds, 12), &keys, LIMIT).unwrap();
    let request = Request {
        amount: 12,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes,
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let bytes = Filing::new(p, witness).unwrap().to_bytes(Format::Legacy);
    let owed = recovery::owed(&o.base, &request, &bytes, &[], &chain).unwrap();
    assert_eq!((owed.owed, owed.ineligible), (12, None));

    // A one-time note signed with the main owner's hold key is not owed.
    let wrong = vec![
        keys[0].clone(),
        (keys[1].0.clone(), held[0].1 .1),
        keys[2].clone(),
    ];
    let items = ds.iter().map(settled_item).collect();
    assert!(Publication::sign(claim(&o, items, vec![], vec![], &ds, 12), &wrong, LIMIT).is_err());
}

#[test]
fn fabricated_or_malformed_filings_are_owed_nothing() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let (chain, _) = activated_chain();
    let ds: Vec<_> = (0..3).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items: Vec<_> = ds.iter().map(settled_item).collect();
    let p = Publication::sign(
        claim(&o, items, vec![], vec![], &ds, 12),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 12,
        claim_digest: *p.claim().digest(),
    };
    let file = |notes: Vec<Note>| {
        Filing::new(
            p.clone(),
            Witness {
                notes,
                sources: vec![],
                activations: vec![],
                funded: vec![],
            },
        )
    };
    let bytes = file(notes.clone()).unwrap().to_bytes(Format::Legacy);
    let owed = |bytes: &[u8], evidence: &[Evidence]| {
        recovery::owed(&o.base, &request, bytes, evidence, &chain)
    };
    assert_eq!(owed(&bytes, &[]).unwrap().owed, 12);
    let nothing = |bytes: &[u8]| {
        let o = owed(bytes, &[]).unwrap();
        assert_eq!((o.owed, o.mask), (0, 0));
        assert!(o.ineligible.is_some());
    };

    // A note another issuer signed, or the issuer's signature forged.
    let other = IssuerKeys::random();
    let mut fake = notes.clone();
    fake[1] = mint(&other, other.keyset(), &ds[1]);
    nothing(&file(fake).unwrap().to_bytes(Format::Legacy));
    nothing(&flip(&bytes, &notes[1].issued().u().0));
    let borrowed = swap(&bytes, &notes[1].issued().u().0, &notes[0].issued().u().0);
    let reason = owed(&borrowed, &[]).unwrap().ineligible.unwrap();
    assert!(!reason.contains("point"), "{reason}");
    nothing(&borrowed);
    // A filing that doesn't decode: cut short, extended, not a filing (P
    // alone), or nothing at all.
    for n in [0, 9, bytes.len() / 2, bytes.len() - 1] {
        nothing(&bytes[..n]);
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    nothing(&trailing);
    nothing(&p.to_bytes(Format::Legacy));
    // A witness that doesn't line up with P can't be filed.
    assert!(file(notes[..2].to_vec()).is_err());
    assert!(file(vec![notes[1].clone(), notes[0].clone(), notes[2].clone()]).is_err());

    // Evidence against an ineligible claim is the Hub's error.
    let spent = Evidence::Spend {
        signed: spend(&o, &notes[..1], &[owner(SPEND, 23, 0)], vec![bob(4, 0)]),
        unlock: None,
    };
    assert_eq!(owed(&bytes, std::slice::from_ref(&spent)).unwrap().owed, 8);
    assert!(owed(&trailing, &[spent]).is_err());
}

#[test]
fn pending_items_are_eligible_by_their_sources_public_bodies() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (chain, activation) = activated_chain();
    // Bob pays the holder 4 sats under an issuer-certified timed lock.
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold, 4, 61, 0);
    let lock = timed_lock(terms(), vec![bob(4, 1)]).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(lock),
    )
    .unwrap();
    let bob_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &bob_signed, std::slice::from_ref(&bob_note)).unwrap();
    let bob_id = bob_signed.proposal().id();
    // The holder locked one of her own notes to Carol and claims its refund.
    let own = derive(SPEND, &hold, 4, 23, 40);
    let own_note = mint(&o.issuer, &keyset, &own);
    let refund = derive(SPEND, &hold, 4, 67, 0);
    let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
    let lock = timed_lock(terms(), vec![outd(&refund)]).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&own_note),
        point(47),
        vec![outd(&carol)],
        Some(lock),
    )
    .unwrap();
    let own_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&own_note),
        Authorization::Plain,
        &[owner(SPEND, 23, 40)],
    )
    .unwrap();
    let own_id = own_signed.proposal().id();
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let settled_note = mint(&o.issuer, &keyset, &settled);

    let items = |refund_blinding| {
        vec![
            settled_item(&settled),
            Item::Pending {
                message: pay.message().clone(),
                source: bob_id,
                branch: Branch::Pay,
                index: 0,
                amount: pay.amount(),
                blinding: pay.blinding(),
                preimage: Some(Z),
            },
            Item::Pending {
                message: refund.message().clone(),
                source: own_id,
                branch: Branch::Refund,
                index: 0,
                amount: refund.amount(),
                blinding: refund_blinding,
                preimage: None,
            },
        ]
    };
    let sources = |own_terms: TimedTerms| {
        vec![
            Source::Admitted(cert.clone()),
            Source::OwnInputs {
                id: own_id,
                inputs: vec![own_note.message().clone()],
                terms: own_terms.into(),
            },
        ]
    };
    // The sources' bodies, in P's (source-id) order.
    let mut bodies = vec![
        (
            bob_id,
            SourceWitness::Certified {
                proposal: bob_signed.proposal().clone(),
                signatures: bob_signed.signatures().to_vec(),
            },
        ),
        (
            own_id,
            SourceWitness::Signed {
                signed: own_signed,
                notes: vec![own_note.clone()],
            },
        ),
    ];
    bodies.sort_by_key(|(id, _)| *id);
    let bodies: Vec<_> = bodies.into_iter().map(|(_, w)| w).collect();
    let signers = [settled.clone(), pay.clone(), refund.clone(), own];
    let file = |items, sources, activations, inclusions| {
        let p = Publication::sign(
            claim(&o, items, sources, activations, &signers, 12),
            &hold_keys(&signers),
            LIMIT,
        )
        .unwrap();
        let request = Request {
            amount: 12,
            claim_digest: *p.claim().digest(),
        };
        let filing = Filing::new(
            p,
            Witness {
                notes: vec![settled_note.clone()],
                sources: bodies.clone(),
                activations: base_activations(inclusions),
                funded: vec![],
            },
        )
        .unwrap();
        (filing.to_bytes(Format::Legacy), request)
    };
    let owed = |(bytes, request): &(Vec<u8>, Request), evidence: &[Evidence], chain: &Chain| {
        recovery::owed(&o.base, request, bytes, evidence, chain)
    };
    let nothing = |filed: &(Vec<u8>, Request), chain: &Chain| {
        let o = owed(filed, &[], chain).unwrap();
        assert_eq!(o.owed, 0);
        assert!(o.ineligible.is_some());
    };
    let record = ActivationRecord {
        source: bob_id,
        reference: activation.reference,
    };
    let preimage = Evidence::PayPreimage {
        source: own_id,
        preimage: Z,
    };

    // Activated certified Pay: eligible, and expiry can't void it; the Pay
    // preimage voids the holder's own refund, and is disclosed.
    let activated = file(
        items(refund.blinding()),
        sources(terms()),
        vec![record],
        vec![activation.inclusion.clone()],
    );
    assert_eq!(owed(&activated, &[], &chain).unwrap().owed, 12);
    assert!(owed(&activated, &[Evidence::Expired { source: bob_id }], &chain).is_err());
    let c = owed(&activated, std::slice::from_ref(&preimage), &chain).unwrap();
    assert_eq!((c.mask, c.owed), (0b100, 8));
    assert_eq!(c.disclosures, disclosures(&[preimage]).unwrap());
    // Without an advertised activation, expiry is no evidence.
    let plain = file(items(refund.blinding()), sources(terms()), vec![], vec![]);
    assert!(owed(&plain, &[Evidence::Expired { source: bob_id }], &chain).is_err());

    // What the holder can get wrong of a pending item leaves the claim owed
    // nothing: an activation the statement's chain doesn't bury at its
    // terms' depth, or that isn't what it says; an output the source doesn't
    // make; source metadata its body doesn't match.
    let short = Chain::verify(
        chain.checkpoint().clone(),
        &chain.checkpoint().commitment(),
        (1..=2).map(|h| *chain.header(h).unwrap()).collect(),
        100,
    )
    .unwrap();
    nothing(&activated, &short);
    let elsewhere = ActivationRecord {
        source: bob_id,
        reference: ActivationRef {
            output: 1,
            ..activation.reference
        },
    };
    nothing(
        &file(
            items(refund.blinding()),
            sources(terms()),
            vec![elsewhere],
            vec![activation.inclusion.clone()],
        ),
        &chain,
    );
    nothing(
        &file(items(pay.blinding()), sources(terms()), vec![], vec![]),
        &chain,
    );
    let cp = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    let later = TimedTerms::new(
        cp.profile(),
        cp.commitment(),
        5,
        3,
        sha256::Hash::hash(&Z).to_byte_array(),
    )
    .unwrap();
    nothing(
        &file(items(refund.blinding()), sources(later), vec![], vec![]),
        &chain,
    );
}

/// A v5 Base of `issuer`'s keyset whose holder funds it with `outputs`.
fn funded_base(issuer: &IssuerKeys, outputs: &[FundedOutput], amount: u32) -> Base {
    funded_base_at(issuer, outputs, amount, 7)
}

/// [`funded_base`] of a graph of `id`.
fn funded_base_at(issuer: &IssuerKeys, outputs: &[FundedOutput], amount: u32, id: u32) -> Base {
    let mut parts = base(issuer.keyset().clone()).parts().clone();
    parts.graph.id = id;
    parts.funded = licash::spend::funded_root(outputs).unwrap();
    parts.graph.deposit_units = amount;
    Base::new(parts).unwrap()
}

fn funded_items(ds: &[Derivation], indices: &[u32]) -> Vec<Item> {
    indices
        .iter()
        .map(|&i| Item::Funded {
            message: ds[i as usize].message().clone(),
            amount: ds[i as usize].amount(),
            index: i,
            blinding: ds[i as usize].blinding(),
        })
        .collect()
}

/// Of a v5 Base, the notes its holder funded it with: claimed by the
/// outputs it commits to, owed at face whether issued or not, and void
/// only once spent or claimed elsewhere.
#[test]
fn v5_owes_her_funded_notes_unless_spent_or_claimed_elsewhere() {
    let issuer = issuer();
    let ds: Vec<_> = (0..4).map(|i| derive(SPEND, &hold(), 4, 24, i)).collect();
    let outputs: Vec<_> = ds.iter().map(funded_out).collect();
    let o = Opened {
        base: funded_base(&issuer, &outputs, 16),
        issuer,
    };
    assert_eq!(
        o.base.parts().funded,
        licash::spend::funded_root(&outputs).unwrap()
    );
    let decoded = Base::from_bytes(&o.base.to_bytes()).unwrap();
    assert_eq!(decoded.digest(), o.base.digest());

    // Three of the four claimed: 12 sat.
    let p = Publication::sign(
        claim(
            &o,
            funded_items(&ds, &[0, 1, 3]),
            vec![],
            vec![],
            &[ds[0].clone(), ds[1].clone(), ds[3].clone()],
            12,
        ),
        &hold_keys(&[ds[0].clone(), ds[1].clone(), ds[3].clone()]),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 12,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: vec![],
        sources: vec![],
        activations: vec![],
        funded: outputs.clone(),
    };
    let filing = Filing::new(p.clone(), witness.clone()).unwrap();
    let bytes = filing.to_bytes(Format::Legacy);
    assert!(bytes.starts_with(b"LICASH-F\x03"));
    assert_eq!(
        Filing::from_bytes(Format::Legacy, &o.base.parts().keyset, LIMIT, &bytes)
            .unwrap()
            .to_bytes(Format::Legacy),
        bytes
    );
    for n in 0..bytes.len() {
        assert!(
            Filing::from_bytes(Format::Legacy, &o.base.parts().keyset, LIMIT, &bytes[..n]).is_err()
        );
    }
    let whole = decide(&o, &request, &p, &witness, &[], None).unwrap();
    assert_eq!((whole.owed, whole.mask, whole.ineligible), (12, 0, None));

    // Issued and spent: void.
    let note = mint(&o.issuer, &o.base.parts().keyset, &ds[1]);
    let spent = Evidence::Spend {
        signed: spend(
            &o,
            std::slice::from_ref(&note),
            &[owner(SPEND, 24, 1)],
            vec![bob(4, 0)],
        ),
        unlock: None,
    };
    let after = decide(
        &o,
        &request,
        &p,
        &witness,
        std::slice::from_ref(&spent),
        None,
    )
    .unwrap();
    assert_eq!((after.owed, after.mask), (8, 0b010));
    // Claimed in another contract: void.
    let other = hold::Context {
        base: [1; 32],
        deposit: [2; 36],
        amount: 4,
        claim_digest: [3; 32],
    };
    let record = hold::Envelope::sign(other, &hold_keys(&ds[3..4]), LIMIT)
        .unwrap()
        .records()[0]
        .clone();
    let second = Evidence::SecondClaim {
        context: other,
        record,
    };
    let both = decide(&o, &request, &p, &witness, &[spent, second], None).unwrap();
    assert_eq!((both.owed, both.mask), (4, 0b110));
    // No preimage or expiry touches them: evidence voiding nothing.
    let preimage = Evidence::PayPreimage {
        source: licash::spend::ProposalId::from_bytes([9; 32]),
        preimage: Z,
    };
    assert!(decide(&o, &request, &p, &witness, &[preimage], None).is_err());

    // Filed against outputs Base doesn't commit to, or opening none: owed
    // nothing.
    let mut fewer = witness.clone();
    fewer.funded.pop();
    let ineligible = decide(&o, &request, &p, &fewer, &[], None).unwrap();
    assert_eq!(ineligible.owed, 0);
    assert!(ineligible.ineligible.unwrap().contains("funded outputs"));
    let mut swapped = witness.clone();
    swapped.funded.swap(0, 1);
    assert_eq!(
        decide(&o, &request, &p, &swapped, &[], None).unwrap().owed,
        0
    );
    let wrong = vec![Item::Funded {
        message: ds[0].message().clone(),
        amount: ds[0].amount(),
        index: 1,
        blinding: ds[0].blinding(),
    }];
    let p_wrong = Publication::sign(
        claim(&o, wrong, vec![], vec![], &ds[..1], 4),
        &hold_keys(&ds[..1]),
        LIMIT,
    )
    .unwrap();
    let request_wrong = Request {
        amount: 4,
        claim_digest: *p_wrong.claim().digest(),
    };
    let owed = decide(&o, &request_wrong, &p_wrong, &witness, &[], None).unwrap();
    assert!(owed.ineligible.unwrap().contains("does not open"));

    // Funded items and the outputs they open come together.
    assert!(Filing::new(
        p.clone(),
        Witness {
            funded: vec![],
            ..witness.clone()
        }
    )
    .is_err());
    let settled = Publication::sign(
        claim(&o, vec![settled_item(&ds[2])], vec![], vec![], &ds[2..3], 4),
        &hold_keys(&ds[2..3]),
        LIMIT,
    )
    .unwrap();
    assert!(Filing::new(settled, witness.clone()).is_err());
    // One output claimed twice: refused.
    let p = o.base.parts();
    let twice = UnsignedClaim::new(
        claim::Context {
            base: o.base.digest(),
            deposit: p.deposit,
            cap: p.cap,
        },
        &p.keyset,
        4,
        claim::Parts {
            items: vec![
                funded_items(&ds, &[0]).remove(0),
                Item::Funded {
                    message: ds[1].message().clone(),
                    amount: ds[1].amount(),
                    index: 0,
                    blinding: ds[1].blinding(),
                },
            ],
            sources: vec![],
            activations: vec![],
            authorizations: {
                let mut m: Vec<_> = ds[..2].iter().map(|d| d.message().clone()).collect();
                m.sort();
                m
            },
        },
        LIMIT,
    );
    assert!(twice.is_err());
}

/// A claim of funded items under a Base committing to no funded outputs
/// (v3, v4) is owed nothing.
#[test]
fn funded_items_under_a_base_of_no_funding_are_owed_nothing() {
    let o = open();
    let ds: Vec<_> = (0..2).map(|i| derive(SPEND, &hold(), 4, 24, i)).collect();
    let outputs: Vec<_> = ds.iter().map(funded_out).collect();
    let p = Publication::sign(
        claim(&o, funded_items(&ds, &[0, 1]), vec![], vec![], &ds, 8),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 8,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: vec![],
        sources: vec![],
        activations: vec![],
        funded: outputs,
    };
    let owed = decide(&o, &request, &p, &witness, &[], None).unwrap();
    assert_eq!(owed.owed, 0);
    assert!(owed.ineligible.is_some());
}

#[test]
fn a_base_funds_at_most_its_cap_and_something() {
    let issuer = issuer();
    let outputs = vec![funded_out(&derive(
        41,
        &HoldRoot::from_seed(&[9; 32]).unwrap(),
        4,
        29,
        0,
    ))];
    let mut parts = funded_base(&issuer, &outputs, 4).parts().clone();
    for (units, funded) in [(0, [1; 32]), (CAP + 1, [1; 32]), (4, [0; 32])] {
        parts.graph.deposit_units = units;
        parts.funded = funded;
        assert!(Base::new(parts.clone()).is_err(), "{units}");
    }
    parts.graph.deposit_units = 4;
    parts.funded = [1; 32];
    parts.holder_wots = [0; 32];
    assert!(Base::new(parts).is_err());
    assert!(licash::spend::funded_root(&[]).is_err());
}

/// Her funded outputs are owed only if worth exactly what she funded.
#[test]
fn funded_outputs_worth_other_than_she_funded_are_owed_nothing() {
    let ds: Vec<_> = (0..2).map(|i| derive(SPEND, &hold(), 4, 24, i)).collect();
    let outputs: Vec<_> = ds.iter().map(funded_out).collect();
    for (amount, owed) in [(8, 8), (7, 0), (9, 0)] {
        let issuer = issuer();
        let o = Opened {
            base: funded_base(&issuer, &outputs, amount),
            issuer,
        };
        let p = Publication::sign(
            claim(&o, funded_items(&ds, &[0, 1]), vec![], vec![], &ds, 8),
            &hold_keys(&ds),
            LIMIT,
        )
        .unwrap();
        let request = Request {
            amount: 8,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes: vec![],
            sources: vec![],
            activations: vec![],
            funded: outputs.clone(),
        };
        let decided = decide(&o, &request, &p, &witness, &[], None).unwrap();
        assert_eq!(decided.owed, owed, "{amount}");
    }
}

// ----- the compact filing -----

fn open_at(id: u32) -> Opened {
    let issuer = issuer();
    let base = base_at(issuer.keyset().clone(), id);
    Opened { issuer, base }
}

/// `n` settled notes of 4 filed under `o`, with the request that signs them.
fn settled(o: &Opened, n: u32) -> (Filing, Request, Vec<Derivation>) {
    let keyset = o.base.parts().keyset.clone();
    let ds: Vec<_> = (0..n).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items = ds.iter().map(settled_item).collect();
    let p = Publication::sign(
        claim(o, items, vec![], vec![], &ds, 4 * n),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 4 * n,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes,
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    (Filing::new(p, witness).unwrap(), request, ds)
}

fn owed_of(o: &Opened, request: &Request, bytes: &[u8]) -> Owed {
    recovery::owed(&o.base, request, bytes, &[], &checkpoint_chain()).unwrap()
}

#[test]
fn a_contract_files_the_format_its_graph_id_names() {
    assert_eq!(
        Format::of(&open_at(recovery::COMPACT_FROM - 1).base),
        Format::Legacy
    );
    assert_eq!(
        Format::of(&open_at(recovery::COMPACT_FROM).base),
        Format::Compact
    );
    assert_eq!(
        Format::of(&open_at(recovery::LEAN_FROM - 1).base),
        Format::Compact
    );
    assert_eq!(Format::of(&open_at(recovery::LEAN_FROM).base), Format::Lean);
    assert_eq!(
        Format::of(&open_at(recovery::LEAN_FROM + 1).base),
        Format::Lean
    );
}

#[test]
fn a_compact_filing_is_owed_what_a_legacy_one_is_and_is_smaller() {
    let (legacy, compact) = (open_at(7), open_at(recovery::COMPACT_FROM));
    let (lf, lr, _) = settled(&legacy, 7);
    let (cf, cr, _) = settled(&compact, 7);
    let (lb, cb) = (lf.to_bytes(Format::Legacy), cf.to_bytes(Format::Compact));
    // The same claim of the same notes, decided the same.
    let (l, c) = (owed_of(&legacy, &lr, &lb), owed_of(&compact, &cr, &cb));
    assert_eq!((l.owed, l.ineligible), (28, None));
    assert_eq!((c.owed, c.ineligible), (28, None));
    // A settled note saves its item's identity repeated as its record (64
    // of 128, for 66) and its witness's tag, identity, amount and blinding
    // (114): 176 of 445, to 269.
    assert_eq!(lb.len() - cb.len(), 7 * 176);
    assert!(cb.starts_with(b"LICASH-F\x11"));
    // It decodes to what it was filed as, and encodes to the same bytes.
    let keyset = compact.base.parts().keyset.clone();
    let decoded = Filing::from_bytes(Format::Compact, &keyset, LIMIT, &cb).unwrap();
    assert_eq!(decoded.to_bytes(Format::Compact), cb);
    assert_eq!(
        decoded.publication().claim().digest(),
        cf.publication().claim().digest()
    );
}

/// A contract is decided by its own format: the other's bytes aren't a
/// filing under it, so that a holder that files the wrong one is owed
/// nothing, as for any bytes that don't decode.
#[test]
fn the_other_formats_bytes_are_no_filing() {
    let (legacy, compact) = (open_at(7), open_at(recovery::COMPACT_FROM));
    let (lf, lr, _) = settled(&legacy, 2);
    let (cf, cr, _) = settled(&compact, 2);
    let wrong = owed_of(&legacy, &lr, &lf.to_bytes(Format::Compact));
    assert_eq!(wrong.owed, 0);
    assert!(wrong.ineligible.is_some());
    let wrong = owed_of(&compact, &cr, &cf.to_bytes(Format::Legacy));
    assert_eq!(wrong.owed, 0);
    assert!(wrong.ineligible.is_some());
    let keyset = compact.base.parts().keyset.clone();
    assert!(Filing::from_bytes(
        Format::Legacy,
        &keyset,
        LIMIT,
        &cf.to_bytes(Format::Compact)
    )
    .is_err());
    assert!(Filing::from_bytes(
        Format::Compact,
        &keyset,
        LIMIT,
        &cf.to_bytes(Format::Legacy)
    )
    .is_err());
}

#[test]
fn the_compact_publication_has_one_encoding() {
    let o = open_at(recovery::COMPACT_FROM);
    let keyset = o.base.parts().keyset.clone();
    let (filing, _, ds) = settled(&o, 3);
    let p = filing.publication();
    let bytes = p.to_bytes(Format::Compact);
    assert!(Publication::from_bytes(Format::Compact, &keyset, LIMIT, &bytes).is_ok());
    for n in 0..bytes.len() {
        assert!(Publication::from_bytes(Format::Compact, &keyset, LIMIT, &bytes[..n]).is_err());
    }
    // The records close P: a count, then each a tag, an index, a signature.
    let record = 1 + 1 + 64;
    let head = bytes.len() - 3 * record;
    let with = |records: Vec<Vec<u8>>| {
        let mut changed = bytes[..head].to_vec();
        changed.extend(records.concat());
        Publication::from_bytes(Format::Compact, &keyset, LIMIT, &changed)
    };
    let own: Vec<Vec<u8>> = bytes[head..].chunks(record).map(<[u8]>::to_vec).collect();
    assert!(with(own.clone()).is_ok());
    // An item's record spelled out in full, which has a shorter spelling.
    let mut spelled = own.clone();
    let message = ds
        .iter()
        .map(|d| d.message().clone())
        .find(|m| {
            let index = usize::from(own[0][1]);
            p.claim().parts().items[index].message() == m
        })
        .unwrap();
    let mut full = vec![1];
    full.extend(message.to_bytes());
    full.extend(&own[0][2..]);
    spelled[0] = full;
    assert!(with(spelled).is_err());
    // An index past the items, a tag that isn't one, the same item twice.
    let mut past = own.clone();
    past[0][1] = 200;
    assert!(with(past).is_err());
    let mut tag = own.clone();
    tag[0][0] = 2;
    assert!(with(tag).is_err());
    let mut twice = own.clone();
    twice[1][1] = twice[0][1];
    assert!(with(twice).is_err());
    // Legacy's magic isn't compact's.
    let mut old = bytes.clone();
    old[8] = 2;
    assert!(Publication::from_bytes(Format::Compact, &keyset, LIMIT, &old).is_err());
}

#[test]
fn a_compact_filing_names_each_settled_note_once_and_no_other() {
    let o = open_at(recovery::COMPACT_FROM);
    let keyset = o.base.parts().keyset.clone();
    let (filing, _, _) = settled(&o, 3);
    let bytes = filing.to_bytes(Format::Compact);
    for n in 0..bytes.len() {
        assert!(Filing::from_bytes(Format::Compact, &keyset, LIMIT, &bytes[..n]).is_err());
    }
    // The count of notes after P, one short and one over.
    let publication = filing.publication().to_bytes(Format::Compact);
    let at = F_MAGIC_LEN + 4 + publication.len();
    for count in [2u32, 4] {
        let mut changed = bytes.clone();
        changed[at..at + 4].copy_from_slice(&count.to_be_bytes());
        assert!(Filing::from_bytes(Format::Compact, &keyset, LIMIT, &changed).is_err());
    }
    // A note of the issuer's for another message than its item's.
    let mut swapped = bytes.clone();
    let note = filing.witness().notes[0].to_compact_bytes();
    let other = filing.witness().notes[1].to_compact_bytes();
    let first = bytes
        .windows(note.len())
        .position(|w| w == note.as_slice())
        .unwrap();
    swapped[first..first + note.len()].copy_from_slice(&other);
    assert!(Filing::from_bytes(Format::Compact, &keyset, LIMIT, &swapped).is_err());
}

const F_MAGIC_LEN: usize = 9;

/// A v5 Base's funded filing is compact too, under its graph id: its own
/// magic, the same claim owed.
#[test]
fn a_funded_filing_is_compact_under_a_graph_of_the_compact_format() {
    let issuer = issuer();
    let ds: Vec<_> = (0..4).map(|i| derive(SPEND, &hold(), 4, 24, i)).collect();
    let outputs: Vec<_> = ds.iter().map(funded_out).collect();
    let o = Opened {
        base: funded_base_at(&issuer, &outputs, 16, recovery::COMPACT_FROM),
        issuer,
    };
    let claimed = [ds[0].clone(), ds[1].clone(), ds[3].clone()];
    let p = Publication::sign(
        claim(
            &o,
            funded_items(&ds, &[0, 1, 3]),
            vec![],
            vec![],
            &claimed,
            12,
        ),
        &hold_keys(&claimed),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 12,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: vec![],
        sources: vec![],
        activations: vec![],
        funded: outputs,
    };
    let keyset = o.base.parts().keyset.clone();
    let bytes = Filing::new(p.clone(), witness.clone())
        .unwrap()
        .to_bytes(Format::Compact);
    assert!(bytes.starts_with(b"LICASH-F\x13"));
    let decoded = Filing::from_bytes(Format::Compact, &keyset, LIMIT, &bytes).unwrap();
    assert_eq!(decoded.to_bytes(Format::Compact), bytes);
    assert!(Filing::from_bytes(Format::Legacy, &keyset, LIMIT, &bytes).is_err());
    for n in 0..bytes.len() {
        assert!(Filing::from_bytes(Format::Compact, &keyset, LIMIT, &bytes[..n]).is_err());
    }
    let whole = decide(&o, &request, &p, &witness, &[], None).unwrap();
    assert_eq!((whole.owed, whole.mask, whole.ineligible), (12, 0, None));
}

/// A claim of `count` settled notes of 4 sat, filed under `o`: what the Hub
/// decides it on.
struct Plain {
    request: Request,
    p: Publication,
    witness: Witness,
    notes: Vec<Note>,
    ds: Vec<Derivation>,
}

fn plain(o: &Opened, count: u32) -> Plain {
    let keyset = o.base.parts().keyset.clone();
    let ds: Vec<_> = (0..count)
        .map(|i| derive(SPEND, &hold(), 4, 23, i))
        .collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items = ds.iter().map(settled_item).collect();
    let amount = 4 * count;
    let p = Publication::sign(
        claim(o, items, vec![], vec![], &ds, amount),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: notes.clone(),
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    Plain {
        request,
        p,
        witness,
        notes,
        ds,
    }
}

fn lean_open() -> Opened {
    let issuer = issuer();
    let base = base_at(issuer.keyset().clone(), recovery::LEAN_FROM);
    Opened { issuer, base }
}

/// What the Hub proves of a lean claim, which it flags itself
/// ([`recovery::owed`]), is what the statement decides on its flags
/// ([`recovery::owed_flagged`]), and of a claim all valid, what the same
/// claim is owed under the compact filing, whole.
#[test]
fn a_lean_claim_all_valid_is_owed_what_the_compact_filing_is() {
    let lean = lean_open();
    let compact = Opened {
        issuer: lean.issuer.clone(),
        base: base_at(lean.issuer.keyset().clone(), recovery::COMPACT_FROM),
    };
    assert_eq!(Format::of(&lean.base), Format::Lean);
    assert_eq!(Format::of(&compact.base), Format::Compact);
    let chain = checkpoint_chain();
    let owed = |o: &Opened| {
        let s = plain(o, 8);
        let owners: Vec<_> = (0..2).map(|i| owner(SPEND, 23, i)).collect();
        let payment = spend(o, &s.notes[..2], &owners, vec![bob(8, 0)]);
        let spent = Evidence::Spend {
            signed: payment,
            unlock: None,
        };
        let filing = Filing::new(s.p.clone(), s.witness.clone()).unwrap();
        let bytes = filing.to_bytes(Format::of(&o.base));
        let found = recovery::owed(
            &o.base,
            &s.request,
            &bytes,
            std::slice::from_ref(&spent),
            &chain,
        )
        .unwrap();
        let flagged = recovery::owed_flagged(
            &o.base,
            &s.request,
            &bytes,
            std::slice::from_ref(&spent),
            &chain,
            0,
        )
        .unwrap();
        (found, flagged)
    };
    let (found, flagged) = owed(&lean);
    // Two of eight notes spent: six owed, as under the compact filing.
    assert_eq!((found.owed, found.mask, found.invalid), (24, 0b11, 0));
    assert_eq!(found, flagged);
    let (compact_found, _) = owed(&compact);
    assert_eq!(
        (compact_found.owed, compact_found.mask),
        (found.owed, found.mask)
    );
    // Flags are for a lean filing alone, and for items that are there.
    let s = plain(&compact, 2);
    let bytes = Filing::new(s.p, s.witness)
        .unwrap()
        .to_bytes(Format::Compact);
    assert!(recovery::owed_flagged(&compact.base, &s.request, &bytes, &[], &chain, 1).is_err());
}

/// A note the issuer did not sign, or a signature that is not its hold key's,
/// is worth nothing in a lean claim, and the rest of the claim is owed: the
/// Hub flags it, and proves it. Under the compact filing it voids the whole
/// claim. Unflagged, it is taken as valid, which is the Hub's loss alone, and
/// a flag on a valid item is no proof.
#[test]
fn an_invalid_item_of_a_lean_claim_is_worth_nothing_and_the_rest_is_owed() {
    let o = lean_open();
    let chain = checkpoint_chain();
    let s = plain(&o, 4);
    let bytes = Filing::new(s.p.clone(), s.witness.clone())
        .unwrap()
        .to_bytes(Format::Lean);
    let owed = |bytes: &[u8], flags: Option<u64>| match flags {
        None => recovery::owed(&o.base, &s.request, bytes, &[], &chain),
        Some(flags) => recovery::owed_flagged(&o.base, &s.request, bytes, &[], &chain, flags),
    };
    assert_eq!(owed(&bytes, None).unwrap().owed, 16);

    // The second note's proof of issuance forged.
    let tail = s.notes[1].to_compact_bytes();
    let mut bad = tail.clone();
    // The context, the index, the issuance's tag and `U`, then a byte of `V′`.
    bad[32 + 4 + 1 + 33 + 20] ^= 1;
    let forged_note = swap(&bytes, &tail, &bad);
    let found = owed(&forged_note, None).unwrap();
    assert_eq!((found.owed, found.invalid, found.mask), (12, 0b10, 0));
    assert!(found.ineligible.is_none());
    // As the statement decides on what the Hub flags.
    assert_eq!(owed(&forged_note, Some(0b10)).unwrap(), found);
    // Unflagged, the note is taken as valid: the whole claim.
    assert_eq!(owed(&forged_note, Some(0)).unwrap().owed, 16);
    // A flag on what is valid, or beyond the claim, is no proof.
    assert!(owed(&forged_note, Some(0b11)).is_err());
    assert!(owed(&forged_note, Some(0b1_0000)).is_err());
    assert!(owed(&bytes, Some(0b1)).is_err());

    // The third item's hold signature not its note's.
    let sig =
        s.p.envelope()
            .records()
            .iter()
            .find(|r| &r.message == s.ds[2].message())
            .unwrap();
    let forged_hold = flip(&bytes, &sig.sig.0);
    let found = owed(&forged_hold, None).unwrap();
    assert_eq!((found.owed, found.invalid), (12, 0b100));
    assert_eq!(owed(&forged_hold, Some(0b100)).unwrap(), found);
    assert_eq!(owed(&forged_hold, Some(0)).unwrap().owed, 16);

    // Both, as the claim of a holder who cannot be trusted with any.
    let both = flip(&forged_note, &sig.sig.0);
    assert_eq!(owed(&both, None).unwrap().owed, 8);

    // Under the compact filing, the same forgery voids the whole claim.
    let compact = Opened {
        issuer: o.issuer.clone(),
        base: base_at(o.issuer.keyset().clone(), recovery::COMPACT_FROM),
    };
    let s = plain(&compact, 4);
    let bytes = Filing::new(s.p, s.witness.clone())
        .unwrap()
        .to_bytes(Format::Compact);
    let tail = s.notes[1].to_compact_bytes();
    let mut bad = tail.clone();
    bad[32 + 4 + 1 + 33 + 20] ^= 1;
    let forged = swap(&bytes, &tail, &bad);
    let whole = recovery::owed(&compact.base, &s.request, &forged, &[], &chain).unwrap();
    assert_eq!(whole.owed, 0);
    assert!(whole.ineligible.is_some());
}

/// A claim of the most items voids, flags and values its last items as its
/// first: what the Hub voids and flags are bit masks of the items, which
/// reach past the 32nd.
#[test]
fn the_items_past_the_thirty_second_are_voided_and_flagged_as_the_first() {
    let o = lean_open();
    let chain = checkpoint_chain();
    let most = licash::claim::MAX_ITEMS;
    assert!(most > 32);
    let s = plain(&o, most as u32);
    let bytes = Filing::new(s.p.clone(), s.witness.clone())
        .unwrap()
        .to_bytes(Format::Lean);
    let owed = |bytes: &[u8], flags: Option<u64>, evidence: &[Evidence]| match flags {
        None => recovery::owed(&o.base, &s.request, bytes, evidence, &chain),
        Some(flags) => recovery::owed_flagged(&o.base, &s.request, bytes, evidence, &chain, flags),
    };
    let last = 1u64 << (most - 1);
    // Two of the last notes spent: the claim is owed the others.
    let owners: Vec<_> = (most - 2..most)
        .map(|i| owner(SPEND, 23, i as u32))
        .collect();
    let spent = Evidence::Spend {
        signed: spend(&o, &s.notes[most - 2..], &owners, vec![bob(8, 0)]),
        unlock: None,
    };
    let voided = owed(&bytes, None, std::slice::from_ref(&spent)).unwrap();
    assert_eq!(
        (voided.owed, voided.mask, voided.invalid),
        (4 * (most as u32 - 2), 3 * (last >> 1), 0)
    );
    assert_eq!(
        owed(&bytes, Some(0), std::slice::from_ref(&spent)).unwrap(),
        voided
    );
    // The last note forged: flagged by the Hub, worth nothing.
    let tail = s.notes[most - 1].to_compact_bytes();
    let mut bad = tail.clone();
    bad[32 + 4 + 1 + 33 + 20] ^= 1;
    let forged = swap(&bytes, &tail, &bad);
    let found = owed(&forged, None, &[]).unwrap();
    assert_eq!((found.owed, found.invalid), (4 * (most as u32 - 1), last));
    assert_eq!(owed(&forged, Some(last), &[]).unwrap(), found);
    assert_eq!(owed(&forged, Some(0), &[]).unwrap().owed, 4 * most as u32);
    // A flag on a valid item is no proof.
    assert!(owed(&forged, Some(last | 1), &[]).is_err());
}

/// Her claim of a contract made again in place of one she made before (a
/// cooperative close's, never published, say): from graph id 12 on, the
/// one before, of the same contract, voids none of her notes; before it,
/// it voids those both hold, as any other claim does. A claim of another
/// contract voids them under either. Graph id 13, which only names the
/// note format v3, is judged as 12.
#[test]
fn a_claim_of_the_same_contract_voids_her_notes_only_before_graph_id_12() {
    assert!(recovery::chained(recovery::BOUND_BASE_FROM));
    let ids = [
        recovery::OWN_CLAIMS_FROM - 1,
        recovery::OWN_CLAIMS_FROM,
        recovery::BOUND_BASE_FROM,
    ];
    for id in ids {
        let o = open_at(id);
        let keyset = o.base.parts().keyset.clone();
        let ds: Vec<_> = (0..2).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
        let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
        let items = |ds: &[Derivation]| -> Vec<Item> { ds.iter().map(settled_item).collect() };
        let first = Publication::sign(
            claim(&o, items(&ds[..1]), vec![], vec![], &ds[..1], 4),
            &hold_keys(&ds[..1]),
            LIMIT,
        )
        .unwrap();
        let p = Publication::sign(
            claim(&o, items(&ds), vec![], vec![], &ds, 8),
            &hold_keys(&ds),
            LIMIT,
        )
        .unwrap();
        let request = Request {
            amount: 8,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes,
            sources: vec![],
            activations: vec![],
            funded: vec![],
        };
        assert_eq!(
            decide(&o, &request, &p, &witness, &[], None).unwrap().owed,
            8
        );
        let context = *first.envelope().context();
        assert!(context.base == p.envelope().context().base);
        assert!(context.deposit == p.envelope().context().deposit);
        let record = first.envelope().records()[0].clone();
        let own = Evidence::SecondClaim {
            context,
            record: record.clone(),
        };
        let decided = decide(&o, &request, &p, &witness, &[own], None);
        match recovery::own_claims_void(id) {
            true => assert_eq!(decided.unwrap().owed, 4, "{id}"),
            false => assert!(decided.is_err(), "{id}"),
        }
        // Another contract's claim of the same note voids it under both.
        let other = hold::Context {
            base: [1; 32],
            ..context
        };
        let record = hold::Envelope::sign(other, &hold_keys(&ds[..1]), LIMIT)
            .unwrap()
            .records()[0]
            .clone();
        let elsewhere = Evidence::SecondClaim {
            context: other,
            record,
        };
        let decided = decide(&o, &request, &p, &witness, &[elsewhere], None);
        assert_eq!(decided.unwrap().owed, 4, "{id}");
    }
}

/// The Hub reads a lean filing with [`recovery::named`] exactly as its
/// statement does: one item that is not valid, which the strict decoding
/// refuses the whole filing for, leaves it the claim to find its evidence
/// against and the notes she signed for to retire. A hold signature that
/// does not verify retires nothing: its note is not hers to give up.
#[test]
fn the_hub_reads_a_lean_filing_of_an_invalid_item_as_its_statement_does() {
    let o = lean_open();
    let chain = checkpoint_chain();
    let keyset = o.base.parts().keyset.clone();
    let s = plain(&o, 4);
    let bytes = Filing::new(s.p.clone(), s.witness.clone())
        .unwrap()
        .to_bytes(Format::Lean);
    let ys = |named: &recovery::Named| -> Vec<licash::note::Message> {
        let held = named.held();
        assert!(held.context() == &named.claim().hold_context());
        for record in held.records() {
            let digest = held.context().signing_digest(&record.message);
            crypto::schnorr_verify(record.message.hold(), &digest, &record.sig).unwrap();
        }
        (held.records().iter()).map(|r| r.message.clone()).collect()
    };
    let all: Vec<licash::note::Message> = (s.p.envelope().records().iter())
        .map(|r| r.message.clone())
        .collect();

    // All valid: every note, as the strict decoding names them.
    let named = recovery::named(&o.base, &bytes).unwrap();
    assert_eq!(named.claim().digest(), s.p.claim().digest());
    assert_eq!(ys(&named), all);
    let strict = Filing::from_bytes(Format::Lean, &keyset, LIMIT, &bytes).unwrap();
    assert_eq!(
        ys(&named).len(),
        strict.publication().held().records().len()
    );

    // A note never issued, signed for by its hold key: the strict decoding
    // has no filing, the statement a claim owed less, and the Hub that
    // claim, with every note she signed for, the forged one too.
    let tail = s.notes[1].to_compact_bytes();
    let mut bad = tail.clone();
    bad[32 + 4 + 1 + 33 + 20] ^= 1;
    let forged_note = swap(&bytes, &tail, &bad);
    assert!(Filing::from_bytes(Format::Lean, &keyset, LIMIT, &forged_note).is_err());
    let found = recovery::owed(&o.base, &s.request, &forged_note, &[], &chain).unwrap();
    assert_eq!(
        (found.owed, found.invalid, found.ineligible),
        (12, 0b10, None)
    );
    let named = recovery::named(&o.base, &forged_note).unwrap();
    assert_eq!(named.claim().digest(), s.p.claim().digest());
    assert_eq!(ys(&named), all);

    // A hold signature that is not its note's: that note is not held, the
    // others are.
    let unsigned = s.ds[2].message();
    let sig = (s.p.envelope().records().iter())
        .find(|r| &r.message == unsigned)
        .unwrap();
    let forged_hold = flip(&bytes, &sig.sig.0);
    assert!(Filing::from_bytes(Format::Lean, &keyset, LIMIT, &forged_hold).is_err());
    let named = recovery::named(&o.base, &forged_hold).unwrap();
    let left: Vec<licash::note::Message> =
        (all.iter()).filter(|y| *y != unsigned).cloned().collect();
    assert_eq!(ys(&named), left);
    assert_eq!(left.len(), 3);

    // Whatever byte of the filing is changed, a claim the statement
    // decides on is one the Hub reads.
    let two = plain(&o, 2);
    let small = Filing::new(two.p.clone(), two.witness.clone())
        .unwrap()
        .to_bytes(Format::Lean);
    for at in 0..small.len() {
        let mut changed = small.clone();
        changed[at] ^= 1;
        let owed = recovery::owed(&o.base, &two.request, &changed, &[], &chain).unwrap();
        let named = recovery::named(&o.base, &changed);
        assert!(owed.ineligible.is_some() || named.is_ok(), "byte {at}");
        if let Ok(named) = named {
            ys(&named);
        }
    }

    // Under the compact filing nothing is skipped: the forgery is no
    // filing to either, and a valid one names all its notes.
    let compact = Opened {
        issuer: o.issuer.clone(),
        base: base_at(o.issuer.keyset().clone(), recovery::COMPACT_FROM),
    };
    let s = plain(&compact, 4);
    let bytes = Filing::new(s.p.clone(), s.witness.clone())
        .unwrap()
        .to_bytes(Format::Compact);
    let named = recovery::named(&compact.base, &bytes).unwrap();
    assert_eq!(named.held().records().len(), 4);
    let sig = &s.p.envelope().records()[0].sig.0;
    assert!(recovery::named(&compact.base, &flip(&bytes, sig)).is_err());
    let tail = s.notes[1].to_compact_bytes();
    let mut bad = tail.clone();
    bad[32 + 4 + 1 + 33 + 20] ^= 1;
    assert!(recovery::named(&compact.base, &swap(&bytes, &tail, &bad)).is_err());
}

/// A lean claim of the refund of a lock of her own note that the Hub never
/// served, that note's hold signature not its key's: the statement verifies
/// no hold signature of a lock's inputs, so the refund is owed and no flag
/// says otherwise. The Hub reads the lock itself in her filing, signed by
/// the note's owner, and it is evidence of the note spent against any
/// claim of it: the note is not paid for twice, nor left hers to spend.
#[test]
fn a_lock_a_lean_filing_shows_voids_any_other_claim_of_its_inputs() {
    let issuer = issuer();
    let o = Opened {
        base: base_at(issuer.keyset().clone(), recovery::LEAN_FROM),
        issuer,
    };
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    // Seven blocks: the lock expired at 4, 3 deep at 7.
    let (chain, _) = activated_chain_at(1);
    let own = derive(SPEND, &hold, 4, 23, 40);
    let own_note = mint(&o.issuer, &keyset, &own);
    let refund = derive(SPEND, &hold, 4, 67, 0);
    let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
    let lock = timed_lock(terms(), vec![outd(&refund)]).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&own_note),
        point(47),
        vec![outd(&carol)],
        Some(lock),
    )
    .unwrap();
    let own_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&own_note),
        Authorization::Plain,
        &[owner(SPEND, 23, 40)],
    )
    .unwrap();
    let own_id = own_signed.proposal().id();
    let owner_sig = own_signed.signatures()[0].0;
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let settled_note = mint(&o.issuer, &keyset, &settled);
    // The claim of a settled note and of the lock's refund as the note of
    // `refunded`, filed.
    let file = |refunded: &Derivation| {
        let items = vec![
            settled_item(&settled),
            Item::Pending {
                message: refunded.message().clone(),
                source: own_id,
                branch: Branch::Refund,
                index: 0,
                amount: refunded.amount(),
                blinding: refunded.blinding(),
                preimage: None,
            },
        ];
        let sources = vec![Source::OwnInputs {
            id: own_id,
            inputs: vec![own_note.message().clone()],
            terms: terms().into(),
        }];
        let signers = [settled.clone(), refunded.clone(), own.clone()];
        let unsigned = claim(&o, items, sources, vec![], &signers, 8);
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let witness = Witness {
            notes: vec![settled_note.clone()],
            sources: vec![SourceWitness::Signed {
                signed: own_signed.clone(),
                notes: vec![own_note.clone()],
            }],
            activations: vec![],
            funded: vec![],
        };
        let bytes = Filing::new(p.clone(), witness)
            .unwrap()
            .to_bytes(Format::Lean);
        (p, bytes)
    };
    let sig_of = |p: &Publication, d: &Derivation| {
        let record = (p.envelope().records().iter()).find(|r| &r.message == d.message());
        record.unwrap().sig.0
    };
    let (p, bytes) = file(&refund);
    let request = Request {
        amount: 8,
        claim_digest: *p.claim().digest(),
    };
    let y = own.message().clone();
    let held = |named: &recovery::Named| -> Vec<licash::note::Message> {
        (named.held().records().iter())
            .map(|r| r.message.clone())
            .collect()
    };

    // Signed for by all three, as a wallet files it: all held, and no
    // lock to show for an input, each given up by its hold key.
    let named = recovery::named(&o.base, &bytes).unwrap();
    assert_eq!(held(&named).len(), 3);
    assert!(named.locks().is_empty());

    // The input's hold signature forged: the statement owes the refund all
    // the same, and takes no flag against it.
    let forged = flip(&bytes, &sig_of(&p, &own));
    let found = recovery::owed(&o.base, &request, &forged, &[], &chain).unwrap();
    assert_eq!((found.owed, found.invalid, found.ineligible), (8, 0, None));
    for flags in [0b01, 0b10, 0b11] {
        assert!(recovery::owed_flagged(&o.base, &request, &forged, &[], &chain, flags).is_err());
    }
    // The Hub does not hold the input by its hold key, and holds it by the
    // lock, which its owner signed.
    let named = recovery::named(&o.base, &forged).unwrap();
    assert!(!held(&named).contains(&y));
    assert_eq!(held(&named).len(), 2);
    let [lock] = named.locks() else {
        panic!("the lock her filing shows")
    };
    assert!(recovery::voids_note(&keyset, own.message(), lock).unwrap());
    // Against this claim itself it voids nothing: its refund is owed once.
    assert!(recovery::owed(
        &o.base,
        &request,
        &forged,
        std::slice::from_ref(lock),
        &chain
    )
    .is_err());

    // Her claim of the same note in another contract, settled: the lock
    // voids it, through the codec the Hub pins its evidence with.
    let other = Opened {
        issuer: o.issuer.clone(),
        base: base_at(keyset.clone(), recovery::OWN_CLAIMS_FROM),
    };
    let twice = [settled.clone(), own.clone()];
    let items = (twice.iter()).map(settled_item).collect();
    let again = Publication::sign(
        claim(&other, items, vec![], vec![], &twice, 8),
        &hold_keys(&twice),
        LIMIT,
    )
    .unwrap();
    let again_request = Request {
        amount: 8,
        claim_digest: *again.claim().digest(),
    };
    let again_witness = Witness {
        notes: twice.iter().map(|d| mint(&o.issuer, &keyset, d)).collect(),
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let cited = recovery::evidence_from_bytes(
        &keyset,
        licash::recovery::WIDE_FROM,
        &recovery::evidence_to_bytes(named.locks()),
    )
    .unwrap();
    let whole = decide(&other, &again_request, &again, &again_witness, &[], None).unwrap();
    assert_eq!(whole.owed, 8);
    let less = decide(&other, &again_request, &again, &again_witness, &cited, None).unwrap();
    let at = (again.claim().parts().items.iter())
        .position(|i| i.message() == own.message())
        .unwrap();
    assert_eq!((less.owed, less.mask), (4, 1 << at));

    // The refund not signed for either: an item not valid, worth nothing,
    // and no refund of hers that would give the lock's input up.
    let unheld = flip(&forged, &sig_of(&p, &refund));
    let found = recovery::owed(&o.base, &request, &unheld, &[], &chain).unwrap();
    assert_eq!(
        (found.owed, found.invalid, found.ineligible),
        (4, 0b10, None)
    );
    let named = recovery::named(&o.base, &unheld).unwrap();
    assert_eq!(held(&named).len(), 1);
    assert!(named.locks().is_empty());

    // Who holds the lock and is not its refund's, as its payee: she names
    // a note of her own as the refund, signs for it, and cannot sign for
    // the input. It opens no output of the lock, her claim is owed
    // nothing, and the lock shown gives up no note of its payer's.
    let hers = derive(SPEND, &hold, 4, 71, 0);
    let (theirs, bytes_of_theirs) = file(&hers);
    let grief = flip(&bytes_of_theirs, &sig_of(&theirs, &own));
    let theirs_request = Request {
        amount: 8,
        claim_digest: *theirs.claim().digest(),
    };
    let found = recovery::owed(&o.base, &theirs_request, &grief, &[], &chain).unwrap();
    assert!(found.owed == 0 && found.ineligible.is_some());
    let named = recovery::named(&o.base, &grief).unwrap();
    assert_eq!(held(&named).len(), 2);
    assert!(named.locks().is_empty());

    // A lock of a note never issued is no filing either: its outputs
    // stand on nothing.
    let tail = own_note.to_compact_bytes();
    let mut bad = tail.clone();
    bad[32 + 4 + 1 + 33 + 20] ^= 1;
    let unissued = swap(&forged, &tail, &bad);
    assert!(recovery::named(&o.base, &unissued).is_err());
    let none = recovery::owed(&o.base, &request, &unissued, &[], &chain).unwrap();
    assert!(none.owed == 0 && none.ineligible.is_some());

    // A lock its inputs' owners did not sign is no filing, to the Hub as
    // to its statement: who names a note signs nothing for its owner.
    let unsigned = flip(&forged, &owner_sig);
    assert!(recovery::named(&o.base, &unsigned).is_err());
    let none = recovery::owed(&o.base, &request, &unsigned, &[], &chain).unwrap();
    assert!(none.owed == 0 && none.ineligible.is_some());
}

/// Every spend a proposal may be is evidence every Base's statement reads:
/// the most inputs and outputs, granted, decode under the fewest notes a
/// Base admits, and a proposal of one more input or output is none. A hub
/// retiring the notes of a spend its statement cannot read would answer
/// nothing to a claim of one, and her timeout pay her for it.
#[test]
fn the_largest_spend_a_proposal_may_be_is_evidence_under_every_base() {
    use licash::spend::{MAX_INPUTS, MAX_OUTPUTS};
    let o = open_with(7);
    let keyset = o.base.parts().keyset.clone();
    let ds: Vec<_> = (0..MAX_INPUTS as u32)
        .map(|i| derive(SPEND, &hold(), 2, 23, i))
        .collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let owners: Vec<_> = (0..MAX_INPUTS as u32)
        .map(|i| owner(SPEND, 23, i))
        .collect();
    let to = |n: usize| (0..n as u32).map(|i| bob(1, i)).collect::<Vec<_>>();
    let spend = |outputs: usize| {
        let body = proposal(&keyset, &notes, point(43), to(outputs), None).unwrap();
        let prepared = PreparedGrant::new(&o.issuer, &body).unwrap();
        let signed = sign_with(
            &keyset,
            body,
            &notes,
            Authorization::Granted(Box::new(prepared.offer())),
            &owners,
        )
        .unwrap();
        assert!(signed.to_bytes().len() <= recovery::MAX_PUBLICATION_BYTES);
        let unlock = prepared.release(&keyset, &signed).unwrap();
        [Evidence::Spend {
            signed,
            unlock: Some(unlock),
        }]
    };
    let (wide, graph) = (spend(MAX_OUTPUTS), licash::recovery::WIDE_FROM);
    let read = evidence_from_bytes(&keyset, graph, &evidence_to_bytes(&wide)).unwrap();
    assert_eq!(read.len(), 1);

    // A contract of a graph before it reads no more than 16 outputs.
    let legacy = licash::spend::LEGACY_MAX_OUTPUTS;
    assert!(evidence_from_bytes(&keyset, graph - 1, &evidence_to_bytes(&wide)).is_err());
    let one_more = spend(legacy + 1);
    assert!(evidence_from_bytes(&keyset, graph - 1, &evidence_to_bytes(&one_more)).is_err());
    assert!(evidence_from_bytes(&keyset, graph, &evidence_to_bytes(&one_more)).is_ok());
    let most = spend(legacy);
    assert!(evidence_from_bytes(&keyset, graph - 1, &evidence_to_bytes(&most)).is_ok());

    // One more output, or one more input, is no proposal.
    assert!(proposal(&keyset, &notes, point(43), to(MAX_OUTPUTS + 1), None).is_err());
    let mut more = notes.clone();
    more.push(mint(&o.issuer, &keyset, &derive(SPEND, &hold(), 2, 23, 99)));
    let balanced: Vec<_> = (0..MAX_OUTPUTS as u32).map(|i| bob(2, i)).collect();
    assert!(proposal(&keyset, &more, point(43), balanced.clone(), None).is_err());
    assert!(proposal(&keyset, &more[1..], point(43), balanced, None).is_ok());
    // Nor a lock of one more refund output.
    let refund = timed_lock(terms(), to(MAX_OUTPUTS + 1));
    assert!(refund.is_err());
    assert!(timed_lock(terms(), to(MAX_OUTPUTS)).is_ok());
}

/// A spend cited by the signatures of the inputs a claim relies on decides
/// exactly as the spend whole, and costs what the claim names: the Hub's
/// way to cite ([`recovery::cite`]).
#[test]
fn a_spend_cited_by_its_signatures_decides_as_the_spend_whole() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    // Alice paid Bob 4 of her two notes, keeping a change of 4; her third
    // note she spent with a stranger's 15 others, the Hub says.
    let a: Vec<_> = (0..3).map(|i| derive(SPEND, &hold, 4, 23, i)).collect();
    let notes: Vec<_> = a.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let change = derive(SPEND, &hold, 4, 71, 0);
    let paid = spend(
        &o,
        &notes[..2],
        &[owner(SPEND, 23, 0), owner(SPEND, 23, 1)],
        vec![bob(4, 0), outd(&change)],
    );
    let id = paid.proposal().id();
    let strangers: Vec<_> = (0..15).map(|i| derive(SPEND, &hold, 4, 37, i)).collect();
    let mut mixed_notes: Vec<_> = strangers
        .iter()
        .map(|d| mint(&o.issuer, &keyset, d))
        .collect();
    mixed_notes.insert(9, notes[2].clone());
    let mut owners: Vec<_> = (0..15).map(|i| owner(SPEND, 37, i)).collect();
    owners.insert(9, owner(SPEND, 23, 2));
    let mixed = spend(
        &o,
        &mixed_notes,
        &owners,
        (0..16).map(|i| bob(4, 10 + i)).collect(),
    );
    let items = vec![
        settled_item(&a[0]),
        settled_item(&a[1]),
        settled_item(&a[2]),
        Item::Pending {
            message: change.message().clone(),
            source: id,
            branch: Branch::Pay,
            index: 1,
            amount: change.amount(),
            blinding: change.blinding(),
            preimage: None,
        },
    ];
    let mut inputs: Vec<_> = (notes[..2].iter()).map(|n| n.message().clone()).collect();
    inputs.sort_unstable();
    let sources = vec![Source::Plain { id, inputs }];
    let held: Vec<_> = a.iter().cloned().chain([change.clone()]).collect();
    let unsigned = claim(&o, items, sources, vec![], &held, 12);
    let p = Publication::sign(unsigned.clone(), &hold_keys(&held), LIMIT).unwrap();
    let request = Request {
        amount: 12,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: notes.clone(),
        sources: vec![SourceWitness::Signed {
            signed: paid.clone(),
            notes: vec![],
        }],
        activations: vec![],
        funded: vec![],
    };
    let owed = |e: &[Evidence]| decide(&o, &request, &p, &witness, e, None);
    let whole = |signed: &SignedProposal, _notes: &[Note]| Evidence::Spend {
        signed: signed.clone(),
        unlock: None,
    };
    let relied = |e: &Evidence| match e {
        Evidence::Signed { signers, grant, .. } => {
            assert!(grant.is_none());
            signers.iter().map(|(i, _)| *i).collect::<Vec<_>>()
        }
        _ => panic!("cited by its signatures"),
    };

    // The mixed spend: the one input of Alice's, whatever else it took.
    let spent = whole(&mixed, &mixed_notes);
    let cited = recovery::cite(&unsigned, spent.clone()).unwrap();
    assert_eq!(relied(&cited), [9]);
    let (by_whole, by_sig) = (
        owed(std::slice::from_ref(&spent)).unwrap(),
        owed(std::slice::from_ref(&cited)).unwrap(),
    );
    assert_eq!((by_sig.mask, by_sig.owed), (0b0100, 8));
    assert_eq!((by_whole.mask, by_whole.owed), (by_sig.mask, by_sig.owed));
    let bytes = evidence_to_bytes(std::slice::from_ref(&cited));
    // Its other inputs' signatures are not carried.
    assert!(bytes.len() < evidence_to_bytes(std::slice::from_ref(&spent)).len());
    let read = evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &bytes).unwrap();
    assert_eq!(evidence_to_bytes(&read), bytes);
    assert_eq!(owed(&read).unwrap().mask, 0b0100);

    // Her own payment, a Plain source she names: executed whole, so every
    // input of it is relied on, and its change is owed by fallback.
    let executed = recovery::cite(&unsigned, whole(&paid, &notes[..2])).unwrap();
    assert_eq!(relied(&executed), [0, 1]);
    let c = owed(std::slice::from_ref(&executed)).unwrap();
    assert_eq!((c.mask, c.owed), {
        let w = owed(&[whole(&paid, &notes[..2])]).unwrap();
        (w.mask, w.owed)
    });
    assert_eq!(c.mask, 0b0011);
    // By a part of its inputs it executes nothing: refused.
    let part = recovery::by_signature(&paid, None, &[0].into()).unwrap();
    assert!(owed(&[part]).is_err());

    // A spend of nothing she names keeps one signature, and voids nothing.
    let elsewhere = spend(&o, &mixed_notes[..1], &owners[..1], vec![bob(4, 40)]);
    let unrelated = recovery::cite(&unsigned, whole(&elsewhere, &mixed_notes[..1])).unwrap();
    assert_eq!(relied(&unrelated), [0]);
    assert!(owed(&[unrelated]).is_err());

    // Evidence the statement refuses, however it is framed.
    let Evidence::Signed { body, signers, .. } = &cited else {
        unreachable!()
    };
    let refused = |body: Vec<u8>, signers: Vec<(u32, crypto::Signature)>, grant| {
        owed(&[Evidence::Signed {
            body,
            signers,
            grant,
        }])
    };
    // No signature, a signature moved to another input, or signers out of
    // order or repeated.
    assert!(refused(body.clone(), vec![], None).is_err());
    assert!(refused(body.clone(), vec![(8, signers[0].1)], None).is_err());
    let two = recovery::by_signature(&mixed, None, &[3, 9].into()).unwrap();
    let Evidence::Signed { signers: both, .. } = &two else {
        unreachable!()
    };
    assert_eq!(owed(std::slice::from_ref(&two)).unwrap().mask, 0b0100);
    assert!(refused(body.clone(), vec![both[1], both[0]], None).is_err());
    assert!(refused(body.clone(), vec![both[1], both[1]], None).is_err());
    // An input index the body has not.
    assert!(refused(body.clone(), vec![(16, signers[0].1)], None).is_err());
    // A body changed anywhere is another spend, which she did not sign;
    // one of another keyset or framing is not read.
    for at in [0, 20, body.len() / 2, body.len() - 1] {
        let mut changed = body.clone();
        changed[at] ^= 1;
        assert!(
            refused(changed, signers.clone(), None).is_err(),
            "byte {at}"
        );
    }
    let mut long = body.clone();
    long.resize(licash::spend::MAX_BODY_BYTES + 1, 0);
    assert!(refused(long, signers.clone(), None).is_err());
    // A plain spend cited with an unlock is a granted one she never signed.
    let head = licash::authorization::GrantHead {
        unlock_key: point(5),
        rest: [0; 32],
    };
    let five = crypto::ScalarBytes::from_scalar(&Scalar::from(5u64)).0;
    assert!(refused(body.clone(), signers.clone(), Some((head, five))).is_err());
    assert!(recovery::by_signature(&mixed, Some(five), &[9].into()).is_err());
}

/// A granted spend cited by its signatures voids under its released unlock
/// alone, and discloses it: one equation, whatever its packets.
#[test]
fn a_granted_spend_cited_by_its_signatures_voids_only_with_its_unlock() {
    let w = withheld();
    let keyset = w.o.base.parts().keyset.clone();
    let owed = |e: &[Evidence]| decide(&w.o, &w.request, &w.publication, &w.witness, e, None);
    let spend = |unlock| Evidence::Spend {
        signed: w.signed.clone(),
        unlock,
    };
    let cited = recovery::cite(w.publication.claim(), spend(Some(w.unlock))).unwrap();
    let Evidence::Signed {
        body,
        signers,
        grant: Some((head, unlock)),
    } = &cited
    else {
        panic!("cited by its signatures, with its grant");
    };
    assert_eq!(*unlock, w.unlock);
    let c = owed(std::slice::from_ref(&cited)).unwrap();
    assert_eq!((c.mask, c.owed), (1, 78));
    let posted = disclosures(std::slice::from_ref(&cited)).unwrap();
    assert_eq!(posted, disclosures(&[spend(Some(w.unlock))]).unwrap());
    assert_eq!(c.disclosures, posted);
    let bytes = evidence_to_bytes(std::slice::from_ref(&cited));
    assert_eq!(
        evidence_to_bytes(
            &evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &bytes).unwrap()
        ),
        bytes
    );
    // Without its unlock it is no evidence, nor with another, nor as plain.
    assert!(recovery::cite(w.publication.claim(), spend(None)).is_err());
    let with = |grant| {
        owed(&[Evidence::Signed {
            body: body.clone(),
            signers: signers.clone(),
            grant,
        }])
    };
    assert!(with(None).is_err());
    let other = crypto::ScalarBytes::from_scalar(&Scalar::from(5u64)).0;
    assert!(with(Some((*head, other))).is_err());
    assert!(with(Some((*head, [0; 32]))).is_err());
    // Nor under another head: what the owners signed is the grant's.
    let mut forged = *head;
    forged.rest[0] ^= 1;
    assert!(with(Some((forged, *unlock))).is_err());
    let rekeyed = licash::authorization::GrantHead {
        unlock_key: point(5),
        rest: head.rest,
    };
    assert!(with(Some((rekeyed, other))).is_err());
    // Two unlocks cited of one spend: refused, so that none is kept back.
    let twice = [
        cited.clone(),
        Evidence::Signed {
            body: body.clone(),
            signers: signers.clone(),
            grant: Some((*head, other)),
        },
    ];
    assert!(disclosures(&twice).is_err());
    assert!(disclosures(&[cited.clone(), cited.clone()]).is_ok());
    // Nor with a preimage of the same source.
    let preimage = Evidence::PayPreimage {
        source: w.signed.proposal().id(),
        preimage: [5; 32],
    };
    assert!(disclosures(&[cited, preimage]).is_err());
}

/// Each note a spend is read with is verified once, with the spend, and
/// still verified: evidence or a filing of a note whose issuance does not
/// verify is no evidence and no filing. A spend made or read verified is
/// not verified again where it is relied on, only matched to the keyset
/// and the notes it is relied on with.
#[test]
fn a_spend_read_as_evidence_and_a_note_filed_are_verified_and_still_verified() {
    let w = withheld();
    let keyset = w.o.base.parts().keyset.clone();
    let spend = Evidence::Spend {
        signed: w.signed.clone(),
        unlock: Some(w.unlock),
    };
    let bytes = evidence_to_bytes(std::slice::from_ref(&spend));
    evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &bytes).unwrap();
    // Any byte of the signed spend changed makes the evidence none: its
    // owners' signatures are checked as it is read.
    let signed = w.signed.to_bytes();
    let at = (0..bytes.len() - signed.len())
        .find(|&i| bytes[i..i + signed.len()] == signed[..])
        .unwrap();
    for i in (0..signed.len()).step_by(7) {
        let mut changed = bytes.clone();
        changed[at + i] ^= 1;
        assert!(
            evidence_from_bytes(&keyset, licash::recovery::WIDE_FROM, &changed).is_err(),
            "byte {i}"
        );
    }
    // Relied on, a spend is of its keyset, and names the inputs it spent.
    assert_eq!(w.signed.proposal().inputs(), [w.note.message().clone()]);
    let other = IssuerKeys::random().keyset().clone();
    assert!(evidence_from_bytes(&other, licash::recovery::WIDE_FROM, &bytes).is_err());
    assert!(recovery::voids_note(&keyset, w.note.message(), &spend).unwrap());
    let stranger = derive(SPEND, &hold(), 128, 23, 1);
    assert!(!recovery::voids_note(&keyset, stranger.message(), &spend).unwrap());
    assert!(recovery::voids_note(&other, w.note.message(), &spend).is_err());

    // A note filed that is changed so that it is no note of the keyset,
    // though it decodes, leaves the claim of it owed nothing.
    let format = Format::of(&w.o.base);
    let filing = Filing::new(w.publication.clone(), w.witness.clone())
        .unwrap()
        .to_bytes(format);
    assert_eq!(
        decide(&w.o, &w.request, &w.publication, &w.witness, &[], None)
            .unwrap()
            .owed,
        128
    );
    let note = if format.compact() {
        w.note.to_compact_bytes()
    } else {
        w.note.to_bytes()
    };
    let at = (0..filing.len() - note.len())
        .rev()
        .find(|&i| filing[i..i + note.len()] == note[..])
        .unwrap();
    let chain = checkpoint_chain();
    for i in (0..note.len()).step_by(5) {
        let mut changed = filing.clone();
        changed[at + i] ^= 1;
        let read = recovery::owed(&w.o.base, &w.request, &changed, &[], &chain);
        assert!(
            read.as_ref().map_or(true, |o| o.owed == 0),
            "byte {i}: {:?}",
            read.map(|o| (o.owed, o.mask, o.ineligible))
        );
    }
}

// ----- amounts the statement cannot see -----

/// A refund that commits to more than the lock's inputs held, of a lock the
/// Hub never saw: the statement sees no input amount in the spend, so what
/// the refund gives back is capped at what the claim shows of the inputs,
/// less the branch's fee.
#[test]
fn an_unseen_locks_refund_is_owed_at_most_its_inputs_less_its_fee() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (chain, _) = activated_chain_at(1);
    for (fee_sats, owed) in [(0, 16 + 4), (1, 16 + 3), (4, 16), (9, 16)] {
        // Her own note of 4 sats, locked to Carol, whose refund output
        // commits to 40.
        let own = derive(SPEND, &hold, 4, 23, 40);
        let own_note = mint(&o.issuer, &keyset, &own);
        let refund = derive(SPEND, &hold, 40, 67, 0);
        let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
        let lock = TimedLock::new(terms(), vec![outd(&refund)], Msat::sats(fee_sats)).unwrap();
        let body = proposal(
            &keyset,
            std::slice::from_ref(&own_note),
            point(47),
            vec![outd(&carol)],
            Some(lock),
        )
        .unwrap();
        let own_signed = sign_with(
            &keyset,
            body,
            std::slice::from_ref(&own_note),
            Authorization::Plain,
            &[owner(SPEND, 23, 40)],
        )
        .unwrap();
        let own_id = own_signed.proposal().id();
        let settled = derive(SPEND, &hold, 16, 23, 0);
        let items = vec![
            settled_item(&settled),
            Item::Pending {
                message: refund.message().clone(),
                amount: refund.amount(),
                blinding: refund.blinding(),
                source: own_id,
                branch: Branch::Refund,
                index: 0,
                preimage: None,
            },
        ];
        let sources = vec![Source::OwnInputs {
            id: own_id,
            inputs: vec![own_note.message().clone()],
            terms: terms().into(),
        }];
        let signers = [settled.clone(), refund.clone(), own];
        let unsigned = claim(&o, items, sources, vec![], &signers, 56);
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let request = Request {
            amount: 56,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes: vec![mint(&o.issuer, &keyset, &settled)],
            sources: vec![SourceWitness::Signed {
                signed: own_signed,
                notes: vec![own_note],
            }],
            activations: vec![],
            funded: vec![],
        };
        // Expired at depth, so its refund counts.
        let c = decide(&o, &request, &p, &witness, &[], Some(&chain)).unwrap();
        assert_eq!((c.owed, c.ineligible), (owed, None), "fee {fee_sats}");
    }
}

/// The same of a Plain source's fallbacks: owed at most the claimed inputs
/// of the spend, less its fee, when the Hub shows the spend executed.
#[test]
fn a_plain_fallback_is_owed_at_most_the_inputs_it_stands_for_less_its_fee() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    // Items: A (4, the spend's input), B (16) and a fallback claimed at 40.
    let a = derive(SPEND, &hold, 4, 23, 0);
    let b = derive(SPEND, &hold, 16, 23, 1);
    let note_a = mint(&o.issuer, &keyset, &a);
    let note_b = mint(&o.issuer, &keyset, &b);
    let big = derive(SPEND, &hold, 40, 61, 0);
    for (fee_sats, owed) in [(0, 4), (1, 3)] {
        let body = Proposal::new(
            &keyset,
            vec![a.message().clone()],
            point(43),
            vec![outd(&big)],
            Msat::sats(fee_sats),
            None,
        )
        .unwrap();
        let signed =
            SignedProposal::sign(&keyset, body, Authorization::Plain, &[owner(SPEND, 23, 0)])
                .unwrap();
        let id = signed.proposal().id();
        let items = vec![
            settled_item(&a),
            settled_item(&b),
            Item::Pending {
                message: big.message().clone(),
                amount: big.amount(),
                blinding: big.blinding(),
                source: id,
                branch: Branch::Pay,
                index: 0,
                preimage: None,
            },
        ];
        let sources = vec![Source::Plain {
            id,
            inputs: vec![a.message().clone()],
        }];
        let held = [a.clone(), b.clone(), big.clone()];
        let unsigned = claim(&o, items, sources, vec![], &held, 20);
        let p = Publication::sign(unsigned, &hold_keys(&held), LIMIT).unwrap();
        let request = Request {
            amount: 20,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes: vec![note_a.clone(), note_b.clone()],
            sources: vec![SourceWitness::Signed {
                signed: signed.clone(),
                notes: vec![],
            }],
            activations: vec![],
            funded: vec![],
        };
        // The Hub shows the spend, which values the fallback and voids A,
        // and a second claim of B. What stays is the fallback, capped.
        let context = hold::Context {
            base: [1; 32],
            deposit: [2; 36],
            amount: 16,
            claim_digest: [3; 32],
        };
        let record = hold::Envelope::sign(context, &hold_keys(std::slice::from_ref(&b)), LIMIT)
            .unwrap()
            .records()[0]
            .clone();
        let evidence = [
            Evidence::Spend {
                signed,
                unlock: None,
            },
            Evidence::SecondClaim { context, record },
        ];
        let c = decide(&o, &request, &p, &witness, &evidence, None).unwrap();
        assert_eq!((c.mask, c.owed), (0b011, owed), "fee {fee_sats}");
    }
}

/// An output the source does not commit to is no pending item: the item's
/// recomputed commitment must be the source's, and a claim that says more
/// or less than the output commits to is owed nothing.
#[test]
fn a_pending_item_is_valid_only_for_the_commitment_its_source_holds() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (chain, activation) = activated_chain();
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold, 4, 61, 0);
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(timed_lock(terms(), vec![bob(4, 1)]).unwrap()),
    )
    .unwrap();
    let bob_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &bob_signed, &[]).unwrap();
    let bob_id = bob_signed.proposal().id();
    for (amount, blinding_flip, ok) in [(4, false, true), (5, false, false), (4, true, false)] {
        let mut blinding = pay.blinding();
        if blinding_flip {
            blinding.0[31] ^= 1;
        }
        let items = vec![Item::Pending {
            message: pay.message().clone(),
            amount: Msat::sats(amount),
            blinding,
            source: bob_id,
            branch: Branch::Pay,
            index: 0,
            preimage: Some(Z),
        }];
        let signers = [pay.clone()];
        let record = ActivationRecord {
            source: bob_id,
            reference: activation.reference,
        };
        let unsigned = claim(
            &o,
            items,
            vec![Source::Admitted(cert.clone())],
            vec![record],
            &signers,
            4,
        );
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let request = Request {
            amount: 4,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes: vec![],
            sources: vec![SourceWitness::Certified {
                proposal: bob_signed.proposal().clone(),
                signatures: bob_signed.signatures().to_vec(),
            }],
            activations: base_activations(vec![activation.inclusion.clone()]),
            funded: vec![],
        };
        let c = decide(&o, &request, &p, &witness, &[], Some(&chain)).unwrap();
        assert_eq!(c.ineligible.is_none(), ok, "{amount} {blinding_flip}");
        assert_eq!(c.owed, if ok { 4 } else { 0 });
    }
}

/// A settled item's issuance verifies in the statement for the commitment
/// its opening recomputes: a changed amount, blinding or identity fails, as
/// does a note of another hub.
#[test]
fn a_settled_items_issuance_verifies_in_recovery_and_a_tampered_amount_fails() {
    let o = open();
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let ds: Vec<_> = (0..3).map(|i| derive(SPEND, &hold, 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&o.issuer, &keyset, d)).collect();
    let items: Vec<_> = ds.iter().map(settled_item).collect();
    let p = Publication::sign(
        claim(&o, items.clone(), vec![], vec![], &ds, 12),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let request = Request {
        amount: 12,
        claim_digest: *p.claim().digest(),
    };
    let witness = Witness {
        notes: notes.clone(),
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    assert_eq!(
        decide(&o, &request, &p, &witness, &[], None).unwrap().owed,
        12
    );
    // The same notes claimed for 1 msat more each: the issuance is of the
    // commitment of the amount issued.
    let mut greedy = items.clone();
    for item in &mut greedy {
        if let Item::Settled { amount, .. } = item {
            *amount = Msat::from_msat(amount.msat() + 1);
        }
    }
    let p = Publication::sign(
        claim(&o, greedy, vec![], vec![], &ds, 12),
        &hold_keys(&ds),
        LIMIT,
    )
    .unwrap();
    let filing = Filing::new(
        p.clone(),
        Witness {
            notes: notes.clone(),
            sources: vec![],
            activations: vec![],
            funded: vec![],
        },
    );
    // A witness that is not of the item's amount is no witness of it.
    assert!(filing.is_err());
    // Issued to another amount than claimed, the note is no note of the
    // keyset at the amount claimed.
    let mut tampered = notes[0].clone();
    let compact = tampered.to_compact_bytes();
    tampered = licash::note::Note::from_compact_unverified(
        tampered.message(),
        Msat::from_msat(tampered.amount().msat() + 1),
        tampered.blinding(),
        &compact,
    )
    .unwrap();
    assert!(tampered.verify(&keyset).is_err());
}

/// The most a claim of settled notes is: [`licash::claim::MAX_ITEMS`] items, each with its hold
/// record and the witness of a note issued under a grant (an opened seal,
/// the larger issuance). A statement reads at most
/// [`recovery::MAX_PUBLICATION_BYTES`] of it.
#[test]
fn the_most_a_claim_of_settled_notes_is_fits_the_publication_limit() {
    use licash::value::{ISSUED_PLAIN_BYTES, ISSUED_SEALED_BYTES};
    for id in [7, recovery::COMPACT_FROM, recovery::LEAN_FROM] {
        let o = open_at(id);
        let (filing, _, _) = settled(&o, licash::claim::MAX_ITEMS as u32);
        let format = Format::of(&o.base);
        let bytes = filing.to_bytes(format);
        // Each note's issuance of this fixture is the plain one; a sealed
        // one is longer by the difference, in a blob of its own.
        let worst =
            bytes.len() + licash::claim::MAX_ITEMS * (ISSUED_SEALED_BYTES - ISSUED_PLAIN_BYTES);
        assert!(
            worst <= recovery::MAX_PUBLICATION_BYTES,
            "graph {id}: {worst} bytes"
        );
        // A filing's bytes are the limit's: it is no filing past it.
        let mut long = bytes.clone();
        long.resize(recovery::MAX_PUBLICATION_BYTES + 1, 0);
        assert!(Filing::from_bytes(format, &o.base.parts().keyset, LIMIT, &long).is_err());
    }
}

/// A funded item is worth the amount its output names in the clear, and
/// opens the output's commitment at it: an output whose commitment is of
/// another amount than it names is opened by no item.
#[test]
fn a_funded_item_must_say_the_amount_its_output_names() {
    let ds: Vec<_> = (0..2).map(|i| derive(SPEND, &hold(), 4, 24, i)).collect();
    let honest: Vec<_> = ds.iter().map(funded_out).collect();
    // The second output names 5 sats beside the commitment of 4: the
    // outputs still sum to the 9 she funded, and nothing opens it.
    let lying = FundedOutput::new(honest[1].commitment(), Msat::sats(5)).unwrap();
    for (outputs, deposit, owed) in [
        (honest.clone(), 8, 8),
        (vec![honest[0], lying], 9, 0),
        (vec![honest[0], lying], 8, 0),
    ] {
        let issuer = issuer();
        let o = Opened {
            base: funded_base(&issuer, &outputs, deposit),
            issuer,
        };
        let p = Publication::sign(
            claim(&o, funded_items(&ds, &[0, 1]), vec![], vec![], &ds, 8),
            &hold_keys(&ds),
            LIMIT,
        )
        .unwrap();
        let request = Request {
            amount: 8,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes: vec![],
            sources: vec![],
            activations: vec![],
            funded: outputs,
        };
        let decided = decide(&o, &request, &p, &witness, &[], None).unwrap();
        assert_eq!(
            (decided.owed, decided.ineligible.is_some()),
            (owed, owed == 0)
        );
    }
}

// ----- transaction locks -----

const TX_GRAPH: u32 = recovery::TX_LOCK_FROM;

/// A segwit transaction spending each of `spent` (a tag and an output
/// index), told apart from another by its `tag`.
fn spending(spent: &[(u8, u32)], tag: u8) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: spent
            .iter()
            .map(|(txid, vout)| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([*txid; 32]),
                    vout: *vout,
                },
                witness: bitcoin::Witness::from_slice(&[vec![tag; 3], vec![0x51]]),
                ..Default::default()
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a, 1, tag]),
        }],
    }
}

/// The CoinJoin of the lock, spending outpoints 1:0 and 2:0.
fn coinjoin() -> Transaction {
    spending(&[(1, 0), (2, 0)], 50)
}

/// A conflict of it, spending 2:0 and another.
fn conflicting() -> Transaction {
    spending(&[(9, 0), (2, 0)], 51)
}

/// What a txid is over: the transaction without its witnesses.
fn unsigned_bytes(tx: &Transaction) -> Vec<u8> {
    let mut bare = tx.clone();
    bare.input.iter_mut().for_each(|i| i.witness.clear());
    serialize(&bare)
}

/// Blocks 1 to `tip` on the regtest genesis, each holding the transactions
/// placed at its height.
fn tx_world(placed: &[(u32, &Transaction)], tip: u32) -> (Vec<Block>, Chain) {
    let cp = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    let mut previous: Header = deserialize(cp.header()).unwrap();
    let mut blocks = vec![];
    for height in 1..=tip {
        let reserved = [7; 32];
        let mut txdata = vec![Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![1, height as u8, 0]),
                witness: bitcoin::Witness::from_slice(&[reserved]),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        }];
        txdata.extend(
            (placed.iter())
                .filter(|(at, _)| *at == height)
                .map(|(_, tx)| (*tx).clone()),
        );
        let mut wtxids: Vec<_> = txdata
            .iter()
            .map(|tx| tx.compute_wtxid().to_byte_array())
            .collect();
        wtxids[0] = [0; 32];
        let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
        script.extend(pair(&merkle(wtxids), &reserved));
        txdata[0].output.push(TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(script),
        });
        let mut block = Block {
            header: Header {
                version: Version::from_consensus(4),
                prev_blockhash: previous.block_hash(),
                merkle_root: previous.merkle_root,
                time: previous.time + 600,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        while block.header.validate_pow(block.header.target()).is_err() {
            block.header.nonce += 1;
        }
        previous = block.header;
        blocks.push(block);
    }
    let headers = blocks
        .iter()
        .map(|b| serialize(&b.header).try_into().unwrap())
        .collect();
    (
        blocks,
        Chain::verify(cp.clone(), &cp.commitment(), headers, 100).unwrap(),
    )
}

/// `tx` as included at `height` of `blocks`.
fn tx_reference(blocks: &[Block], height: u32, tx: &Transaction) -> (TxReference, Inclusion) {
    let block = &blocks[height as usize - 1];
    let index = block.txdata.iter().position(|t| t == tx).unwrap();
    let raw = serialize(block);
    (
        TxReference {
            height,
            block_hash: block.block_hash().to_byte_array(),
            txid: tx.compute_txid().to_byte_array(),
        },
        Inclusion::capture(&raw, index, raw.len()).unwrap(),
    )
}

/// What a claim advertises of a lock and shows of it: `X` included.
fn included(blocks: &[Block], height: u32) -> (TxFact, TxProof) {
    let (reference, inclusion) = tx_reference(blocks, height, &coinjoin());
    (TxFact::Included(reference), TxProof::Included(inclusion))
}

/// What a claim advertises of a lock and shows of it: a conflict of `X`.
fn conflicted(blocks: &[Block], height: u32) -> (TxFact, TxProof) {
    let (reference, inclusion) = tx_reference(blocks, height, &conflicting());
    (
        TxFact::Conflicted(reference),
        TxProof::Conflicted {
            unsigned: unsigned_bytes(&coinjoin()),
            inclusion,
        },
    )
}

/// The Hub's evidence of a conflict of `X` at `height`.
fn conflict_evidence(l: &TxLock, blocks: &[Block], height: u32) -> Evidence {
    let (reference, inclusion) = tx_reference(blocks, height, &conflicting());
    Evidence::Conflict {
        source: l.id(),
        conflict: Conflict {
            unsigned: unsigned_bytes(&coinjoin()),
            reference,
            inclusion,
        },
        anchor: Box::new(genesis()),
    }
}

fn genesis() -> Checkpoint {
    Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap()
}

/// A transaction lock of `X` between blocks 1 and 5, buried twice, which a
/// payee holds the Pay of and the payer's refund of: certified by the hub.
struct TxLock {
    o: Opened,
    signed: SignedProposal,
    cert: Certificate,
    bob_note: Note,
    pay: Derivation,
    refund: Derivation,
}

fn tx_lock(graph: u32) -> TxLock {
    let o = open_at(graph);
    let keyset = o.base.parts().keyset.clone();
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold(), 4, 61, 0);
    let refund = derive(SPEND, &hold(), 4, 67, 0);
    let cp = genesis();
    let terms = TxTerms::new(
        cp.profile(),
        cp.commitment(),
        1,
        5,
        2,
        coinjoin().compute_txid().to_byte_array(),
    )
    .unwrap();
    let lock = TimedLock::new(terms, vec![outd(&refund)], Msat::ZERO).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(lock),
    )
    .unwrap();
    let signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &signed, std::slice::from_ref(&bob_note)).unwrap();
    TxLock {
        o,
        signed,
        cert,
        bob_note,
        pay,
        refund,
    }
}

impl TxLock {
    fn id(&self) -> ProposalId {
        self.signed.proposal().id()
    }

    /// The claim of one item of `branch`, advertising `fact`, signed, and
    /// its request.
    fn publish(&self, branch: Branch, fact: Option<TxFact>) -> (Publication, Request) {
        self.try_publish(branch, fact).unwrap()
    }

    fn try_publish(
        &self,
        branch: Branch,
        fact: Option<TxFact>,
    ) -> Result<(Publication, Request), licash::Error> {
        let d = match branch {
            Branch::Pay => &self.pay,
            Branch::Refund => &self.refund,
        };
        let item = Item::Pending {
            message: d.message().clone(),
            amount: d.amount(),
            blinding: d.blinding(),
            source: self.id(),
            branch,
            index: 0,
            preimage: None,
        };
        let parts = self.o.base.parts();
        let unsigned = UnsignedClaim::with_tx(
            claim::Context {
                base: self.o.base.digest(),
                deposit: parts.deposit,
                cap: parts.cap,
            },
            &parts.keyset,
            4,
            claim::Parts {
                items: vec![item],
                sources: vec![Source::Admitted(self.cert.clone())],
                activations: vec![],
                authorizations: vec![d.message().clone()],
            },
            (fact.into_iter())
                .map(|fact| TxRecord {
                    source: self.id(),
                    fact,
                })
                .collect(),
            LIMIT,
        )?;
        let p = Publication::sign(unsigned, &hold_keys(std::slice::from_ref(d)), LIMIT)?;
        let request = Request {
            amount: 4,
            claim_digest: *p.claim().digest(),
        };
        Ok((p, request))
    }

    /// The witness of the lock that shows nothing of it, but its anchor.
    fn no_proof(&self) -> Vec<TxWitness> {
        vec![TxWitness {
            anchor: genesis(),
            proof: None,
        }]
    }

    fn witness(&self) -> Witness {
        Witness {
            notes: vec![],
            sources: vec![SourceWitness::Certified {
                proposal: self.signed.proposal().clone(),
                signatures: self.signed.signatures().to_vec(),
            }],
            activations: vec![],
            funded: vec![],
        }
    }

    /// The filing of a claim of `branch` advertising and showing `shown`,
    /// anchored at `anchor`, as bytes, with its request.
    fn filed(
        &self,
        branch: Branch,
        shown: Option<(TxFact, TxProof)>,
        anchor: Checkpoint,
    ) -> (Vec<u8>, Request) {
        let (fact, proof) = shown.unzip();
        let (p, request) = self.publish(branch, fact);
        let filing = Filing::with_tx(p, self.witness(), vec![TxWitness { anchor, proof }]).unwrap();
        (filing.to_bytes(Format::of(&self.o.base)), request)
    }

    fn owed(
        &self,
        branch: Branch,
        shown: Option<(TxFact, TxProof)>,
        chain: &Chain,
        evidence: &[Evidence],
    ) -> Result<Owed, licash::Error> {
        let (bytes, request) = self.filed(branch, shown, genesis());
        recovery::owed(&self.o.base, &request, &bytes, evidence, chain)
    }
}

fn owed_amount(decided: Result<Owed, licash::Error>) -> (u32, bool) {
    let decided = decided.unwrap();
    (decided.owed, decided.ineligible.is_some())
}

#[test]
fn an_included_transaction_owes_the_pay_early_and_nothing_else_does() {
    let l = tx_lock(TX_GRAPH);
    let x = coinjoin();
    // X at block 2, buried twice by block 3, well before expiry 5 + depth 2.
    for tip in [3, 4, 6] {
        let (blocks, chain) = tx_world(&[(2, &x)], tip);
        let shown = included(&blocks, 2);
        assert_eq!(
            owed_amount(l.owed(Branch::Pay, Some(shown.clone()), &chain, &[])),
            (4, false),
            "tip {tip}"
        );
        // Unadvertised, the Pay waits for the expiry; it is no error.
        assert_eq!(
            owed_amount(l.owed(Branch::Pay, None, &chain, &[])),
            (0, false)
        );
        // An inclusion is no refund.
        assert!(l.try_publish(Branch::Refund, Some(shown.0)).is_err());
    }
}

#[test]
fn a_conflict_owes_the_refund_and_the_refund_is_never_owed_by_expiry() {
    let l = tx_lock(TX_GRAPH);
    let (blocks, chain) = tx_world(&[(3, &conflicting())], 6);
    let shown = conflicted(&blocks, 3);
    let refunded = l.owed(Branch::Refund, Some(shown.clone()), &chain, &[]);
    assert_eq!(owed_amount(refunded), (4, false));
    // A conflict is no Pay.
    assert!(l.try_publish(Branch::Pay, Some(shown.0)).is_err());
    // Past the expiry at depth with neither, the Refund is still owed nothing.
    for tip in [3, 7, 12] {
        let (_, chain) = tx_world(&[], tip);
        assert_eq!(
            owed_amount(l.owed(Branch::Refund, None, &chain, &[])),
            (0, false),
            "tip {tip}"
        );
    }
}

#[test]
fn a_pay_is_owed_by_default_once_the_chain_reaches_the_expiry_at_depth() {
    let l = tx_lock(TX_GRAPH);
    // Expiry 5 and depth 2: block 7 is the first that settles it.
    for (tip, owed) in [(1, 0), (5, 0), (6, 0), (7, 4), (9, 4)] {
        let (_, chain) = tx_world(&[], tip);
        assert_eq!(
            owed_amount(l.owed(Branch::Pay, None, &chain, &[])),
            (owed, false),
            "tip {tip}"
        );
    }
}

#[test]
fn a_transaction_lock_is_shown_with_its_anchor_and_what_it_advertises_verified() {
    let l = tx_lock(TX_GRAPH);
    let x = coinjoin();
    let y = conflicting();
    let (blocks, chain) = tx_world(&[(2, &x), (5, &x), (3, &y)], 8);
    let shown = included(&blocks, 2);
    let ineligible = |bytes: &[u8], request: &Request, chain: &Chain| {
        let decided = recovery::owed(&l.o.base, request, bytes, &[], chain).unwrap();
        (decided.owed, decided.ineligible.is_some())
    };

    // No witness of the lock at all, so no anchor: the filing does not line up.
    let (p, _) = l.publish(Branch::Pay, None);
    assert!(Filing::new(p.clone(), l.witness()).is_err());
    assert!(Filing::with_tx(p, l.witness(), vec![]).is_err());
    // A witness that shows what the claim does not, or not what it does.
    let (p, _) = l.publish(Branch::Pay, Some(shown.0));
    let anchored = |proof| {
        vec![TxWitness {
            anchor: genesis(),
            proof,
        }]
    };
    assert!(Filing::with_tx(p.clone(), l.witness(), anchored(None)).is_err());
    assert!(Filing::with_tx(p, l.witness(), anchored(Some(conflicted(&blocks, 3).1))).is_err());
    let (p, _) = l.publish(Branch::Pay, None);
    assert!(Filing::with_tx(p, l.witness(), anchored(Some(shown.1.clone()))).is_err());

    // An anchor that is not the lock's checkpoint, or not on the chain.
    let second = |header: &Header| {
        let cp = genesis();
        let first: Header = deserialize(cp.header()).unwrap();
        let times = vec![first.time, header.time];
        let bytes = serialize(header).try_into().unwrap();
        Checkpoint::new(cp.profile(), 1, bytes, times, None).unwrap()
    };
    let (other, _) = tx_world(&[(2, &spending(&[(8, 0)], 70))], 2);
    for anchor in [
        Checkpoint::genesis(ChainProfile::Core30Mainnet).unwrap(),
        second(&other[0].header),
        second(&blocks[0].header),
    ] {
        let (bytes, request) = l.filed(Branch::Pay, Some(shown.clone()), anchor);
        assert_eq!(ineligible(&bytes, &request, &chain), (0, true));
    }

    // An inclusion that is outside the window, not buried, of another
    // transaction, or edited fails the claim, not the item alone.
    let late = included(&blocks, 5);
    let (bytes, request) = l.filed(Branch::Pay, Some(late), genesis());
    assert_eq!(ineligible(&bytes, &request, &chain), (0, true));
    let (_, shallow) = tx_world(&[(4, &x)], 4);
    let (blocks4, _) = tx_world(&[(4, &x)], 4);
    let (bytes, request) = l.filed(Branch::Pay, Some(included(&blocks4, 4)), genesis());
    assert_eq!(ineligible(&bytes, &request, &shallow), (0, true));
    let (TxFact::Included(reference), TxProof::Included(inclusion)) = shown.clone() else {
        unreachable!()
    };
    for field in 0..3 {
        let (mut reference, mut inclusion) = (reference, inclusion.clone());
        match field {
            0 => reference.height = 3,
            1 => reference.txid[0] ^= 1,
            _ => inclusion.index += 1,
        }
        let edited = (TxFact::Included(reference), TxProof::Included(inclusion));
        let (bytes, request) = l.filed(Branch::Pay, Some(edited), genesis());
        assert_eq!(ineligible(&bytes, &request, &chain), (0, true), "{field}");
    }
    let (bytes, request) = l.filed(Branch::Pay, Some(shown), genesis());
    assert_eq!(ineligible(&bytes, &request, &chain), (4, false));
}

#[test]
fn a_conflict_that_does_not_verify_fails_the_claim_that_advertises_it() {
    let l = tx_lock(TX_GRAPH);
    let (blocks, chain) = tx_world(&[(3, &conflicting())], 6);
    let shown = conflicted(&blocks, 3);
    let (TxFact::Conflicted(_), TxProof::Conflicted { inclusion, .. }) = shown.clone() else {
        unreachable!()
    };
    let bad = TxProof::Conflicted {
        unsigned: unsigned_bytes(&spending(&[(1, 0)], 52)),
        inclusion,
    };
    let (bytes, request) = l.filed(Branch::Refund, Some((shown.0, bad)), genesis());
    let decided = recovery::owed(&l.o.base, &request, &bytes, &[], &chain).unwrap();
    assert!(decided.ineligible.is_some() && decided.owed == 0);
    // Shallow, in the last block, or not a conflict at all.
    let (blocks, chain) = tx_world(&[(3, &conflicting())], 3);
    assert!(l
        .owed(Branch::Refund, Some(conflicted(&blocks, 3)), &chain, &[])
        .unwrap()
        .ineligible
        .is_some());
}

#[test]
fn a_hub_conflict_voids_the_default_pay_and_is_its_error_when_it_does_not_hold() {
    let l = tx_lock(TX_GRAPH);
    let (blocks, chain) = tx_world(&[(3, &conflicting())], 7);
    // Without it the chain's expiry owes the Pay by default.
    assert_eq!(
        owed_amount(l.owed(Branch::Pay, None, &chain, &[])),
        (4, false)
    );
    let evidence = conflict_evidence(&l, &blocks, 3);
    let voided = l
        .owed(Branch::Pay, None, &chain, std::slice::from_ref(&evidence))
        .unwrap();
    assert_eq!(
        (voided.owed, voided.mask, voided.ineligible),
        (0, 0b1, None)
    );
    // It discloses nothing, and voids no one note.
    assert_eq!(
        disclosures(std::slice::from_ref(&evidence)).unwrap().used,
        0
    );
    assert_eq!(voided.disclosures.used, 0);
    let keyset = &l.o.base.parts().keyset;
    assert!(!recovery::voids_note(keyset, l.pay.message(), &evidence).unwrap());

    // It voids the Pay of a lock, and a Refund of it is no item it voids.
    let (rblocks, rchain) = tx_world(&[(3, &conflicting())], 7);
    let refund = l.owed(
        Branch::Refund,
        Some(conflicted(&rblocks, 3)),
        &rchain,
        std::slice::from_ref(&evidence),
    );
    assert!(refund.is_err(), "voids nothing");

    let Evidence::Conflict {
        source,
        conflict,
        anchor,
    } = evidence.clone()
    else {
        unreachable!()
    };
    let attempt = |source, conflict, anchor, chain: &Chain| {
        let e = Evidence::Conflict {
            source,
            conflict,
            anchor,
        };
        l.owed(Branch::Pay, None, chain, &[e])
    };
    assert!(attempt(source, conflict.clone(), anchor.clone(), &chain).is_ok());
    // Another source, a transaction that is not X, a conflict outside the
    // window or not buried, an anchor that is not the lock's.
    assert!(attempt(
        ProposalId::from_bytes([1; 32]),
        conflict.clone(),
        anchor.clone(),
        &chain
    )
    .is_err());
    let mut wrong_tx = conflict.clone();
    wrong_tx.unsigned = unsigned_bytes(&spending(&[(1, 0)], 52));
    assert!(attempt(source, wrong_tx, anchor.clone(), &chain).is_err());
    for height in [1, 5] {
        let (blocks, chain) = tx_world(&[(height, &conflicting())], 7);
        let Evidence::Conflict { conflict, .. } = conflict_evidence(&l, &blocks, height) else {
            unreachable!()
        };
        assert!(
            attempt(source, conflict, anchor.clone(), &chain).is_err(),
            "{height}"
        );
    }
    let (blocks, shallow) = tx_world(&[(3, &conflicting())], 3);
    let Evidence::Conflict {
        conflict: shallow_conflict,
        ..
    } = conflict_evidence(&l, &blocks, 3)
    else {
        unreachable!()
    };
    assert!(l
        .owed(
            Branch::Pay,
            None,
            &shallow,
            &[Evidence::Conflict {
                source,
                conflict: shallow_conflict,
                anchor
            }]
        )
        .is_err());
    let mainnet = Checkpoint::genesis(ChainProfile::Core30Mainnet).unwrap();
    assert!(attempt(source, conflict, Box::new(mainnet), &chain).is_err());
}

#[test]
fn a_conflict_is_cited_and_read_by_graphs_of_transaction_locks_alone() {
    let l = tx_lock(TX_GRAPH);
    let keyset = l.o.base.parts().keyset.clone();
    let (blocks, _) = tx_world(&[(3, &conflicting())], 7);
    let evidence = vec![
        conflict_evidence(&l, &blocks, 3),
        Evidence::Expired { source: l.id() },
    ];
    let bytes = evidence_to_bytes(&evidence);
    let read = evidence_from_bytes(&keyset, TX_GRAPH, &bytes).unwrap();
    assert_eq!(evidence_to_bytes(&read), bytes);
    assert!(evidence_from_bytes(&keyset, TX_GRAPH - 1, &bytes).is_err());
    for n in 0..bytes.len() {
        assert!(
            evidence_from_bytes(&keyset, TX_GRAPH, &bytes[..n]).is_err(),
            "{n}"
        );
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(evidence_from_bytes(&keyset, TX_GRAPH, &trailing).is_err());
    // The bytes of the evidence of every graph are unchanged: a count, a tag
    // and a source.
    let expired = evidence_to_bytes(&evidence[1..]);
    let mut pinned = 1u32.to_be_bytes().to_vec();
    pinned.push(3);
    pinned.extend(l.id().as_bytes());
    assert_eq!(expired, pinned);
    assert_eq!(
        evidence_from_bytes(&keyset, TX_GRAPH - 1, &expired)
            .unwrap()
            .len(),
        1
    );

    // A statement of an earlier graph refuses a conflict outright.
    let earlier = tx_lock(TX_GRAPH - 1);
    let (_, chain) = tx_world(&[(3, &conflicting())], 7);
    let (p, request) = earlier.publish(Branch::Pay, None);
    let filing = Filing::with_tx(p, earlier.witness(), earlier.no_proof()).unwrap();
    let bytes = filing.to_bytes(Format::of(&earlier.o.base));
    let cited = [conflict_evidence(&earlier, &blocks, 3)];
    assert!(recovery::owed(&earlier.o.base, &request, &bytes, &cited, &chain).is_err());
}

#[test]
fn a_pay_of_a_transaction_lock_is_immune_to_a_spend_sharing_an_input_but_not_to_its_own() {
    let l = tx_lock(TX_GRAPH);
    let keyset = l.o.base.parts().keyset.clone();
    let x = coinjoin();
    let (blocks, chain) = tx_world(&[(2, &x)], 7);
    let shared = Evidence::Spend {
        signed: spend(
            &l.o,
            std::slice::from_ref(&l.bob_note),
            &[owner(41, 29, 0)],
            vec![bob(4, 2)],
        ),
        unlock: None,
    };
    let pay_note = mint(&l.o.issuer, &keyset, &l.pay);
    let own = Evidence::Spend {
        signed: spend(
            &l.o,
            std::slice::from_ref(&pay_note),
            &[owner(SPEND, 61, 0)],
            vec![bob(4, 3)],
        ),
        unlock: None,
    };
    // Advertised or by default, the payer's other spend voids nothing.
    for shown in [Some(included(&blocks, 2)), None] {
        let shared = std::slice::from_ref(&shared);
        assert!(l.owed(Branch::Pay, shown, &chain, shared).is_err());
    }
    // Her own note's spend still does.
    let voided = l
        .owed(Branch::Pay, Some(included(&blocks, 2)), &chain, &[own])
        .unwrap();
    assert_eq!((voided.owed, voided.mask), (0, 0b1));

    // A Refund of a lock is not immune: the payer spent its inputs elsewhere.
    let (rblocks, rchain) = tx_world(&[(3, &conflicting())], 7);
    let refunded = l
        .owed(
            Branch::Refund,
            Some(conflicted(&rblocks, 3)),
            &rchain,
            &[shared],
        )
        .unwrap();
    assert_eq!((refunded.owed, refunded.mask), (0, 0b1));
}

#[test]
fn a_preimage_or_an_expiry_is_no_evidence_against_a_transaction_lock() {
    let l = tx_lock(TX_GRAPH);
    let (_, chain) = tx_world(&[], 7);
    for evidence in [
        Evidence::PayPreimage {
            source: l.id(),
            preimage: Z,
        },
        Evidence::Expired { source: l.id() },
    ] {
        for branch in [Branch::Pay, Branch::Refund] {
            let cited = std::slice::from_ref(&evidence);
            assert!(l.owed(branch, None, &chain, cited).is_err());
        }
    }
}

#[test]
fn what_a_claim_advertises_of_a_lock_is_signed_by_its_holder() {
    let l = tx_lock(TX_GRAPH);
    let x = coinjoin();
    let (blocks, chain) = tx_world(&[(2, &x), (3, &x)], 7);
    let (fact, _) = included(&blocks, 2);
    let (with, with_request) = l.publish(Branch::Pay, Some(fact));
    let (without, without_request) = l.publish(Branch::Pay, None);
    assert_ne!(with_request.claim_digest, without_request.claim_digest);

    // Swapped for another block, or stripped: not the claim she signed.
    let TxFact::Included(mut moved) = fact else {
        unreachable!()
    };
    moved.height = 3;
    let (_, swapped_request) = l.publish(Branch::Pay, Some(TxFact::Included(moved)));
    assert_ne!(swapped_request.claim_digest, with_request.claim_digest);
    let stripped = Filing::with_tx(
        without.clone(),
        l.witness(),
        vec![TxWitness {
            anchor: genesis(),
            proof: None,
        }],
    )
    .unwrap();
    let format = Format::of(&l.o.base);
    let bytes = stripped.to_bytes(format);
    let decided = recovery::owed(&l.o.base, &with_request, &bytes, &[], &chain).unwrap();
    assert!(decided.ineligible.is_some() && decided.owed == 0);
    let decided = recovery::owed(&l.o.base, &without_request, &bytes, &[], &chain).unwrap();
    assert_eq!((decided.owed, decided.ineligible), (4, None));

    // The bytes of P carry the record: edited in place, they do not read.
    let keyset = l.o.base.parts().keyset.clone();
    let signed = with.to_bytes(format);
    assert!(signed.starts_with(b"LICASH-P\x04"));
    assert!(Publication::from_bytes(format, &keyset, LIMIT, &signed).is_ok());
    let record = fact_bytes(&fact);
    let at = signed
        .windows(record.len())
        .position(|w| w == record)
        .expect("the record is in P");
    for offset in 0..record.len() {
        let mut edited = signed.clone();
        edited[at + offset] ^= 1;
        assert!(
            Publication::from_bytes(format, &keyset, LIMIT, &edited).is_err(),
            "{offset}"
        );
    }
    // Dropped from P by its count, the claim signed is another's.
    let mut dropped = signed.clone();
    let count_at = at - 32 - 4;
    assert_eq!(&dropped[count_at..count_at + 4], &1u32.to_be_bytes());
    dropped[count_at..count_at + 4].copy_from_slice(&0u32.to_be_bytes());
    dropped.drain(count_at + 4..count_at + 4 + 32 + record.len());
    assert!(Publication::from_bytes(format, &keyset, LIMIT, &dropped).is_err());
}

/// `kind ‖ reference`, as P writes a fact.
fn fact_bytes(fact: &TxFact) -> Vec<u8> {
    let (kind, reference) = match fact {
        TxFact::Included(reference) => (0, reference),
        TxFact::Conflicted(reference) => (1, reference),
    };
    let mut bytes = vec![kind];
    bytes.extend(reference.to_bytes());
    bytes
}

#[test]
fn a_filing_of_transaction_locks_is_strict_and_of_graphs_that_read_them_alone() {
    let l = tx_lock(TX_GRAPH);
    let keyset = l.o.base.parts().keyset.clone();
    let (blocks, chain) = tx_world(&[(2, &coinjoin()), (3, &conflicting())], 7);
    assert_eq!(Format::of(&l.o.base), Format::Tx);
    for (branch, shown) in [
        (Branch::Pay, None),
        (Branch::Pay, Some(included(&blocks, 2))),
        (Branch::Refund, Some(conflicted(&blocks, 3))),
        (Branch::Refund, None),
    ] {
        let (bytes, request) = l.filed(branch, shown.clone(), genesis());
        assert!(bytes.starts_with(b"LICASH-F\x21") || bytes.starts_with(b"LICASH-F\x22"));
        let read = Filing::from_bytes(Format::Tx, &keyset, LIMIT, &bytes).unwrap();
        assert_eq!(read.to_bytes(Format::Tx), bytes);
        assert_eq!(read.tx_witnesses().len(), 1);
        for n in 0..bytes.len() {
            assert!(
                Filing::from_bytes(Format::Tx, &keyset, LIMIT, &bytes[..n]).is_err(),
                "prefix {n}"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Filing::from_bytes(Format::Tx, &keyset, LIMIT, &trailing).is_err());
        // The other formats read none of it.
        for format in [Format::Lean, Format::Compact, Format::Legacy] {
            assert!(Filing::from_bytes(format, &keyset, LIMIT, &bytes).is_err());
        }
        assert!(bytes.len() <= recovery::MAX_PUBLICATION_BYTES);
        let decided = recovery::owed(&l.o.base, &request, &bytes, &[], &chain).unwrap();
        assert_eq!(decided.ineligible, None);
    }
}

#[test]
fn a_claim_of_a_transaction_lock_is_ineligible_before_the_graphs_that_read_them() {
    let earlier = tx_lock(TX_GRAPH - 1);
    let keyset = earlier.o.base.parts().keyset.clone();
    let (_, chain) = tx_world(&[], 9);
    let format = Format::of(&earlier.o.base);
    assert_eq!(format, Format::Lean);
    for branch in [Branch::Pay, Branch::Refund] {
        let (p, request) = earlier.publish(branch, None);
        let publication = p.to_bytes(format);
        assert!(publication.starts_with(b"LICASH-P\x03"));
        assert!(Publication::from_bytes(format, &keyset, LIMIT, &publication).is_err());
        let filing = Filing::with_tx(p, earlier.witness(), earlier.no_proof()).unwrap();
        let bytes = filing.to_bytes(format);
        assert!(bytes.starts_with(b"LICASH-F\x11") || bytes.starts_with(b"LICASH-F\x12"));
        assert!(Filing::from_bytes(format, &keyset, LIMIT, &bytes).is_err());
        let decided = recovery::owed(&earlier.o.base, &request, &bytes, &[], &chain).unwrap();
        assert_eq!((decided.owed, decided.ineligible.is_some()), (0, true));
        // And against evidence, as any ineligible claim.
        let cited = [Evidence::Expired {
            source: earlier.id(),
        }];
        assert!(recovery::owed(&earlier.o.base, &request, &bytes, &cited, &chain).is_err());
    }
}

#[test]
fn filings_before_transaction_locks_keep_their_magics_and_graph_20_files_its_own() {
    for (graph, filing, publication) in [
        (
            recovery::SLIM_FROM,
            &b"LICASH-F\x11"[..],
            &b"LICASH-P\x03"[..],
        ),
        (TX_GRAPH - 1, &b"LICASH-F\x11"[..], &b"LICASH-P\x03"[..]),
        (TX_GRAPH, &b"LICASH-F\x21"[..], &b"LICASH-P\x04"[..]),
    ] {
        let o = open_at(graph);
        let format = Format::of(&o.base);
        let (s, request, _) = settled(&o, 2);
        let bytes = s.to_bytes(format);
        assert!(bytes.starts_with(filing), "{graph}");
        assert!(s.publication().to_bytes(format).starts_with(publication));
        let keyset = &o.base.parts().keyset;
        let read = Filing::from_bytes(format, keyset, LIMIT, &bytes).unwrap();
        assert_eq!(read.to_bytes(format), bytes);
        assert_eq!(owed_of(&o, &request, &bytes).owed, 8);
        // What a graph of locks writes of a claim of none: P's count of
        // records and the filing's of witnesses, two zero counts more.
        if graph == TX_GRAPH {
            let compact = s.to_bytes(Format::Lean);
            assert_eq!(bytes.len(), compact.len() + 8);
        }
    }
}

#[test]
fn the_branch_a_transaction_lock_owes_follows_its_facts_and_its_expiry() {
    let x = coinjoin();
    let (blocks, _) = tx_world(&[(2, &x), (3, &conflicting())], 7);
    let cp = genesis();
    let terms = TxTerms::new(cp.profile(), cp.commitment(), 1, 5, 2, [1; 32]).unwrap();
    let (paid, _) = included(&blocks, 2);
    let (refunded, _) = conflicted(&blocks, 3);
    for judged in [0, 6, 7, 100] {
        assert_eq!(
            recovery::tx_lock_owes(&terms, Some(&paid), judged),
            Some(Branch::Pay)
        );
        assert_eq!(
            recovery::tx_lock_owes(&terms, Some(&refunded), judged),
            Some(Branch::Refund)
        );
        let by_default = (judged >= 7).then_some(Branch::Pay);
        assert_eq!(recovery::tx_lock_owes(&terms, None, judged), by_default);
    }
    assert!(recovery::tx_locks(TX_GRAPH) && !recovery::tx_locks(TX_GRAPH - 1));
}

#[test]
fn a_body_that_is_not_its_certified_transaction_lock_is_ineligible() {
    let l = tx_lock(TX_GRAPH);
    let (_, chain) = tx_world(&[], 7);
    let (p, request) = l.publish(Branch::Pay, None);
    let mut signatures = l.signed.signatures().to_vec();
    signatures[0].0[0] ^= 1;
    let witness = Witness {
        sources: vec![SourceWitness::Certified {
            proposal: l.signed.proposal().clone(),
            signatures,
        }],
        ..l.witness()
    };
    let filing = Filing::with_tx(
        p,
        witness,
        vec![TxWitness {
            anchor: genesis(),
            proof: None,
        }],
    )
    .unwrap();
    let bytes = filing.to_bytes(Format::Tx);
    let decided = recovery::owed(&l.o.base, &request, &bytes, &[], &chain).unwrap();
    assert_eq!((decided.owed, decided.ineligible.is_some()), (0, true));
}

/// What an early release of a lock's Pay outputs ([`licash::release`]) does
/// under the frozen graph 19: it is read as an owner-signed spend, so the
/// statement voids the items of the identities released, an activated Pay
/// ([`Item::Pending`]) as a settled note alike, and owes the rest.
#[test]
fn a_release_of_a_locks_pay_voids_its_items_under_graph_19() {
    use licash::{address::Received, release::Release};

    let issuer = issuer();
    let mut parts = base_at(issuer.keyset().clone(), 7).parts().clone();
    parts.graph.id = 19;
    parts.graph.reserve_alice = 0;
    parts.close = Close {
        script: vec![],
        fee: 0,
    };
    let o = Opened {
        base: Base::new(parts).unwrap(),
        issuer,
    };
    let keyset = o.base.parts().keyset.clone();
    let hold = hold();
    let (chain, activation) = activated_chain();
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold, 4, 61, 0);
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(timed_lock(terms(), vec![bob(4, 1)]).unwrap()),
    )
    .unwrap();
    let bob_signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &bob_signed, std::slice::from_ref(&bob_note)).unwrap();
    let bob_id = bob_signed.proposal().id();
    let settled = derive(SPEND, &hold, 4, 23, 0);
    let settled_note = mint(&o.issuer, &keyset, &settled);
    let pay_note = mint(&o.issuer, &keyset, &pay);

    let release = Release::sign(
        &keyset,
        bob_signed.proposal(),
        &Scalar::from(SPEND),
        &[Received {
            branch: Branch::Pay,
            position: 0,
            derivation: pay.clone(),
        }],
    )
    .unwrap();
    release.verify(&keyset, bob_signed.proposal()).unwrap();
    licash::release::covers_pay(
        &keyset,
        bob_signed.proposal(),
        std::slice::from_ref(&release),
    )
    .unwrap();
    let evidence = release.to_evidence();
    let wire = evidence_to_bytes(std::slice::from_ref(&evidence));
    let read = evidence_from_bytes(&keyset, 19, &wire).unwrap();
    assert_eq!(evidence_to_bytes(&read), wire);

    let signers = [settled.clone(), pay.clone()];
    let file = |items: Vec<Item>, sources, activations, notes, record: bool| {
        let unsigned = claim(&o, items, sources, activations, &signers, 8);
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let request = Request {
            amount: 8,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes,
            sources: if record {
                vec![SourceWitness::Certified {
                    proposal: bob_signed.proposal().clone(),
                    signatures: bob_signed.signatures().to_vec(),
                }]
            } else {
                vec![]
            },
            activations: if record {
                base_activations(vec![activation.inclusion.clone()])
            } else {
                vec![]
            },
            funded: vec![],
        };
        (p, request, witness)
    };

    // An activated Pay: owed in full, and voided by the release; the settled
    // note, another identity, stays owed.
    let items = vec![
        settled_item(&settled),
        Item::Pending {
            message: pay.message().clone(),
            source: bob_id,
            branch: Branch::Pay,
            index: 0,
            amount: pay.amount(),
            blinding: pay.blinding(),
            preimage: Some(Z),
        },
    ];
    let record = ActivationRecord {
        source: bob_id,
        reference: activation.reference,
    };
    let (p, request, witness) = file(
        items,
        vec![Source::Admitted(cert)],
        vec![record],
        vec![settled_note.clone()],
        true,
    );
    let uncontested = decide(&o, &request, &p, &witness, &[], Some(&chain)).unwrap();
    assert_eq!((uncontested.mask, uncontested.owed), (0, 8));
    let released = decide(&o, &request, &p, &witness, &[read[0].clone()], Some(&chain)).unwrap();
    assert_eq!((released.mask, released.owed), (0b10, 4));

    // A settled note of the same identity: voided as well.
    let items = vec![settled_item(&settled), settled_item(&pay)];
    let (p, request, witness) = file(items, vec![], vec![], vec![settled_note, pay_note], false);
    let uncontested = decide(&o, &request, &p, &witness, &[], None).unwrap();
    assert_eq!((uncontested.mask, uncontested.owed), (0, 8));
    let released = decide(&o, &request, &p, &witness, &[evidence], None).unwrap();
    assert_eq!((released.mask, released.owed), (0b10, 4));
}

// ----- point locks -----

const POINT_GRAPH: u32 = recovery::POINT_LOCKS_FROM;

fn scalar_key(secret: [u8; 32]) -> Point {
    let t = crypto::ScalarBytes(secret).to_nonzero().unwrap();
    Point::from_projective(&crypto::generator_mul(&t))
}

/// A point lock of `key`'s scalar, as `terms()` is a hash lock of `Z`,
/// certified by the hub, which a payee holds the Pay of and the payer's
/// refund of.
struct PointLock {
    o: Opened,
    signed: SignedProposal,
    cert: Certificate,
    pay: Derivation,
    refund: Derivation,
}

fn point_lock(graph: u32, key: [u8; 32]) -> PointLock {
    let o = open_at(graph);
    let keyset = o.base.parts().keyset.clone();
    let bob_hold = HoldRoot::from_seed(&[9; 32]).unwrap();
    let bob_note = mint(&o.issuer, &keyset, &derive(41, &bob_hold, 4, 29, 0));
    let pay = derive(SPEND, &hold(), 4, 61, 0);
    let refund = derive(SPEND, &hold(), 4, 67, 0);
    let cp = genesis();
    let terms = PointTerms::new(cp.profile(), cp.commitment(), 4, 3, scalar_key(key)).unwrap();
    let lock = TimedLock::new(terms, vec![outd(&refund)], Msat::ZERO).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&bob_note),
        point(43),
        vec![outd(&pay)],
        Some(lock),
    )
    .unwrap();
    let signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&bob_note),
        Authorization::Plain,
        &[owner(41, 29, 0)],
    )
    .unwrap();
    let cert = attest(&o.issuer, &signed, std::slice::from_ref(&bob_note)).unwrap();
    PointLock {
        o,
        signed,
        cert,
        pay,
        refund,
    }
}

impl PointLock {
    fn id(&self) -> ProposalId {
        self.signed.proposal().id()
    }

    /// The claim of one item of `branch` naming `preimage`, its activation
    /// advertised if `activated`, signed; its request and witness.
    fn file(
        &self,
        branch: Branch,
        preimage: Option<[u8; 32]>,
        activation: Option<&Activation>,
    ) -> Result<(Publication, Request, Witness), licash::Error> {
        let d = match branch {
            Branch::Pay => &self.pay,
            Branch::Refund => &self.refund,
        };
        let item = Item::Pending {
            message: d.message().clone(),
            amount: d.amount(),
            blinding: d.blinding(),
            source: self.id(),
            branch,
            index: 0,
            preimage,
        };
        let parts = self.o.base.parts();
        let records = (activation.iter())
            .map(|a| ActivationRecord {
                source: self.id(),
                reference: a.reference,
            })
            .collect();
        let unsigned = UnsignedClaim::new(
            claim::Context {
                base: self.o.base.digest(),
                deposit: parts.deposit,
                cap: parts.cap,
            },
            &parts.keyset,
            4,
            claim::Parts {
                items: vec![item],
                sources: vec![Source::Admitted(self.cert.clone())],
                activations: records,
                authorizations: vec![d.message().clone()],
            },
            LIMIT,
        )?;
        let p = Publication::sign(unsigned, &hold_keys(std::slice::from_ref(d)), LIMIT)?;
        let request = Request {
            amount: 4,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes: vec![],
            sources: vec![SourceWitness::Certified {
                proposal: self.signed.proposal().clone(),
                signatures: self.signed.signatures().to_vec(),
            }],
            activations: base_activations(activation.iter().map(|a| a.inclusion.clone()).collect()),
            funded: vec![],
        };
        Ok((p, request, witness))
    }
}

#[test]
fn a_point_locks_pay_is_owed_on_an_activation_of_its_scalar() {
    let (chain, activation) = activated_chain();
    let l = point_lock(POINT_GRAPH, Z);
    let (p, request, witness) = l.file(Branch::Pay, Some(Z), Some(&activation)).unwrap();
    let owed = decide(&l.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
    assert_eq!((owed.owed, owed.ineligible), (4, None));
    // Without an activation a Pay is owed nothing, the lock's expiry or not.
    let (p, request, witness) = l.file(Branch::Pay, Some(Z), None).unwrap();
    let owed = decide(&l.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
    assert_eq!((owed.owed, owed.ineligible), (0, None));

    // A claim names the scalar of the point, not the hash of it.
    assert!(l.file(Branch::Pay, Some([84; 32]), None).is_err());
    let image = licash::spend::lock_hash(&Z);
    assert!(l.file(Branch::Pay, Some(image), None).is_err());
    assert!(l.file(Branch::Pay, None, None).is_err());
    assert!(l.file(Branch::Refund, Some(Z), None).is_err());

    // An activation of another scalar than the point's is no activation of it.
    let other = point_lock(POINT_GRAPH, [84; 32]);
    let (p, request, witness) = other
        .file(Branch::Pay, Some([84; 32]), Some(&activation))
        .unwrap();
    let owed = decide(&other.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
    assert_eq!((owed.owed, owed.ineligible.is_some()), (0, true));
}

#[test]
fn the_scalar_of_a_point_lock_voids_its_refund_and_no_other_secret_does() {
    let (chain, _) = activated_chain();
    let l = point_lock(POINT_GRAPH, Z);
    let (p, request, witness) = l.file(Branch::Refund, None, None).unwrap();
    let cited = |preimage| Evidence::PayPreimage {
        source: l.id(),
        preimage,
    };
    let void = decide(&l.o, &request, &p, &witness, &[cited(Z)], Some(&chain)).unwrap();
    assert_eq!((void.mask, void.owed), (0b1, 0));
    let posted = disclosures(&[cited(Z)]).unwrap();
    assert_eq!((posted.values[0], &void.disclosures), (Z, &posted));
    for wrong in [licash::spend::lock_hash(&Z), [0; 32], [84; 32], [0xff; 32]] {
        assert!(
            decide(&l.o, &request, &p, &witness, &[cited(wrong)], Some(&chain)).is_err(),
            "{wrong:?}"
        );
    }
}

#[test]
fn a_claim_of_a_point_lock_is_ineligible_before_the_graph_that_reads_them() {
    let (chain, activation) = activated_chain();
    assert_eq!(POINT_GRAPH, recovery::TX_LOCK_FROM + 1);
    assert!(recovery::point_locks(POINT_GRAPH) && !recovery::point_locks(POINT_GRAPH - 1));
    for graph in [recovery::SLIM_FROM, POINT_GRAPH - 2, POINT_GRAPH - 1] {
        let l = point_lock(graph, Z);
        for (branch, preimage, shown) in [
            (Branch::Pay, Some(Z), Some(&activation)),
            (Branch::Pay, Some(Z), None),
            (Branch::Refund, None, None),
        ] {
            let (p, request, witness) = l.file(branch, preimage, shown).unwrap();
            let owed = decide(&l.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
            assert_eq!((owed.owed, owed.ineligible.is_some()), (0, true), "{graph}");
            // And against evidence, as any ineligible claim.
            let cited = [Evidence::PayPreimage {
                source: l.id(),
                preimage: Z,
            }];
            assert!(decide(&l.o, &request, &p, &witness, &cited, Some(&chain)).is_err());
        }
    }
}

/// A payer's lock of her own 4 sat note, to Carol, its refund of 4 back to
/// her, under `terms`, which the hub never certified: she files its refund
/// on her own inputs, owed once the lock expired at depth (the chain's seven
/// blocks pass its 4 + 3).
struct OwnLock {
    o: Opened,
    own: Derivation,
    own_note: Note,
    refund: Derivation,
    signed: SignedProposal,
}

fn own_lock(graph: u32, terms: impl Into<licash::spend::LockTerms>) -> OwnLock {
    let o = open_at(graph);
    let keyset = o.base.parts().keyset.clone();
    let own = derive(SPEND, &hold(), 4, 23, 40);
    let own_note = mint(&o.issuer, &keyset, &own);
    let refund = derive(SPEND, &hold(), 4, 67, 0);
    let carol = derive(53, &HoldRoot::from_seed(&[11; 32]).unwrap(), 4, 31, 0);
    let lock = TimedLock::new(terms, vec![outd(&refund)], Msat::ZERO).unwrap();
    let body = proposal(
        &keyset,
        std::slice::from_ref(&own_note),
        point(47),
        vec![outd(&carol)],
        Some(lock),
    )
    .unwrap();
    let signed = sign_with(
        &keyset,
        body,
        std::slice::from_ref(&own_note),
        Authorization::Plain,
        &[owner(SPEND, 23, 40)],
    )
    .unwrap();
    OwnLock {
        o,
        own,
        own_note,
        refund,
        signed,
    }
}

impl OwnLock {
    fn id(&self) -> ProposalId {
        self.signed.proposal().id()
    }

    fn file(&self, terms: OwnTerms) -> (Publication, Request, Witness) {
        let items = vec![Item::Pending {
            message: self.refund.message().clone(),
            amount: self.refund.amount(),
            blinding: self.refund.blinding(),
            source: self.id(),
            branch: Branch::Refund,
            index: 0,
            preimage: None,
        }];
        let sources = vec![Source::OwnInputs {
            id: self.id(),
            inputs: vec![self.own_note.message().clone()],
            terms,
        }];
        let signers = [self.refund.clone(), self.own.clone()];
        let unsigned = claim(&self.o, items, sources, vec![], &signers, 4);
        let p = Publication::sign(unsigned, &hold_keys(&signers), LIMIT).unwrap();
        let request = Request {
            amount: 4,
            claim_digest: *p.claim().digest(),
        };
        let witness = Witness {
            notes: vec![],
            sources: vec![SourceWitness::Signed {
                signed: self.signed.clone(),
                notes: vec![self.own_note.clone()],
            }],
            activations: vec![],
            funded: vec![],
        };
        (p, request, witness)
    }
}

fn point_terms_of(key: [u8; 32]) -> PointTerms {
    let cp = genesis();
    PointTerms::new(cp.profile(), cp.commitment(), 4, 3, scalar_key(key)).unwrap()
}

#[test]
fn a_payers_refund_of_a_point_lock_the_hub_never_certified_is_owed_from_graph_21() {
    let (chain, _) = activated_chain();
    let terms = point_terms_of(Z);
    let l = own_lock(POINT_GRAPH, terms.clone());
    let (p, request, witness) = l.file(terms.clone().into());
    let owed = decide(&l.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
    assert_eq!((owed.owed, owed.ineligible), (4, None));

    // Not before it expired at depth: the chain at its checkpoint alone.
    let early = decide(&l.o, &request, &p, &witness, &[], None).unwrap();
    assert_eq!((early.owed, early.ineligible), (0, None));

    // Its scalar, cited by the hub, voids the refund; no other secret does.
    let cited = |preimage| Evidence::PayPreimage {
        source: l.id(),
        preimage,
    };
    let void = decide(&l.o, &request, &p, &witness, &[cited(Z)], Some(&chain)).unwrap();
    assert_eq!((void.mask, void.owed), (0b1, 0));
    for wrong in [licash::spend::lock_hash(&Z), [84; 32]] {
        assert!(decide(&l.o, &request, &p, &witness, &[cited(wrong)], Some(&chain)).is_err());
    }

    // Her inputs, spent by a spend of hers the hub holds, void it as they do
    // a hash lock's.
    let spent = spend(
        &l.o,
        std::slice::from_ref(&l.own_note),
        &[owner(SPEND, 23, 40)],
        vec![bob(4, 0)],
    );
    let evidence = Evidence::Spend {
        signed: spent,
        unlock: None,
    };
    let voided = decide(&l.o, &request, &p, &witness, &[evidence], Some(&chain)).unwrap();
    assert_eq!((voided.mask, voided.owed), (0b1, 0));

    // The body's terms are the claim's: a hash lock's, or another point's, is
    // a source body that differs.
    for other in [terms_of_hash(), OwnTerms::Point(point_terms_of([84; 32]))] {
        let (p, request, witness) = l.file(other);
        let owed = decide(&l.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
        assert_eq!((owed.owed, owed.ineligible.is_some()), (0, true));
    }

    // The publication names it as a source of tag 3, its 74 bytes of terms
    // after its inputs.
    let bytes = p.to_bytes(Format::Tx);
    let mut named = vec![3];
    named.extend(l.id().as_bytes());
    named.extend(1u32.to_be_bytes());
    named.extend(l.own_note.message().to_bytes());
    named.extend(terms.to_bytes());
    assert_eq!(terms.to_bytes().len(), 74);
    assert!(bytes.windows(named.len()).any(|w| w == named));
}

fn terms_of_hash() -> OwnTerms {
    terms().into()
}

#[test]
fn a_payers_refund_of_a_point_lock_is_refused_before_graph_21() {
    let (chain, _) = activated_chain();
    let terms = point_terms_of(Z);
    for graph in [recovery::SLIM_FROM, recovery::TX_LOCK_FROM] {
        let l = own_lock(graph, terms.clone());
        let (p, request, witness) = l.file(terms.clone().into());
        let owed = decide(&l.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
        assert_eq!((owed.owed, owed.ineligible.is_some()), (0, true), "{graph}");
    }
}

#[test]
fn a_payers_refund_of_a_hash_lock_keeps_its_bytes_at_every_graph() {
    let (chain, _) = activated_chain();
    for graph in [recovery::SLIM_FROM, recovery::TX_LOCK_FROM, POINT_GRAPH] {
        let l = own_lock(graph, terms());
        let (p, request, witness) = l.file(terms().into());
        let owed = decide(&l.o, &request, &p, &witness, &[], Some(&chain)).unwrap();
        assert_eq!((owed.owed, owed.ineligible), (4, None), "{graph}");
        let mut named = vec![1];
        named.extend(l.id().as_bytes());
        named.extend(1u32.to_be_bytes());
        named.extend(l.own_note.message().to_bytes());
        named.extend(terms().to_bytes());
        let bytes = p.to_bytes(Format::at(graph));
        assert!(bytes.windows(named.len()).any(|w| w == named), "{graph}");
    }
}
