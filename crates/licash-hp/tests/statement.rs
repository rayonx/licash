//! The Hub's statement on an exit as Bitcoin shows it: blocks on regtest's
//! genesis (Base's checkpoint) carrying her request, her publication of a
//! filing, the Hub's response and its disclosure.

use bitcoin::hashes::{hash160, Hash as _};
use k256::Scalar;
use licash::{
    authorization::{Authorization, PreparedGrant, SignedProposal},
    base::{Base, ChainTerms, Close, Fees, GraphTerms, Limits, Parts, Party, Recipe},
    chain::{ActivationRef, Checkpoint, Inclusion},
    claim::{self, ActivationRecord, Branch, Item, Source, UnsignedClaim},
    crypto::{self, Point},
    note::{Derivation, HoldRoot, IssuerKeys, Keyset, Note},
    recovery::{
        disclosures, ActivationWitness, Evidence, Filing, Format, Publication, SourceWitness,
        Witness,
    },
    spend::{ChainProfile, FundedOutput, Output, Proposal},
};
use licash_hp::{check, contract, decide, HubInput, Refusal, RequestKeys, C};
use licash_statement::{
    btc::{bare_tx, sha256d, Header, OutPoint},
    checksum_digits,
    testing::{headers_on, published, request_on, request_witness, respond_block},
    Exit, Hash, SLOT_VOUT,
};

const SEED: [u8; 32] = [7; 32];
const SPEND: u64 = 17;
const LIMIT: usize = 128;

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
/// The graph id the contracts are opened on: `LICASH_HP_GRAPH` if set,
/// to run the suite under the compact filing's (`recovery::COMPACT_FROM`).
fn graph() -> u32 {
    std::env::var("LICASH_HP_GRAPH").map_or(7, |n| n.parse().expect("LICASH_HP_GRAPH"))
}
fn base(keyset: Keyset, nonce: u8) -> Base {
    base_on(keyset, nonce, graph())
}

/// Her request's one-time keys, which every Base here binds.
fn keys() -> RequestKeys {
    signed_request(3, &[0; 32], 0).0
}
fn base_on(keyset: Keyset, nonce: u8, id: u32) -> Base {
    let checkpoint = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    base_with(keyset, nonce, id, checkpoint)
}
/// [`base_on`] of a contract whose checkpoint is `checkpoint`.
fn base_with(keyset: Keyset, nonce: u8, id: u32, checkpoint: Checkpoint) -> Base {
    let mut deposit = [31; 36];
    deposit[32..].copy_from_slice(&7u32.to_le_bytes());
    // The slim graph has no reserve of hers and no default close.
    let free = licash::recovery::reserve_free(id);
    Base::new(Parts {
        nonce: [nonce; 32],
        holder_wots: keys().digest(),
        funded: [1; 32],
        claim_key: point(19).x_only(),
        keyset,
        deposit,
        cap: 128,
        parties: [party(23), party(29)],
        graph: GraphTerms {
            id,
            unit_sats: 1,
            bits: 21,
            low_bits: 9,
            deposit_units: 4,
            close_height: 1_000,
            reserve_alice: if free { 0 } else { 20_000 },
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
            checkpoint,
            funding_depth: 1,
            work_depth: 6,
            max_headers: 1_000 + pad() as u32,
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
        close: match free {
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

fn derive(root: u64, hold: &HoldRoot, denom: u64, shared: u8, index: u32) -> Derivation {
    Derivation::derive(
        licash::amount::Msat::sats(denom),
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
/// The public-issuance context the fixtures' notes are issued under.
const MINT_CTX: [u8; 32] = [0xAB; 32];

/// The note of `d`, issued in public as a mint or a deposit does: the Hub
/// saw its amount.
fn mint(keys: &IssuerKeys, _keyset: &Keyset, d: &Derivation) -> Note {
    let keyset = keys.keyset();
    let issued = keys
        .value()
        .issue(&MINT_CTX, 0, &d.commitment(keyset))
        .unwrap();
    Note::new(keyset, d.opening(), MINT_CTX, 0, issued).unwrap()
}
/// The proposal of `inputs` to `to`, of no fee.
fn proposal(keyset: &Keyset, inputs: &[Note], to: Vec<Output>) -> Proposal {
    Proposal::new(
        keyset,
        inputs.iter().map(|n| n.message().clone()).collect(),
        point(43),
        to,
        licash::amount::Msat::ZERO,
        None,
    )
    .unwrap()
}
fn settled(d: &Derivation) -> Item {
    Item::Settled {
        message: d.message().clone(),
        amount: d.amount(),
        blinding: d.blinding(),
    }
}
fn hold_keys(ds: &[Derivation]) -> Vec<(licash::note::Message, crypto::ScalarBytes)> {
    ds.iter()
        .map(|d| (d.message().clone(), d.hold_key(&hold()).unwrap()))
        .collect()
}

/// A contract, its issuer, and a filed claim: the filing's bytes and the
/// `(b, E)` her request signs.
struct Filed {
    issuer: IssuerKeys,
    base: Base,
    bytes: Vec<u8>,
    b: u32,
    e: Hash,
}

fn file(
    issuer: IssuerKeys,
    base: Base,
    parts: claim::Parts,
    signers: &[Derivation],
    b: u32,
    witness: Witness,
) -> Filed {
    let p = base.parts();
    let unsigned = UnsignedClaim::new(
        claim::Context {
            base: base.digest(),
            deposit: p.deposit,
            cap: p.cap,
        },
        &p.keyset,
        b,
        parts,
        LIMIT,
    )
    .unwrap();
    let publication = Publication::sign(unsigned, &hold_keys(signers), LIMIT).unwrap();
    let e = *publication.claim().digest();
    let bytes = Filing::new(publication, witness)
        .unwrap()
        .to_bytes(Format::of(&base));
    Filed {
        issuer,
        base,
        bytes,
        b,
        e,
    }
}

/// 32 notes of 4, of which the holder paid 16 to Bob after her backup;
/// she claims all 32, b = 128. The Hub's evidence: the spend.
fn stale() -> (Filed, Evidence) {
    stale_on(graph())
}
/// [`stale`] on a contract of graph id `id`.
fn stale_on(id: u32) -> (Filed, Evidence) {
    let checkpoint = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    stale_with(id, checkpoint)
}
/// [`stale_on`] of a contract whose checkpoint is `checkpoint`.
fn stale_with(id: u32, checkpoint: Checkpoint) -> (Filed, Evidence) {
    stale_of(id, checkpoint, |parts| parts)
}
/// [`stale_with`] of a Base of the parts `tweak` makes of its own.
fn stale_of(id: u32, checkpoint: Checkpoint, tweak: impl Fn(Parts) -> Parts) -> (Filed, Evidence) {
    stale_sized(32, id, checkpoint, tweak)
}
/// [`stale_of`] of `n` notes (a multiple of 4), half of them paid to Bob in
/// `n / 4` outputs of 8, claimed with b = 4 n. The Base's cap is that of `n`
/// notes at least.
fn stale_sized(
    n: u32,
    id: u32,
    checkpoint: Checkpoint,
    tweak: impl Fn(Parts) -> Parts,
) -> (Filed, Evidence) {
    let issuer = IssuerKeys::random();
    let keyset = issuer.keyset().clone();
    let base = base_with(keyset.clone(), 53, id, checkpoint);
    let mut parts = tweak(base.parts().clone());
    parts.cap = parts.cap.max(4 * n);
    let base = Base::new(parts).unwrap();
    let keyset = base.parts().keyset.clone();
    let ds: Vec<_> = (0..n).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&issuer, &keyset, d)).collect();
    let owners: Vec<_> = (0..n / 2).map(|i| owner(SPEND, 23, i)).collect();
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    let to = (0..n / 4)
        .map(|i| Output::from_derivation(&keyset, &derive(41, &bob, 8, 29, i)).unwrap())
        .collect();
    let proposal = proposal(&keyset, &notes[..(n / 2) as usize], to);
    let signed = SignedProposal::sign(&keyset, proposal, Authorization::Plain, &owners).unwrap();
    let parts = claim::Parts {
        items: ds.iter().map(settled).collect(),
        sources: vec![],
        activations: vec![],
        authorizations: sorted(&ds),
    };
    let witness = Witness {
        notes: notes.clone(),
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let filed = file(issuer, base, parts, &ds, 4 * n, witness);
    let spent = Evidence::Spend {
        signed,
        unlock: None,
    };
    (filed, spent)
}

/// Under a Base that funds her part with 32 notes of 4, which the Hub
/// issued her; she spent 16 of them to Bob after her backup and claims all
/// 32 as funded, b = 128. The Hub's evidence: the spend.
fn funded_notes() -> (Filed, Evidence) {
    let issuer = IssuerKeys::random();
    let keyset = issuer.keyset().clone();
    let ds: Vec<_> = (0..32).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let outputs: Vec<_> = ds
        .iter()
        .map(|d| FundedOutput::from_opening(&keyset, d.opening()).unwrap())
        .collect();
    let mut parts = base(keyset.clone(), 53).parts().clone();
    parts.funded = licash::spend::funded_root(&outputs).unwrap();
    parts.graph.deposit_units = 128;
    let base = Base::new(parts).unwrap();
    let notes: Vec<_> = ds.iter().map(|d| mint(&issuer, &keyset, d)).collect();
    let owners: Vec<_> = (0..16).map(|i| owner(SPEND, 23, i)).collect();
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    let to = (0..8)
        .map(|i| Output::from_derivation(&keyset, &derive(41, &bob, 8, 29, i)).unwrap())
        .collect();
    let proposal = proposal(&keyset, &notes[..16], to);
    let signed = SignedProposal::sign(&keyset, proposal, Authorization::Plain, &owners).unwrap();
    let parts = claim::Parts {
        items: ds
            .iter()
            .enumerate()
            .map(|(i, d)| Item::Funded {
                message: d.message().clone(),
                amount: d.amount(),
                index: i as u32,
                blinding: d.blinding(),
            })
            .collect(),
        sources: vec![],
        activations: vec![],
        authorizations: sorted(&ds),
    };
    let witness = Witness {
        notes: vec![],
        sources: vec![],
        activations: vec![],
        funded: outputs,
    };
    let filed = file(issuer, base, parts, &ds, 128, witness);
    let spent = Evidence::Spend {
        signed,
        unlock: None,
    };
    (filed, spent)
}

fn sorted(ds: &[Derivation]) -> Vec<licash::note::Message> {
    let mut m: Vec<_> = ds.iter().map(|d| d.message().clone()).collect();
    m.sort();
    m
}

fn scalar_key(secret: [u8; 32]) -> Point {
    let t = crypto::ScalarBytes(secret).to_nonzero().unwrap();
    Point::from_projective(&crypto::generator_mul(&t))
}

/// Block 1 on regtest's genesis, Base's checkpoint, carrying a transaction
/// that publishes `scalar`: its header, and the activation it makes of the
/// locks paid by it.
fn activation_block(scalar: &[u8; 32]) -> ([u8; 80], ActivationRef, Inclusion) {
    use bitcoin::{
        absolute,
        block::{Header as BlockHeader, Version},
        consensus::{deserialize, serialize},
        pow::CompactTarget,
        transaction, Amount, Block, OutPoint as Outpoint, ScriptBuf, Transaction, TxIn, TxOut,
        Txid,
    };
    let pair = |a: &[u8; 32], b: &[u8; 32]| {
        bitcoin::hashes::sha256d::Hash::hash(&[a.as_slice(), b.as_slice()].concat()).to_byte_array()
    };
    let genesis = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    let previous: BlockHeader = deserialize(genesis.header()).unwrap();
    let reserved = [7u8; 32];
    let mut txdata = vec![
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: Outpoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![1, 1, 0]),
                witness: bitcoin::Witness::from_slice(&[reserved]),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        },
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: Outpoint {
                    txid: Txid::from_byte_array([17; 32]),
                    vout: 1,
                },
                witness: bitcoin::Witness::from_slice(&[vec![1; 3], vec![0x51]]),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(licash::chain::activation_script(scalar)),
            }],
        },
    ];
    let wtxid = |tx: &Transaction| tx.compute_wtxid().to_byte_array();
    let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
    script.extend(pair(&pair(&[0; 32], &wtxid(&txdata[1])), &reserved));
    txdata[0].output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::from_bytes(script),
    });
    let mut block = Block {
        header: BlockHeader {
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
    let raw = serialize(&block);
    let reference = ActivationRef {
        height: 1,
        block_hash: block.block_hash().to_byte_array(),
        txid: block.txdata[1].compute_txid().to_byte_array(),
        output: 0,
    };
    let inclusion = Inclusion::capture(&raw, 1, raw.len()).unwrap();
    (
        serialize(&block.header).try_into().unwrap(),
        reference,
        inclusion,
    )
}

/// The scalar the point locks of [`point_locks`] are paid by: the one the
/// block it makes activations of publishes.
const PAID: [u8; 32] = [83; 32];
/// The scalar of the point lock of her own notes, which no block publishes.
const UNPAID: [u8; 32] = [84; 32];

/// A claim on a contract of graph `id` of 12, of which 8 is owed: the Pay
/// of a point lock the hub certified, activated on Bitcoin and paid by its
/// scalar ([`PAID`]), and the Refund of one of her own notes that the hub
/// never certified, filed on her inputs ([`Source::OwnInputs`]), both of 4;
/// and a note of 4 she spent after, which the hub's evidence voids. Also the
/// header the exit needs before her request, which makes the activation.
fn point_locks(id: u32) -> (Filed, [u8; 80], Evidence) {
    let issuer = IssuerKeys::random();
    let genesis = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    let base = base_with(issuer.keyset().clone(), 53, id, genesis.clone());
    let keyset = base.parts().keyset.clone();
    let terms = |scalar| {
        licash::spend::PointTerms::new(
            genesis.profile(),
            genesis.commitment(),
            4,
            3,
            scalar_key(scalar),
        )
        .unwrap()
    };
    let locked = |inputs: &[Note], eph, to: &Derivation, refund: &Derivation, scalar, owner| {
        let lock = licash::spend::TimedLock::new(
            terms(scalar),
            vec![Output::from_derivation(&keyset, refund).unwrap()],
            licash::amount::Msat::ZERO,
        )
        .unwrap();
        let body = Proposal::new(
            &keyset,
            inputs.iter().map(|n| n.message().clone()).collect(),
            point(eph),
            vec![Output::from_derivation(&keyset, to).unwrap()],
            licash::amount::Msat::ZERO,
            Some(lock),
        )
        .unwrap();
        SignedProposal::sign(&keyset, body, Authorization::Plain, &[owner]).unwrap()
    };
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    let carol = HoldRoot::from_seed(&[11; 32]).unwrap();
    let (pay, refund) = (
        derive(SPEND, &hold(), 4, 61, 0),
        derive(SPEND, &hold(), 4, 67, 0),
    );
    let own = derive(SPEND, &hold(), 4, 23, 40);
    let (bob_note, own_note) = (
        mint(&issuer, &keyset, &derive(41, &bob, 4, 29, 0)),
        mint(&issuer, &keyset, &own),
    );
    let paid = locked(
        std::slice::from_ref(&bob_note),
        43,
        &pay,
        &derive(41, &bob, 4, 67, 0),
        PAID,
        owner(41, 29, 0),
    );
    let mine = locked(
        std::slice::from_ref(&own_note),
        47,
        &derive(53, &carol, 4, 31, 0),
        &refund,
        UNPAID,
        owner(SPEND, 23, 40),
    );
    let (paid_id, mine_id) = (paid.proposal().id(), mine.proposal().id());
    let (header, reference, inclusion) = activation_block(&PAID);
    let spent_note = derive(SPEND, &hold(), 4, 23, 0);
    let spent = spend_of(&keyset, &mint(&issuer, &keyset, &spent_note), &bob);
    let pending = |d: &Derivation, source, branch, preimage| Item::Pending {
        message: d.message().clone(),
        amount: d.amount(),
        blinding: d.blinding(),
        source,
        branch,
        index: 0,
        preimage,
    };
    let mut sources = vec![
        (
            paid_id,
            Source::Admitted(licash::source::Certificate::attest(&issuer, &paid).unwrap()),
            SourceWitness::Certified {
                proposal: paid.proposal().clone(),
                signatures: paid.signatures().to_vec(),
            },
        ),
        (
            mine_id,
            Source::OwnInputs {
                id: mine_id,
                inputs: vec![own_note.message().clone()],
                terms: terms(UNPAID).into(),
            },
            SourceWitness::Signed {
                signed: mine,
                notes: vec![own_note],
            },
        ),
    ];
    sources.sort_by_key(|(id, ..)| *id);
    let signers = [pay.clone(), refund.clone(), own, spent_note.clone()];
    let parts = claim::Parts {
        items: vec![
            settled(&spent_note),
            pending(&pay, paid_id, Branch::Pay, Some(PAID)),
            pending(&refund, mine_id, Branch::Refund, None),
        ],
        sources: sources.iter().map(|(_, s, _)| s.clone()).collect(),
        activations: vec![ActivationRecord {
            source: paid_id,
            reference,
        }],
        authorizations: sorted(&signers),
    };
    let witness = Witness {
        notes: vec![mint(&issuer, &keyset, &spent_note)],
        sources: sources.into_iter().map(|(.., w)| w).collect(),
        activations: vec![ActivationWitness {
            inclusion,
            anchor: Some(genesis),
        }],
        funded: vec![],
    };
    (
        file(issuer, base, parts, &signers, 12, witness),
        header,
        spent,
    )
}

/// The spend of `note` to Bob, as the hub cites it.
fn spend_of(keyset: &Keyset, note: &Note, bob: &HoldRoot) -> Evidence {
    let to = Output::from_derivation(keyset, &derive(41, bob, 4, 29, 7)).unwrap();
    let body = proposal(keyset, std::slice::from_ref(note), vec![to]);
    let signed =
        SignedProposal::sign(keyset, body, Authorization::Plain, &[owner(SPEND, 23, 0)]).unwrap();
    cite(Evidence::Spend {
        signed,
        unlock: None,
    })
}

/// The exit on regtest's genesis: her request of `b` and `e` (block 1),
/// her publication carrying `claim` (block 2), six blocks, the Hub's
/// response of `b2` (block 9), six blocks.
fn exit(base: &Base, b: u32, e: &Hash, claim: &[u8], b2: u32) -> Exit {
    signed_exit(base, &signed_request(3, e, b).1, claim, b2)
}

/// Empty headers between the checkpoint and her request, for measuring
/// what a header costs the statement: `LICASH_HP_PAD`, none if unset.
fn pad() -> usize {
    std::env::var("LICASH_HP_PAD").map_or(0, |n| n.parse().expect("LICASH_HP_PAD"))
}

/// [`exit`] with her request's witness `witness`, on [`pad`] headers.
fn signed_exit(base: &Base, witness: &[Vec<u8>], claim: &[u8], b2: u32) -> Exit {
    carried_exit(base, witness, claim, b2, published)
}

/// [`signed_exit`], her publication made by `publish`: in nulldata
/// ([`published`]) or in a leaf's envelope
/// ([`licash_statement::testing::leaf_published`]).
fn carried_exit(
    base: &Base,
    witness: &[Vec<u8>],
    claim: &[u8],
    b2: u32,
    publish: fn(&Hash, &OutPoint, &[u8]) -> licash_statement::SlotSpend,
) -> Exit {
    let padding = headers_on(&contract(base).checkpoint.hash, pad());
    carried_exit_after(base, padding, witness, claim, b2, publish)
}

/// [`carried_exit`] on the blocks `padding` (on Base's checkpoint) in
/// place of [`pad`] empty ones.
fn carried_exit_after(
    base: &Base,
    padding: Vec<[u8; 80]>,
    witness: &[Vec<u8>],
    claim: &[u8],
    b2: u32,
    publish: fn(&Hash, &OutPoint, &[u8]) -> licash_statement::SlotSpend,
) -> Exit {
    let c = contract(base);
    let tip = padding.last().map_or(c.checkpoint.hash, |h| sha256d(h));
    let (rh, request) = request_on(&tip, &c.deposit, witness);
    let slot = OutPoint {
        txid: request.txid().unwrap(),
        vout: SLOT_VOUT,
    };
    let publish = publish(&sha256d(&rh), &slot, claim);
    let mut headers = padding;
    headers.extend([rh, publish.header]);
    headers.extend(headers_on(&sha256d(&publish.header), 6));
    let (h, respond) = respond_block(&sha256d(headers.last().unwrap()), &request.tx, b2);
    headers.push(h);
    headers.extend(headers_on(&sha256d(&h), 6));
    Exit {
        headers,
        request,
        publish,
        respond,
        disclosure: None,
    }
}

/// The Hub discloses `bytes` spending the response's slot, in a block on
/// the exit's last; six blocks on it.
fn disclose(exit: &mut Exit, bytes: &[u8]) {
    let slot = OutPoint {
        txid: sha256d(&bare_tx(&exit.respond.tx).unwrap()),
        vout: SLOT_VOUT,
    };
    let d = published(&sha256d(exit.headers.last().unwrap()), &slot, bytes);
    exit.headers.push(d.header);
    exit.headers.extend(headers_on(&sha256d(&d.header), 6));
    exit.disclosure = Some(d);
}

/// The Hub discloses `bytes` spending the response's slot as `publish`
/// carries them, in the block `after` blocks above the response's (one of
/// [`carried_exit`]'s, the six on it made `after - 1`); six blocks on it.
fn disclose_after(
    exit: &mut Exit,
    bytes: &[u8],
    after: usize,
    publish: fn(&Hash, &OutPoint, &[u8]) -> licash_statement::SlotSpend,
) {
    let respond = exit.headers.len() - 7;
    exit.headers.truncate(respond + 1);
    let gap = headers_on(&sha256d(&exit.headers[respond]), after - 1);
    exit.headers.extend(gap);
    let slot = OutPoint {
        txid: sha256d(&bare_tx(&exit.respond.tx).unwrap()),
        vout: SLOT_VOUT,
    };
    let d = publish(&sha256d(exit.headers.last().unwrap()), &slot, bytes);
    exit.headers.push(d.header);
    exit.headers.extend(headers_on(&sha256d(&d.header), 6));
    exit.disclosure = Some(d);
}

fn input(base: &Base, exit: Exit, evidence: Vec<Evidence>) -> HubInput {
    HubInput {
        base: base.clone(),
        exit,
        evidence,
        keys: keys(),
        invalid: 0,
        chain: None,
        other_e: None,
    }
}

/// A one-time key of `bytes` bytes from `seed`: its chain ends, and its
/// signature on `msg` as the witness carries it (bottom first: each
/// digit's hash, then the digit), as `lichen_wots` signs.
fn wots(seed: u8, msg: &[u8]) -> (Vec<[u8; 20]>, Vec<Vec<u8>>) {
    let chain = |h: [u8; 20], n: u8| (0..n).fold(h, |h, _| hash160::Hash::hash(&h).to_byte_array());
    let mut digits: Vec<u8> = msg.iter().flat_map(|b| [b >> 4, b & 0xf]).collect();
    let mut sum: u32 = digits.iter().map(|d| 15 - u32::from(*d)).sum();
    let at = digits.len();
    digits.resize(at + checksum_digits(msg.len()), 0);
    for d in digits[at..].iter_mut().rev() {
        *d = (sum % 16) as u8;
        sum /= 16;
    }
    let secret = |i: usize| hash160::Hash::hash(&[seed, i as u8]).to_byte_array();
    let ends = (0..digits.len()).map(|i| chain(secret(i), 15)).collect();
    let items = digits
        .iter()
        .enumerate()
        .flat_map(|(i, d)| {
            let digit = if *d == 0 { vec![] } else { vec![*d] };
            [chain(secret(i), *d).to_vec(), digit]
        })
        .collect();
    (ends, items)
}

/// Her keys from `seed`, and her request's witness signing `b` and `e`
/// under them.
fn signed_request(seed: u8, e: &Hash, b: u32) -> (RequestKeys, Vec<Vec<u8>>) {
    let (e_ends, mut witness) = wots(seed, e);
    let (b_ends, b_items) = wots(seed.wrapping_add(1), &b.to_be_bytes());
    witness.extend(b_items);
    witness.extend([vec![1; 64], vec![2; 64], vec![0x51], vec![0xc0; 33]]);
    (RequestKeys::new(b_ends, e_ends).unwrap(), witness)
}

/// A spend as the Hub cites it, by the signatures of every input of it:
/// all of them are her claim's, in these fixtures.
fn cite(spent: Evidence) -> Evidence {
    let Evidence::Spend { signed, unlock, .. } = spent else {
        return spent;
    };
    let all = (0..signed.proposal().inputs().len()).collect();
    licash::recovery::by_signature(&signed, unlock, &all).unwrap()
}

/// The inputs sp1/host measures the guest on (`licash-sp1 hp-exec`),
/// written to `LICASH_HP_INPUTS` if set: the 32-item claim the Hub
/// answers with a 16-note spend, the same claim unanswered, its like of
/// notes she funded her part of the contract with, and its like of a
/// contract whose cap is past its graph's bits, paid by a rest output.
#[test]
fn export_inputs() {
    let Ok(dir) = std::env::var("LICASH_HP_INPUTS") else {
        return;
    };
    let (f, spent) = stale();
    println!("filing: {} bytes", f.bytes.len());
    let answered = input(
        &f.base,
        exit(&f.base, f.b, &f.e, &f.bytes, 64),
        vec![cite(spent)],
    );
    let unanswered = input(&f.base, exit(&f.base, f.b, &f.e, &f.bytes, 127), vec![]);
    let (f, spent) = funded_notes();
    let funded = input(
        &f.base,
        exit(&f.base, f.b, &f.e, &f.bytes, 64),
        vec![cite(spent)],
    );
    let checkpoint = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    let (f, spent) = stale_of(graph(), checkpoint, |parts| Parts {
        cap: 1_023 + 600,
        graph: GraphTerms {
            bits: 10,
            ..parts.graph
        },
        ..parts
    });
    assert_eq!(licash_hp::payout(&f.base).rest, 600);
    let rested = input(
        &f.base,
        exit(&f.base, f.b, &f.e, &f.bytes, 64),
        vec![cite(spent)],
    );
    let inputs = [
        ("answered", answered),
        ("unanswered", unanswered),
        ("answered-funded", funded),
        ("answered-rest", rested),
    ];
    for (name, i) in inputs {
        let bytes = i.to_bytes();
        println!("{name}: {} input bytes, {:?}", bytes.len(), check(&i).err());
        std::fs::write(format!("{dir}/{name}.bin"), bytes).unwrap();
    }
}

/// With `LICASH_HP_INPUTS` set, the statement's input of the most evidence
/// a claim may need (`worst.bin`, docs/sp1.md): each of her 32 settled notes
/// spent in a spend of its own of the most inputs and outputs a proposal
/// may have, 63 other notes with it, each cited as the Hub cites it, by her
/// signature alone; and `worst-alone.bin`, each spent alone to one output,
/// whose bodies are the least. Printed: their bytes, of which their
/// spends' bodies, and how long the statement takes natively, beside the
/// answered input's. The same of the most items a claim names
/// ([`licash::claim::MAX_ITEMS`], 64) as `worst-64.bin`, `worst-alone-64.bin`
/// and `answered-64.bin`: a claim of that many items has at most as many
/// evidence, each of which must void an item (or execute a source, whose
/// items count too), so none has the 2 * 64 the statement reads.
#[test]
fn export_worst_inputs() {
    let Ok(dir) = std::env::var("LICASH_HP_INPUTS") else {
        return;
    };
    worst_inputs(&dir, 32, "");
    worst_inputs(&dir, licash::claim::MAX_ITEMS as u32, "-64");
    most_evidence(&dir);
}

/// `worst-128.bin` (`LICASH_HP_INPUTS`, docs/sp1.md): the most evidence a
/// statement reads, [`licash::recovery::MAX_EVIDENCE`]. A claim of the most
/// items is of half of them settled and half the pending outputs of the
/// plain sources that spend them; its evidence the sources' own spends, each
/// cited again and again (a spend that executes a plain source values its
/// fallback each time it is cited, so none is refused), and another spend of
/// the last source's note, which voids it and its output.
fn most_evidence(dir: &str) {
    let n = licash::claim::MAX_ITEMS as u32 / 2;
    let issuer = IssuerKeys::random();
    let keyset = issuer.keyset().clone();
    let base = {
        let mut parts = base_on(keyset.clone(), 53, graph()).parts().clone();
        parts.cap = parts.cap.max(4 * n);
        Base::new(parts).unwrap()
    };
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    let ds: Vec<_> = (0..n).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let outs: Vec<_> = (0..n).map(|i| derive(SPEND, &hold(), 4, 71, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&issuer, &keyset, d)).collect();
    let (mut sources, mut witnesses, mut pending) = (vec![], vec![], vec![]);
    let (mut decoys, mut own) = (vec![], vec![]);
    for i in 0..n as usize {
        let note = std::slice::from_ref(&notes[i]);
        let owners = [owner(SPEND, 23, i as u32)];
        let sign = |to: Output| {
            let proposal = proposal(&keyset, note, vec![to]);
            SignedProposal::sign(&keyset, proposal, Authorization::Plain, &owners).unwrap()
        };
        let mine = sign(Output::from_derivation(&keyset, &outs[i]).unwrap());
        let id = mine.proposal().id();
        sources.push(Source::Plain {
            id,
            inputs: vec![ds[i].message().clone()],
        });
        pending.push(Item::Pending {
            message: outs[i].message().clone(),
            source: id,
            branch: Branch::Pay,
            index: 0,
            amount: outs[i].amount(),
            blinding: outs[i].blinding(),
            preimage: None,
        });
        witnesses.push(SourceWitness::Signed {
            signed: mine.clone(),
            notes: vec![],
        });
        let decoy =
            sign(Output::from_derivation(&keyset, &derive(41, &bob, 4, 29, i as u32)).unwrap());
        decoys.push(Evidence::Spend {
            signed: decoy,
            unlock: None,
        });
        own.push(cite(Evidence::Spend {
            signed: mine,
            unlock: None,
        }));
    }
    // Sources and their witnesses in the order of their ids.
    let mut paired: Vec<_> = sources.into_iter().zip(witnesses).collect();
    paired.sort_by_key(|(source, _)| source.id());
    let (sources, witnesses): (Vec<_>, Vec<_>) = paired.into_iter().unzip();
    let signers: Vec<_> = ds.iter().chain(&outs).cloned().collect();
    let parts = claim::Parts {
        items: ds.iter().map(settled).chain(pending).collect(),
        sources,
        activations: vec![],
        authorizations: sorted(&signers),
    };
    let witness = Witness {
        notes,
        sources: witnesses,
        activations: vec![],
        funded: vec![],
    };
    let f = file(issuer, base, parts, &signers, 4 * n, witness);
    // The last source's own spend is not cited, but another spend of its
    // note, which voids it and its output: the claim is owed less than it
    // asks, which a response may say.
    own.pop();
    let mut evidence = vec![decoys.pop().unwrap()];
    for _ in 0..4 {
        evidence.extend(own.iter().cloned());
    }
    evidence.truncate(licash::recovery::MAX_EVIDENCE);
    while evidence.len() < licash::recovery::MAX_EVIDENCE {
        evidence.push(own[0].clone());
    }
    assert_eq!(evidence.len(), licash::recovery::MAX_EVIDENCE);
    let (owed, _) = decide(
        &f.base,
        &keys(),
        &exit(&f.base, f.b, &f.e, &f.bytes, 0),
        &evidence,
    )
    .unwrap();
    assert_eq!((owed.owed, &owed.ineligible), (4 * (n - 1), &None));
    let i = input(
        &f.base,
        exit(&f.base, f.b, &f.e, &f.bytes, owed.owed),
        evidence,
    );
    let bytes = i.to_bytes();
    check(&HubInput::from_bytes(&bytes).unwrap()).unwrap();
    println!("worst-128: {} input bytes", bytes.len());
    std::fs::write(format!("{dir}/worst-128.bin"), bytes).unwrap();
}

/// [`export_worst_inputs`] of a claim of `n` settled notes, its inputs
/// named `<name><suffix>`.
fn worst_inputs(dir: &str, n: u32, suffix: &str) {
    use licash::spend::{LEGACY_MAX_OUTPUTS, MAX_INPUTS};
    let issuer = IssuerKeys::random();
    let keyset = issuer.keyset().clone();
    let base = {
        let mut parts = base_on(keyset.clone(), 53, graph()).parts().clone();
        parts.cap = parts.cap.max(4 * n);
        Base::new(parts).unwrap()
    };
    let ds: Vec<_> = (0..n).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&issuer, &keyset, d)).collect();
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    let spends = |others: u32, outputs: u32| -> Vec<Evidence> {
        (0..n)
            .map(|i| {
                let shared = 100 + i as u8;
                let mut inputs = vec![notes[i as usize].clone()];
                inputs.extend(
                    (0..others)
                        .map(|j| mint(&issuer, &keyset, &derive(SPEND, &hold(), 4, shared, j))),
                );
                let mut owners = vec![owner(SPEND, 23, i)];
                owners.extend((0..others).map(|j| owner(SPEND, shared, j)));
                let denom = 4 * u64::from(others + 1) / u64::from(outputs);
                let to = (0..outputs)
                    .map(|j| {
                        Output::from_derivation(&keyset, &derive(41, &bob, denom, shared, j))
                            .unwrap()
                    })
                    .collect();
                let proposal = proposal(&keyset, &inputs, to);
                let signed =
                    SignedProposal::sign(&keyset, proposal, Authorization::Plain, &owners).unwrap();
                // As the Hub cites it: by the signature of her note alone.
                licash::recovery::by_signature(&signed, None, &[0].into()).unwrap()
            })
            .collect()
    };
    let parts = claim::Parts {
        items: ds.iter().map(settled).collect(),
        sources: vec![],
        activations: vec![],
        authorizations: sorted(&ds),
    };
    let witness = Witness {
        notes: notes.clone(),
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let f = file(issuer.clone(), base, parts, &ds, 4 * n, witness);
    let x = exit(&f.base, f.b, &f.e, &f.bytes, 0);
    // 64 notes of 4 to 16 outputs of 16; and one of 4 to one.
    let (most, alone) = (
        spends(MAX_INPUTS as u32 - 1, LEGACY_MAX_OUTPUTS as u32),
        spends(0, 1),
    );
    let bodies = |evidence: &[Evidence]| -> usize {
        (evidence.iter())
            .map(|e| match e {
                Evidence::Signed { body, .. } => body.len(),
                _ => 0,
            })
            .sum()
    };
    for spends in [&most, &alone] {
        let (owed, _) = decide(&f.base, &keys(), &x, spends).unwrap();
        assert_eq!(owed.owed, 0);
    }
    let (a, spent) = stale_sized(
        n,
        graph(),
        Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap(),
        |parts| parts,
    );
    let answered = input(
        &a.base,
        exit(&a.base, a.b, &a.e, &a.bytes, 2 * n),
        vec![cite(spent)],
    );
    let inputs = [
        ("worst", bodies(&most), input(&f.base, x.clone(), most)),
        ("worst-alone", bodies(&alone), input(&f.base, x, alone)),
        ("answered", 0, answered),
    ];
    for (name, bodies, i) in inputs {
        let bytes = i.to_bytes();
        let start = std::time::Instant::now();
        let read = HubInput::from_bytes(&bytes).unwrap();
        check(&read).unwrap();
        let name = format!("{name}{suffix}");
        println!(
            "{name}: {} input bytes, {bodies} of spends' bodies, read and checked natively in {:?}",
            bytes.len(),
            start.elapsed()
        );
        std::fs::write(format!("{dir}/{name}.bin"), bytes).unwrap();
    }
}

#[test]
fn the_contract_is_bases() {
    let issuer = IssuerKeys::random();
    let a = base(issuer.keyset().clone(), 53);
    let c = contract(&a);
    let genesis = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
    assert_eq!(c.c, C);
    assert_eq!(c.checkpoint.height, 0);
    assert_eq!(c.checkpoint.hash, Header(*genesis.header()).hash());
    // six regtest blocks of work 2
    assert_eq!(c.work, 12);
    assert_eq!(c.deposit.txid, [31; 32]);
    assert_eq!(c.deposit.vout, 7);
    // Another opening (here, another nonce) is another word.
    let b = base(issuer.keyset().clone(), 54);
    assert_ne!(contract(&b).d, c.d);
    assert_ne!(contract(&b).journal(), c.journal());
}

/// The contract counts the words as its payout does: a cap past the
/// graph's bits has a rest, whose bit counts it; a cap within them none.
#[test]
fn the_contract_counts_words_as_its_payout() {
    use licash_hp::payout;
    use licash_statement::{Payout, Word};

    let issuer = IssuerKeys::random();
    let plain = base(issuer.keyset().clone(), 53);
    assert_eq!(
        contract(&plain).payout,
        Payout {
            bits: 21,
            low_bits: 9,
            rest: 0
        }
    );
    let mut parts = plain.parts().clone();
    parts.graph.bits = 10;
    parts.cap = 1_023 + 600;
    let rested = Base::new(parts).unwrap();
    assert_eq!(
        payout(&rested),
        Payout {
            bits: 10,
            low_bits: 9,
            rest: 600
        }
    );
    assert_eq!(contract(&rested).payout, payout(&rested));
    assert_eq!(payout(&rested).amount(Word::new((1 << 10) | 23)), Some(623));
    // not in the journal, which D binds through Base
    assert_ne!(contract(&rested).d, contract(&plain).d);
}

#[test]
fn the_hub_proves_what_its_evidence_leaves_owed() {
    let (f, spent) = stale();
    let journal = contract(&f.base).journal();
    // The spend leaves half owed: the Hub responds 64 and proves it.
    let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
    let (owed, read) = decide(&f.base, &keys(), &x, std::slice::from_ref(&spent)).unwrap();
    assert_eq!(
        (owed.owed, owed.mask, read.b, read.b2),
        (64, 0xffff, 128, 64)
    );
    assert_eq!(
        check(&input(&f.base, x.clone(), vec![spent.clone()])).unwrap(),
        journal
    );
    // The statement's input travels as bytes, decoded strictly.
    let bytes = input(&f.base, x.clone(), vec![spent.clone()]).to_bytes();
    assert_eq!(
        check(&HubInput::from_bytes(&bytes).unwrap()).unwrap(),
        journal
    );
    assert_eq!(
        HubInput::from_bytes(&bytes[..bytes.len() - 1]).err(),
        Some(Refusal::Input)
    );
    // It can't prove less than its evidence leaves, nor with no evidence.
    let short = exit(&f.base, f.b, &f.e, &f.bytes, 63);
    assert_eq!(
        check(&input(&f.base, short, vec![spent.clone()])),
        Err(Refusal::Owed)
    );
    assert_eq!(check(&input(&f.base, x, vec![])), Err(Refusal::Owed));
    // Nor under another contract: the claim names this Base.
    let other = base(f.issuer.keyset().clone(), 54);
    let x = exit(&other, f.b, &f.e, &f.bytes, 64);
    assert!(matches!(
        check(&input(&other, x, vec![spent])),
        Err(Refusal::Evidence(_))
    ));
}

/// The Hub cites a spend by the signatures of the inputs her claim relies
/// on ([`Evidence::Signed`]), as it does: the statement proves the same of
/// it as of the spend whole, and nothing of a part of it. (A spend carries
/// no input notes now, so citing it by signatures saves no bytes of its own
/// when the claim relies on every input.)
#[test]
fn the_hub_proves_the_same_of_a_spend_cited_by_its_signatures() {
    let (f, spent) = stale();
    let journal = contract(&f.base).journal();
    let Evidence::Spend { signed, .. } = &spent else {
        panic!("a spend");
    };
    let cited = licash::recovery::by_signature(signed, None, &(0..16).collect()).unwrap();
    let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
    let (owed, _) = decide(&f.base, &keys(), &x, std::slice::from_ref(&cited)).unwrap();
    assert_eq!((owed.owed, owed.mask), (64, 0xffff));
    let bytes = input(&f.base, x.clone(), vec![cited.clone()]).to_bytes();
    assert_eq!(
        check(&HubInput::from_bytes(&bytes).unwrap()).unwrap(),
        journal
    );
    // Cited by 15 of its 16 inputs it voids 15 notes: 64 is not proven.
    let part = licash::recovery::by_signature(signed, None, &(1..16).collect()).unwrap();
    assert_eq!(
        check(&input(&f.base, x.clone(), vec![part.clone()])),
        Err(Refusal::Owed)
    );
    let x = exit(&f.base, f.b, &f.e, &f.bytes, 68);
    assert_eq!(check(&input(&f.base, x, vec![part])).unwrap(), journal);
}

/// The statement holds only of a request signed under the keys Base binds:
/// the Hub can't prove of an exit she didn't start, on a chain of its own,
/// however long before.
#[test]
fn her_request_must_be_signed_under_the_keys_base_binds() {
    let keys = keys();
    // A claim whose E has a digit of 15 to sign, as about 98 in 100 do: E
    // follows from the issuer's keys, which are random.
    let ((f, spent), witness) = std::iter::repeat_with(stale)
        .map(|(f, spent)| {
            let (_, witness) = signed_request(3, &f.e, f.b);
            ((f, spent), witness)
        })
        .find(|(_, witness)| witness.iter().any(|i| i.as_slice() == [15]))
        .unwrap();
    let journal = contract(&f.base).journal();
    let x = signed_exit(&f.base, &witness, &f.bytes, 64);
    let signed = input(&f.base, x.clone(), vec![spent.clone()]);
    assert_eq!(check(&signed).unwrap(), journal);
    // Its keys travel with the input, after the evidence.
    let bytes = signed.to_bytes();
    let decoded = HubInput::from_bytes(&bytes).unwrap();
    assert_eq!(decoded.keys, keys);
    assert_eq!(check(&decoded).unwrap(), journal);
    for n in [bytes.len() - 1, bytes.len() - 20 * 77] {
        assert_eq!(
            HubInput::from_bytes(&bytes[..n]).err(),
            Some(Refusal::Input)
        );
    }
    // A 15 written as 16, which Bitcoin accepts, signs as 15.
    let mut loose = witness.clone();
    for item in loose.iter_mut().filter(|i| i.as_slice() == [15]) {
        *item = vec![16];
    }
    assert_ne!(loose, witness);
    let x = signed_exit(&f.base, &loose, &f.bytes, 64);
    assert_eq!(
        check(&input(&f.base, x, vec![spent.clone()])).unwrap(),
        journal
    );
    // Her (b, E) signed under other keys, or a request no key signed, or
    // the input's keys not those Base binds: no proof.
    let (other, forged) = signed_request(5, &f.e, f.b);
    for (keys, witness) in [
        (&keys, forged.clone()),
        (&keys, request_witness(&f.e, f.b)),
        (&other, forged),
        (&other, witness.clone()),
    ] {
        let x = signed_exit(&f.base, &witness, &f.bytes, 64);
        assert_eq!(
            check(&HubInput {
                keys: keys.clone(),
                ..input(&f.base, x, vec![spent.clone()])
            }),
            Err(Refusal::Unsigned)
        );
    }
    // A digit changed, its hash not: the chain doesn't reach the key.
    let mut changed = witness;
    let at = changed.iter().position(|i| i.as_slice() == [15]).unwrap();
    changed[at] = vec![14];
    let x = signed_exit(&f.base, &changed, &f.bytes, 64);
    assert!(check(&input(&f.base, x, vec![spent])).is_err());
}

/// Her funded notes are owed as the outputs her Base commits to, those
/// spent void: the Hub proves the rest owed, on her signed request.
#[test]
fn her_funded_notes_are_owed_unless_spent() {
    let keys = keys();
    let (f, spent) = funded_notes();
    let journal = contract(&f.base).journal();
    let (_, witness) = signed_request(3, &f.e, f.b);
    let x = signed_exit(&f.base, &witness, &f.bytes, 64);
    let (owed, _) = decide(&f.base, &keys, &x, std::slice::from_ref(&spent)).unwrap();
    assert_eq!((owed.owed, owed.mask, owed.ineligible), (64, 0xffff, None));
    let signed = input(&f.base, x, vec![spent.clone()]);
    assert_eq!(check(&signed).unwrap(), journal);
    let decoded = HubInput::from_bytes(&signed.to_bytes()).unwrap();
    assert_eq!(check(&decoded).unwrap(), journal);
    // Without the spend all 128 stay owed: a response of 64 proves nothing.
    let x = signed_exit(&f.base, &witness, &f.bytes, 64);
    assert_eq!(check(&input(&f.base, x, vec![])), Err(Refusal::Owed));
}

#[test]
fn a_claim_that_isnt_one_is_owed_nothing() {
    let (f, _) = stale();
    let journal = contract(&f.base).journal();
    // Garbage, an empty slot, or a filing she didn't sign E for.
    for claim in [&b"not a filing"[..], &[], &f.bytes[..f.bytes.len() - 1]] {
        let x = exit(&f.base, f.b, &f.e, claim, 0);
        assert_eq!(check(&input(&f.base, x, vec![])).unwrap(), journal);
    }
    let x = exit(&f.base, f.b, &[0; 32], &f.bytes, 0);
    assert_eq!(check(&input(&f.base, x, vec![])).unwrap(), journal);
    // Bitcoin must show the exit: a response that isn't below her b.
    let x = exit(&f.base, f.b, &f.e, b"not a filing", f.b);
    assert!(matches!(
        check(&input(&f.base, x, vec![])),
        Err(Refusal::Exit(_))
    ));
}

/// The paper's example at half scale: Alice pays Bob 50 from a 128 note
/// under a grant; the Hub withholds the unlock. Her claim of the input
/// (the change as fallbacks) is voided only if the Hub's response
/// discloses the unlock.
#[test]
fn evidence_that_needs_a_disclosure_proves_only_with_it() {
    let (f, cite, needed) = granted_on(graph());
    let mut x = exit(&f.base, f.b, &f.e, &f.bytes, 78);
    assert_eq!(
        check(&input(&f.base, x.clone(), vec![cite.clone()])),
        Err(Refusal::Undisclosed)
    );
    let mut wrong = x.clone();
    disclose(&mut wrong, &[0; 1024]);
    assert_eq!(
        check(&input(&f.base, wrong, vec![cite.clone()])),
        Err(Refusal::Undisclosed)
    );
    disclose(&mut x, &needed);
    assert_eq!(
        check(&input(&f.base, x, vec![cite])).unwrap(),
        contract(&f.base).journal()
    );
}

/// [`evidence_that_needs_a_disclosure_proves_only_with_it`]'s claim on a
/// contract of graph id `id` (owed 78 once the unlock is disclosed), the
/// Hub's evidence, and the disclosure it needs.
fn granted_on(id: u32) -> (Filed, Evidence, Vec<u8>) {
    let issuer = IssuerKeys::random();
    let keyset = issuer.keyset().clone();
    let base = base_on(keyset.clone(), 53, id);
    let n = derive(SPEND, &hold(), 128, 23, 0);
    let note = mint(&issuer, &keyset, &n);
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    let paid: Vec<_> = [32, 16, 2]
        .iter()
        .enumerate()
        .map(|(i, d)| derive(41, &bob, *d, 29, i as u32))
        .collect();
    let change: Vec<_> = [64, 8, 4, 2]
        .iter()
        .enumerate()
        .map(|(i, d)| derive(SPEND, &hold(), *d, 71, i as u32))
        .collect();
    let outputs = paid
        .iter()
        .chain(&change)
        .map(|d| Output::from_derivation(&keyset, d).unwrap())
        .collect();
    let notes = std::slice::from_ref(&note);
    let proposal = proposal(&keyset, notes, outputs);
    let prepared = PreparedGrant::new(&issuer, &proposal).unwrap();
    let signed = SignedProposal::sign(
        &keyset,
        proposal,
        Authorization::Granted(Box::new(prepared.offer())),
        &[owner(SPEND, 23, 0)],
    )
    .unwrap();
    let unlock = prepared.release(&keyset, &signed).unwrap();
    let id = signed.proposal().id();
    let mut items = vec![settled(&n)];
    items.extend(change.iter().enumerate().map(|(i, d)| Item::Pending {
        message: d.message().clone(),
        amount: d.amount(),
        source: id,
        branch: Branch::Pay,
        index: (paid.len() + i) as u32,
        blinding: d.blinding(),
        preimage: None,
    }));
    let held: Vec<_> = std::iter::once(n.clone()).chain(change.clone()).collect();
    let parts = claim::Parts {
        items,
        sources: vec![Source::Plain {
            id,
            inputs: vec![n.message().clone()],
        }],
        activations: vec![],
        authorizations: sorted(&held),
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
    let f = file(issuer, base, parts, &held, 128, witness);
    let cite = Evidence::Spend {
        signed,
        unlock: Some(unlock),
    };
    let lean = Format::of(&f.base).lean();
    let needed = disclosures(std::slice::from_ref(&cite))
        .unwrap()
        .encode(lean);
    (f, cite, needed)
}

/// A response the statement would refuse as conceded (`b′` not below her
/// `b`, nor 0) is never borne out, though the claim is owed less: one of
/// her `b` keeps the Hub its reserve, and one of bits above the graph's
/// pays her nothing on chain. Her contest wins her claim.
#[test]
fn a_conceding_response_is_not_borne_out() {
    use licash::request::Request;
    use licash_hp::{bears_out, through_publication};
    use licash_statement::Reject;

    let (f, spent) = stale();
    let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
    let (_, read) = decide(&f.base, &keys(), &x, std::slice::from_ref(&spent)).unwrap();
    let headers = through_publication(&contract(&f.base), &x, &read);
    let request = Request {
        amount: f.b,
        claim_digest: f.e,
    };
    let bears = |b2| {
        bears_out(
            &f.base,
            &request,
            &f.bytes,
            std::slice::from_ref(&spent),
            headers,
            b2,
            None,
        )
    };
    assert_eq!(bears(64), Ok(()));
    assert_eq!(bears(f.b - 1), Ok(()));
    for conceded in [f.b, f.b + 1, 1 << f.base.parts().graph.bits, u32::MAX] {
        assert_eq!(
            bears(conceded),
            Err(Refusal::Exit(Reject::Conceded)),
            "{conceded}"
        );
    }
    // As the statement: it proves none of them.
    let x = exit(&f.base, f.b, &f.e, &f.bytes, f.b);
    assert_eq!(
        check(&input(&f.base, x, vec![spent])),
        Err(Refusal::Exit(Reject::Conceded))
    );
}

/// What a holder makes of a response is the statement's own test: owed at
/// most `b′`, and what the evidence uses disclosed, whole.
#[test]
fn a_response_is_borne_out_when_owed_at_most_what_it_says_and_what_it_uses_is_disclosed() {
    use licash::disclosure::Disclosures;
    use licash::recovery::Owed;
    use licash_hp::verdict;

    let owed = |owed, disclosures| Owed {
        owed,
        mask: 0,
        invalid: 0,
        disclosures,
        ineligible: None,
    };
    let none = Disclosures::empty();
    assert_eq!(verdict(&owed(10, none.clone()), 10, None, false), Ok(()));
    assert_eq!(
        verdict(&owed(11, none.clone()), 10, None, false),
        Err(Refusal::Owed)
    );
    // Disclosures it uses are published whole, or the response is not borne out.
    let mut used = Disclosures::empty();
    used.values[0] = [9; 32];
    let bytes = used.to_bytes();
    assert_eq!(
        verdict(&owed(5, used.clone()), 10, Some(&bytes), false),
        Ok(())
    );
    assert_eq!(
        verdict(&owed(5, used.clone()), 10, None, false),
        Err(Refusal::Undisclosed)
    );
    let mut other = bytes;
    other[0] ^= 1;
    assert_eq!(
        verdict(&owed(5, used), 10, Some(&other), false),
        Err(Refusal::Undisclosed)
    );
}

/// The statement under a lean filing: the Hub flags the items of her claim
/// that are not valid and proves the claim owed what is left; with none
/// flagged, a forged note is taken as valid, and the claim owed its value; a
/// flag on a valid item proves nothing. Its input carries the flags.
#[test]
fn a_lean_statement_proves_a_claim_owed_less_by_the_items_the_hub_flags() {
    let (f, spent) = stale_on(licash::recovery::LEAN_FROM);
    let filing = Filing::from_bytes(Format::Lean, &f.base.parts().keyset, LIMIT, &f.bytes).unwrap();
    // The proof of issuance of a note she did not spend forged (the 32nd of
    // her notes: she spent the first 16).
    let forged = derive(SPEND, &hold(), 4, 23, 31);
    let note = filing
        .witness()
        .notes
        .iter()
        .find(|n| n.message() == forged.message())
        .unwrap();
    let tail = note.to_compact_bytes();
    let mut bad = tail.clone();
    // C, the evidence's tag, then its DLEQ's e and s: the last byte of s.
    bad[33 + 1 + 63] ^= 1;
    let at = f
        .bytes
        .windows(tail.len())
        .position(|w| w == tail.as_slice())
        .unwrap();
    let mut bytes = f.bytes.clone();
    bytes[at..at + tail.len()].copy_from_slice(&bad);

    // Of 32 notes of 4, she spent 16 and forged one: owed 60 of her 128.
    let evidence = vec![spent];
    // Without the forgery, as it is owed 64.
    let unforged = input(
        &f.base,
        exit(&f.base, f.b, &f.e, &f.bytes, 64),
        evidence.clone(),
    );
    let x = exit(&f.base, f.b, &f.e, &bytes, 60);
    let invalid = licash_hp::flagged(&f.base, &keys(), &x, &evidence).unwrap();
    assert_eq!(invalid.count_ones(), 1);
    let (owed, _) = decide(&f.base, &keys(), &x, &evidence).unwrap();
    assert_eq!((owed.owed, owed.invalid), (60, invalid));
    let mut i = input(&f.base, x, evidence);
    // Unflagged, the forged note is taken as valid: owed 64, more than the
    // Hub responded, so no proof.
    assert_eq!(check(&i), Err(Refusal::Owed));
    // Flagged, it proves the response.
    i.invalid = invalid;
    check(&i).unwrap();
    // With `LICASH_HP_INPUTS` set, as the answered input but for the forged
    // note, flagged, and the same unforged (docs/sp1.md: what a flagged item
    // costs).
    if let Ok(dir) = std::env::var("LICASH_HP_INPUTS") {
        std::fs::write(format!("{dir}/flagged.bin"), i.to_bytes()).unwrap();
        std::fs::write(format!("{dir}/unflagged.bin"), unforged.to_bytes()).unwrap();
    }
    // The flags travel with the input.
    let bytes = i.to_bytes();
    let back = HubInput::from_bytes(&bytes).unwrap();
    assert_eq!(back.invalid, invalid);
    assert_eq!(back.to_bytes(), bytes);
    // A flag on an item that is valid proves nothing, nor does the flag
    // of the wrong item alone.
    let valid = (0..32).find(|b| invalid & (1 << b) == 0).unwrap();
    for wrong in [invalid | 1 << valid, 1 << valid] {
        i.invalid = wrong;
        assert!(check(&i).is_err(), "flags {wrong:#b}");
    }
}

/// A lean format's disclosure carries the secrets used and no padding, the
/// other formats' all their slots: each only its own bytes.
#[test]
fn a_lean_disclosure_is_the_secrets_it_uses_and_no_padding() {
    use licash::recovery::Owed;
    use licash_hp::verdict;

    let mut used = licash::disclosure::Disclosures::empty();
    used.values[0] = [9; 32];
    used.values[1] = [8; 32];
    used.used = 2;
    let owed = Owed {
        owed: 5,
        mask: 0,
        invalid: 0,
        disclosures: used.clone(),
        ineligible: None,
    };
    let (padded, lean) = (used.encode(false), used.encode(true));
    assert_eq!((padded.len(), lean.len()), (licash::disclosure::BYTES, 64));
    assert_eq!(verdict(&owed, 10, Some(&lean), true), Ok(()));
    assert_eq!(verdict(&owed, 10, Some(&padded), false), Ok(()));
    assert_eq!(
        verdict(&owed, 10, Some(&padded), true),
        Err(Refusal::Undisclosed)
    );
    assert_eq!(
        verdict(&owed, 10, Some(&lean), false),
        Err(Refusal::Undisclosed)
    );
}

// ----- a chained contract: the exit's blocks opened from a chain proven beforehand -----

mod chained {
    use super::*;
    use licash::amount::Msat;
    use licash::chain::{Conflict, Inclusion, TxReference};
    use licash::claim::{TxFact, TxRecord};
    use licash::recovery::{chained, Owed, TxProof, TxWitness};
    use licash::source::Certificate;
    use licash::spend::{TimedLock, TxTerms};
    use licash_hp::{
        decide_with, flagged_on,
        headers::{Lineage, Proven},
        open_chain, Chained, Program,
    };
    use licash_statement::{testing::header_with, Read};

    /// The chain program's image id, as a test has it.
    const CHAIN: [u8; 32] = [0xc1; 32];
    const ON: u32 = licash::recovery::CHAINED_FROM;

    fn program() -> Program<'static> {
        program_of(CHAIN)
    }

    fn program_of(id: [u8; 32]) -> Program<'static> {
        Program {
            id,
            verify: &|_, _| {},
        }
    }

    /// The chain a hub keeps: Base's checkpoint, then every header of `exit`.
    fn lineage(base: &Base, exit: &Exit) -> Lineage {
        let mut lineage = Lineage::new(base.parts().chain.checkpoint.clone()).unwrap();
        for header in &exit.headers {
            lineage.push(*header).unwrap();
        }
        lineage
    }

    /// What the statement decided before there were chains: every header from
    /// the checkpoint, the claim's judgment on a dense chain through her
    /// publication.
    fn dense(base: &Base, exit: &Exit, evidence: &[Evidence]) -> (Owed, Read) {
        let contract = contract(base);
        let read = licash_statement::read(&contract, exit).unwrap();
        let chain =
            licash_hp::chain(base, licash_hp::through_publication(&contract, exit, &read)).unwrap();
        let request = licash::request::Request {
            amount: read.b,
            claim_digest: read.e,
        };
        let owed = licash::recovery::owed(base, &request, &read.claim, evidence, &chain).unwrap();
        (owed, read)
    }

    /// `exit` as a hub shows it on a chain proven through height `through`:
    /// its headers those after, the chain's proof opened to what the
    /// judgment reads.
    fn on(base: &Base, exit: &Exit, evidence: &[Evidence], through: u32) -> (HubInput, Lineage) {
        on_chain(CHAIN, base, exit, evidence, through)
    }

    /// [`on`], the chain program's image id `chain`.
    fn on_chain(
        chain: [u8; 32],
        base: &Base,
        exit: &Exit,
        evidence: &[Evidence],
        through: u32,
    ) -> (HubInput, Lineage) {
        let lineage = lineage(base, exit);
        on_lineage(lineage, chain, base, exit, evidence, through)
    }

    /// [`on_chain`] on `lineage`, which may start below the contract's
    /// checkpoint: `exit`'s headers are those after it.
    fn on_lineage(
        lineage: Lineage,
        chain: [u8; 32],
        base: &Base,
        exit: &Exit,
        evidence: &[Evidence],
        through: u32,
    ) -> (HubInput, Lineage) {
        let program = || program_of(chain);
        let (journal, tip) = lineage.through(chain, through).unwrap();
        let checkpoint = base.parts().chain.checkpoint.height();
        let mut shown = exit.clone();
        shown.headers = exit.headers[(through - checkpoint) as usize..].to_vec();
        let proven = Proven {
            lineage: &lineage,
            journal: &journal,
            tip: &tip,
        };
        let proof = open_chain(proven, base, &keys(), &shown, evidence, None, &program()).unwrap();
        let chained = Chained {
            proof: &proof,
            program: &program(),
        };
        let invalid = flagged_on(base, &keys(), &shown, evidence, chained).unwrap();
        let input = HubInput {
            base: base.clone(),
            exit: shown,
            evidence: evidence.to_vec(),
            keys: keys(),
            invalid,
            chain: Some(proof),
            other_e: None,
        };
        (input, lineage)
    }

    fn decided(input: &HubInput) -> Result<(Owed, Read), Refusal> {
        decided_on(CHAIN, input)
    }

    /// [`decided`], the chain program's image id `chain`.
    fn decided_on(chain: [u8; 32], input: &HubInput) -> Result<(Owed, Read), Refusal> {
        let chained = Chained {
            proof: input.chain.as_ref().unwrap(),
            program: &program_of(chain),
        };
        decide_with(
            &input.base,
            &keys(),
            &input.exit,
            &input.evidence,
            None,
            None,
            Some(chained),
            &mut |_| {},
        )
    }

    /// Of a contract whose claims are void signed twice, her signature on
    /// another `E` under her request's one-time key (her other request, as
    /// a reorganization may mine in place of the one the Hub answered, its
    /// txid the same) owes her claim nothing: the statement holds of any
    /// response, with no evidence. Not of one on her request's `E` however
    /// written, nor of one under another key, nor beside evidence, nor in
    /// a contract before; and an input of one of those carries no such
    /// bytes.
    #[test]
    fn a_claim_whose_e_she_signed_twice_is_owed_nothing() {
        use licash::recovery::{two_claims_void, PI1_ALONE_FROM};
        use licash_statement::testing::leaf_published;

        let id = PI1_ALONE_FROM;
        assert!(two_claims_void(id) && !two_claims_void(id - 1));
        let items = RequestKeys::e_items();
        let (f, spent, witness) = loop {
            let (f, spent) = stale_on(id);
            let witness = signed_request(3, &f.e, f.b).1;
            if witness[..items].iter().any(|i| i == &[15]) {
                break (f, spent, witness);
            }
        };
        // A response of 1: her claim, owed 128 without evidence, 64 with.
        let x = carried_exit(&f.base, &witness, &f.bytes, 1, leaf_published);
        let (mut input, _) = on(&f.base, &x, &[], 9);
        assert_eq!(licash_hp::check_on(&input, &program()), Err(Refusal::Owed));
        let other = signed_request(3, &[0x55; 32], f.b).1[..items].to_vec();
        input.other_e = Some(other.clone());
        let journal = contract(&f.base).journal();
        assert_eq!(licash_hp::check_on(&input, &program()), Ok(journal));
        let chained = Chained {
            proof: input.chain.as_ref().unwrap(),
            program: &program(),
        };
        let (owed, _) = decide_with(
            &input.base,
            &keys(),
            &input.exit,
            &[],
            Some(0),
            input.other_e.as_deref(),
            Some(chained),
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(
            (owed.owed, owed.disclosures),
            (0, licash::disclosure::Disclosures::empty())
        );
        // It travels as bytes, decoded strictly.
        let bytes = input.to_bytes();
        let back = HubInput::from_bytes(&bytes).unwrap();
        assert_eq!(back.other_e.as_ref(), Some(&other));
        assert_eq!(licash_hp::check_on(&back, &program()), Ok(journal));
        assert_eq!(
            HubInput::from_bytes(&bytes[..bytes.len() - 1]).err(),
            Some(Refusal::Input)
        );
        let none = HubInput {
            other_e: None,
            ..input.clone()
        };
        assert_eq!(
            none.to_bytes().len(),
            bytes.len() - other.iter().map(|i| 4 + i.len()).sum::<usize>()
        );
        assert!(HubInput::from_bytes(&none.to_bytes())
            .unwrap()
            .other_e
            .is_none());
        let refused = |other_e: Vec<Vec<u8>>| {
            let input = HubInput {
                other_e: Some(other_e),
                ..input.clone()
            };
            licash_hp::check_on(&input, &program()).unwrap_err()
        };
        // Her request's own `E`, each digit of 15 written as 16 (as Bitcoin
        // reads it, the same), is no second claim.
        let again: Vec<Vec<u8>> = (witness[..items].iter())
            .map(|i| if i == &[15] { vec![16] } else { i.clone() })
            .collect();
        assert_ne!(&again[..], &witness[..items]);
        assert_eq!(refused(again), Refusal::Input);
        assert_eq!(refused(witness[..items].to_vec()), Refusal::Input);
        // Another key's, or a signature cut short, signs nothing of hers.
        assert_eq!(
            refused(signed_request(4, &[0x55; 32], f.b).1[..items].to_vec()),
            Refusal::Unsigned
        );
        assert_eq!(refused(other[..items - 2].to_vec()), Refusal::Unsigned);
        let mut longer = other.clone();
        longer.extend([vec![1; 20], vec![]]);
        assert_eq!(refused(longer), Refusal::Unsigned);
        // Beside evidence, or something flagged: refused.
        let (with, _) = on(&f.base, &x, std::slice::from_ref(&spent), 9);
        let with = HubInput {
            other_e: Some(other.clone()),
            ..with
        };
        assert_eq!(licash_hp::check_on(&with, &program()), Err(Refusal::Input));
        // A graph before: the input carries none, whatever it is given.
        let (g, _) = stale_on(id - 1);
        let w = signed_request(3, &g.e, g.b).1;
        let y = carried_exit(&g.base, &w, &g.bytes, 1, leaf_published);
        let (before, _) = on(&g.base, &y, &[], 9);
        let given = HubInput {
            other_e: Some(other),
            ..before.clone()
        };
        assert_eq!(given.to_bytes(), before.to_bytes());
        assert_eq!(licash_hp::check_on(&given, &program()), Err(Refusal::Input));
    }

    /// From graph [`DISCLOSE_BY_FROM`] on, the statement counts the Hub's
    /// disclosure only in a block at most the publication window above the
    /// response's: one later disclosed nothing, and a response whose
    /// evidence needs it is no response it proves. Before, it counts at any
    /// height.
    ///
    /// [`DISCLOSE_BY_FROM`]: licash::recovery::DISCLOSE_BY_FROM
    #[test]
    fn a_disclosure_counts_within_the_publication_window_after_the_response() {
        use licash::recovery::DISCLOSE_BY_FROM;
        use licash_statement::testing::leaf_published;

        let counted = |id: u32, after: usize| {
            let (f, _) = stale_on(id);
            let witness = signed_request(3, &f.e, f.b).1;
            let mut x = carried_exit(&f.base, &witness, &f.bytes, 1, leaf_published);
            disclose_after(&mut x, &[7; 40], after, leaf_published);
            let read = licash_statement::read(&contract(&f.base), &x).unwrap();
            let heights = read.heights;
            assert_eq!(heights.disclosure, Some(heights.respond + after as u32));
            let counted = licash_hp::disclosed_in_time(&f.base, &read);
            assert!(counted.is_none() || counted == read.disclosed.as_deref());
            counted.is_some()
        };
        let k = stale_on(DISCLOSE_BY_FROM)
            .0
            .base
            .parts()
            .graph
            .publication_window as usize;
        assert!(k > 1);
        for after in [1, k] {
            assert!(counted(DISCLOSE_BY_FROM, after), "{after}");
        }
        assert!(!counted(DISCLOSE_BY_FROM, k + 1));
        assert!(!counted(DISCLOSE_BY_FROM, k + 6));
        assert!(counted(DISCLOSE_BY_FROM - 1, k + 6));
    }

    /// Her request is block 1, her publication 2, the response 9, and six
    /// blocks follow each.
    #[test]
    fn a_chained_statement_decides_what_the_dense_one_does_wherever_the_chain_ends() {
        let (f, spent) = stale_on(ON);
        assert!(chained(f.base.parts().graph.id));
        let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
        let evidence = std::slice::from_ref(&spent);
        let want = dense(&f.base, &x, evidence);
        assert_eq!((want.0.owed, want.1.b2), (64, 64));
        // The chain ends at the response, among the six after it, and at the
        // exit's last block: the work on top comes from the chain and its tail.
        for through in [9, 10, 12, 15] {
            let (input, _) = on(&f.base, &x, evidence, through);
            assert_eq!(decided(&input).unwrap(), want, "through {through}");
            assert_eq!(
                licash_hp::check_on(&input, &program()).unwrap(),
                contract(&f.base).journal(),
                "through {through}"
            );
            // It travels as bytes, decoded strictly.
            let bytes = input.to_bytes();
            let back = HubInput::from_bytes(&bytes).unwrap();
            assert_eq!(
                licash_hp::check_on(&back, &program()).unwrap(),
                contract(&f.base).journal()
            );
            assert_eq!(
                HubInput::from_bytes(&bytes[..bytes.len() - 1]).err(),
                Some(Refusal::Input)
            );
        }
        // Of a claim the evidence leaves owed more than the response says, as ever.
        let short = exit(&f.base, f.b, &f.e, &f.bytes, 63);
        let (input, _) = on(&f.base, &short, evidence, 9);
        assert_eq!(licash_hp::check_on(&input, &program()), Err(Refusal::Owed));
    }

    /// An early release of a lock's Pay outputs ([`licash::release`]) is,
    /// to the statement of graph 19, an owner-signed spend of the notes it
    /// releases: a claim of those notes is owed what it is of their spend,
    /// and the hub proves it on its chain.
    #[test]
    fn a_release_of_a_locks_pay_outputs_is_decided_as_an_owner_signed_spend_of_them() {
        use licash::{
            address::Received,
            release::Release,
            spend::{TimedLock, TimedTerms},
        };

        const GRAPH_19: u32 = 19;
        let (f, _) = stale_on(GRAPH_19);
        assert!(chained(GRAPH_19));
        let keyset = f.base.parts().keyset.clone();
        let hold = hold();
        let ds: Vec<_> = (0..16).map(|i| derive(SPEND, &hold, 4, 23, i)).collect();
        let outputs = ds
            .iter()
            .map(|d| Output::from_derivation(&keyset, d).unwrap())
            .collect();
        let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
        let refund = derive(41, &bob, 8, 29, 1);
        let checkpoint = f.base.parts().chain.checkpoint.clone();
        let terms =
            TimedTerms::new(checkpoint.profile(), checkpoint.commitment(), 4, 3, [5; 32]).unwrap();
        let lock = Proposal::new(
            &keyset,
            vec![derive(41, &bob, 8, 29, 0).message().clone()],
            point(43),
            outputs,
            licash::amount::Msat::ZERO,
            Some(
                TimedLock::new(
                    terms,
                    vec![Output::from_derivation(&keyset, &refund).unwrap()],
                    licash::amount::Msat::ZERO,
                )
                .unwrap(),
            ),
        )
        .unwrap();
        let received: Vec<_> = ds
            .iter()
            .enumerate()
            .map(|(i, d)| Received {
                branch: Branch::Pay,
                position: i as u32,
                derivation: d.clone(),
            })
            .collect();
        let release = Release::sign(&keyset, &lock, &Scalar::from(SPEND), &received).unwrap();
        release.verify(&keyset, &lock).unwrap();
        let evidence = vec![release.to_evidence()];

        let witness = signed_request(3, &f.e, f.b).1;
        let leaf = |b2| {
            let publish = licash_statement::testing::leaf_published;
            carried_exit(&f.base, &witness, &f.bytes, b2, publish)
        };
        let x = leaf(64);
        let want = dense(&f.base, &x, &evidence);
        assert_eq!((want.0.owed, want.0.mask), (64, 0xffff));
        let (input, _) = on(&f.base, &x, &evidence, 9);
        assert_eq!(decided(&input).unwrap(), want);
        let journal = contract(&f.base).journal();
        let bytes = input.to_bytes();
        let back = HubInput::from_bytes(&bytes).unwrap();
        assert_eq!(licash_hp::check_on(&back, &program()), Ok(journal));
        let (input, _) = on(&f.base, &leaf(63), &evidence, 9);
        assert_eq!(licash_hp::check_on(&input, &program()), Err(Refusal::Owed));
        let (input, _) = on(&f.base, &x, &[], 9);
        assert_eq!(licash_hp::check_on(&input, &program()), Err(Refusal::Owed));
    }

    /// Writes the statement input and journal of contract generation
    /// `LICASH_FIXTURE_GRAPH`, frozen in
    /// `crates/licash-contract/tests/generations/` (their test reads
    /// them), when `LICASH_FIXTURES_WRITE` is set: once, when a
    /// generation is added, never again for one that is. It refuses to
    /// overwrite, as the frozen files are what live contracts were played
    /// by. The claim is the answered one of `export_inputs`, on a Base of
    /// the generation's graph id (the statement does not read the program),
    /// chained on this module's chain program id (`statement-chain.hex`; its
    /// receipt is not verified here, as in every test of this file).
    #[test]
    fn write_generation_inputs() {
        if std::env::var("LICASH_FIXTURES_WRITE").is_err() {
            return;
        }
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        {
            let id: u32 = std::env::var("LICASH_FIXTURE_GRAPH")
                .expect("LICASH_FIXTURE_GRAPH")
                .parse()
                .unwrap();
            let named = std::env::var("LICASH_FIXTURE_PROGRAM").expect("LICASH_FIXTURE_PROGRAM");
            let named = &named[..8];
            let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../licash-contract/tests/generations/base8-graph{id}-{named}"
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let (f, spent) = stale_on(id);
            let witness = signed_request(3, &f.e, f.b).1;
            let x = carried_exit(
                &f.base,
                &witness,
                &f.bytes,
                64,
                licash_statement::testing::leaf_published,
            );
            let (answered, _) = on(&f.base, &x, std::slice::from_ref(&spent), 9);
            let journal = licash_hp::check_on(&answered, &program()).unwrap();
            for (file, bytes) in [
                ("statement-input.bin", answered.to_bytes()),
                (
                    "statement-journal.hex",
                    format!("{}\n", hex(&journal)).into_bytes(),
                ),
                (
                    "statement-chain.hex",
                    format!("{}\n", hex(&CHAIN)).into_bytes(),
                ),
            ] {
                let mut out = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(dir.join(file))
                    .unwrap_or_else(|e| panic!("{file} is frozen: {e}"));
                std::io::Write::write_all(&mut out, &bytes).unwrap();
            }
        }
    }

    /// The chain may start below the contract's checkpoint: it is a block of
    /// it, and what the statement opens there is the state Base binds.
    #[test]
    fn a_chain_that_started_below_the_contracts_checkpoint_decides_as_the_dense_one() {
        let genesis = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
        // the contract's checkpoint is block 4, reached from the genesis
        let below = headers_on(&sha256d(genesis.header()), 4);
        let mut checkpoint = genesis.clone();
        below.iter().for_each(|h| checkpoint.push(*h).unwrap());
        assert_eq!(checkpoint.height(), 4);
        let (f, spent) = stale_with(ON, checkpoint.clone());
        let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
        let evidence = std::slice::from_ref(&spent);
        let want = dense(&f.base, &x, evidence);
        assert_eq!(want.1.heights.request, 5);
        // a chain from the genesis, through the contract's checkpoint, the exit
        // and beyond: its tail, and where its receipt ends, are as before
        for through in [13, 14, 19] {
            let mut lineage = Lineage::new(genesis.clone()).unwrap();
            below.iter().for_each(|h| lineage.push(*h).unwrap());
            x.headers.iter().for_each(|h| lineage.push(*h).unwrap());
            let (input, _) = on_lineage(lineage, CHAIN, &f.base, &x, evidence, through);
            assert_eq!(decided(&input).unwrap(), want, "through {through}");
            assert_eq!(
                licash_hp::check_on(&input, &program()).unwrap(),
                contract(&f.base).journal()
            );
            let opened: Vec<u32> = input
                .chain
                .as_ref()
                .unwrap()
                .openings
                .iter()
                .map(|o| o.height)
                .collect();
            assert!(opened.contains(&4) && !opened.contains(&0), "{opened:?}");
        }
        // a chain from the same blocks that began after the checkpoint has no
        // block there to open
        let mut late = Lineage::new(x_start_checkpoint(&checkpoint, &x)).unwrap();
        x.headers[1..].iter().for_each(|h| late.push(*h).unwrap());
        let (journal, tip) = late.through(CHAIN, late.tip_height()).unwrap();
        let proof = licash_hp::headers::ChainProof {
            journal: journal.to_bytes(),
            tip: tip.to_bytes(),
            openings: vec![late.open(late.tip_height(), journal.count).unwrap()],
        };
        let mut shown = x.clone();
        shown.headers = vec![];
        let input = HubInput {
            base: f.base.clone(),
            exit: shown,
            evidence: evidence.to_vec(),
            keys: keys(),
            invalid: 0,
            chain: Some(proof),
            other_e: None,
        };
        assert!(matches!(
            decided(&input),
            Err(Refusal::Chain(_) | Refusal::Openings(_))
        ));
    }

    /// The state after the first block of `exit`, from `checkpoint`.
    fn x_start_checkpoint(checkpoint: &Checkpoint, exit: &Exit) -> Checkpoint {
        let mut state = checkpoint.clone();
        state.push(exit.headers[0]).unwrap();
        state
    }

    /// A contract is decided on its chain or on its exit's headers, by its
    /// graph id, and never the other.
    #[test]
    fn a_contract_is_decided_on_its_chain_or_its_headers_by_its_graph_id() {
        let (f, spent) = stale_on(ON);
        let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
        let evidence = std::slice::from_ref(&spent);
        let (input, _) = on(&f.base, &x, evidence, 9);
        // headers instead of the chain
        let dense_input = HubInput {
            chain: None,
            other_e: None,
            ..input.clone()
        };
        assert!(matches!(check(&dense_input), Err(Refusal::Chain(_))));
        // a chain, and no program to verify its receipt
        let mut w = licash_statement::codec::W::default();
        input.chain.as_ref().unwrap().write(&mut w);
        assert!(matches!(
            licash_hp::check_with(&input, None, &mut |_| {}),
            Err(Refusal::Chain(_))
        ));
        // a graph before the chain's, which has no chain to carry
        let (g, spent) = stale_on(ON - 1);
        let x = exit(&g.base, g.b, &g.e, &g.bytes, 64);
        let carried = HubInput {
            chain: input.chain.clone(),
            other_e: None,
            ..self::super::input(&g.base, x, vec![spent])
        };
        assert!(matches!(
            licash_hp::check_with(&carried, Some(&program()), &mut |_| {}),
            Err(Refusal::Chain(_))
        ));
    }

    /// What a hub can't leave out: the block at the checkpoint, and each the
    /// exit sits in.
    #[test]
    fn a_block_the_statement_needs_that_is_not_opened_is_no_proof() {
        let (f, spent) = stale_on(ON);
        let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
        let evidence = std::slice::from_ref(&spent);
        let (input, _) = on(&f.base, &x, evidence, 12);
        let proof = input.chain.clone().unwrap();
        let heights: Vec<u32> = proof.openings.iter().map(|o| o.height).collect();
        assert_eq!(heights, [0, 1, 2, 9]);
        for (left_out, want) in [
            (0, Some(Refusal::Openings(vec![0]))),
            (1, None),
            (2, None),
            (9, None),
        ] {
            let mut left = proof.clone();
            left.openings.retain(|o| o.height != left_out);
            let input = HubInput {
                chain: Some(left),
                other_e: None,
                ..input.clone()
            };
            let got = decided(&input).err();
            match want {
                Some(want) => assert_eq!(got, Some(want)),
                // an exit block that is not a leaf of the chain is no exit
                None => assert!(
                    matches!(got, Some(Refusal::Exit(licash_statement::Reject::Depth))),
                    "{left_out}: {got:?}"
                ),
            }
        }
    }

    /// Whatever the hub says of the chain is checked against the journal the
    /// statement verified.
    #[test]
    fn an_opening_the_journals_tree_doesnt_hold_is_refused() {
        let (f, spent) = stale_on(ON);
        let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
        let evidence = std::slice::from_ref(&spent);
        let (input, _) = on(&f.base, &x, evidence, 12);
        let refused = |proof: licash_hp::headers::ChainProof| {
            let input = HubInput {
                chain: Some(proof),
                other_e: None,
                ..input.clone()
            };
            decided(&input).err()
        };
        let proof = input.chain.clone().unwrap();
        let at = |height: u32| {
            proof
                .openings
                .iter()
                .position(|o| o.height == height)
                .unwrap()
        };
        // each field of a leaf and each sibling is bound
        for field in 0..5 {
            let mut p = proof.clone();
            let o = &mut p.openings[at(9)];
            match field {
                0 => o.work += 1,
                1 => o.state[0] ^= 1,
                2 => o.header[40] ^= 1,
                3 => o.path[5][0] ^= 1,
                _ => o.height += 1,
            }
            assert!(
                matches!(refused(p), Some(Refusal::Chain(_))),
                "field {field}"
            );
        }
        // the journal's fields the view reads against what it is given (its
        // program, start, root and tip); a forged count, frontier or work is
        // the receipt's to refuse, which the zkVM verifies and a test does not
        for byte in [0, 33, 45, 110] {
            let mut p = proof.clone();
            p.journal[byte] ^= 1;
            assert!(matches!(refused(p), Some(Refusal::Chain(_))), "byte {byte}");
        }
        let mut p = proof.clone();
        p.tip[20] ^= 1;
        assert!(matches!(refused(p), Some(Refusal::Chain(_))));
        // a journal of another program
        let mut p = proof.clone();
        p.journal[..32].copy_from_slice(&[0xc2; 32]);
        assert!(matches!(refused(p), Some(Refusal::Chain(_))));
        // the unaltered
        assert!(refused(proof).is_none());
    }

    /// The chain may start anywhere, but the leaf at the contract's
    /// checkpoint must hold the state Base binds: a chain that began after
    /// it, or on a state that was not its own, proves nothing of it.
    #[test]
    fn the_chain_must_pass_through_the_state_base_binds() {
        let (f, spent) = stale_on(ON);
        let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
        let evidence = std::slice::from_ref(&spent);
        // a chain that starts after the checkpoint, at block 1
        let time_of = |h: &[u8; 80]| u32::from_le_bytes(h[68..72].try_into().unwrap());
        let genesis = *Checkpoint::genesis(ChainProfile::Core30DefaultRegtest)
            .unwrap()
            .header();
        let mut late = Lineage::new(
            Checkpoint::new(
                ChainProfile::Core30DefaultRegtest,
                1,
                x.headers[0],
                vec![time_of(&genesis), time_of(&x.headers[0])],
                None,
            )
            .unwrap(),
        )
        .unwrap();
        for header in &x.headers[1..] {
            late.push(*header).unwrap();
        }
        let (journal, tip) = late.through(CHAIN, 15).unwrap();
        let (good, _) = on(&f.base, &x, evidence, 12);
        let mut shown = x.clone();
        shown.headers = vec![];
        let mut proof = good.chain.clone().unwrap();
        proof.journal = journal.to_bytes();
        proof.tip = tip.to_bytes();
        proof.openings = [1, 2, 9, 15]
            .into_iter()
            .map(|h| late.open(h, journal.count).unwrap())
            .collect();
        let input = HubInput {
            exit: shown,
            chain: Some(proof),
            other_e: None,
            ..good.clone()
        };
        assert!(matches!(
            decided(&input),
            Err(Refusal::Chain(_)) | Err(Refusal::Openings(_))
        ));
    }

    /// The work on top of the last block of the exit is the chain's after it
    /// and the tail's, and no less than the contract's.
    #[test]
    fn the_work_on_the_last_block_is_the_chains_and_the_tails() {
        let (f, spent) = stale_on(ON);
        let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
        let evidence = std::slice::from_ref(&spent);
        // six blocks on the response are the contract's work (6 blocks deep)
        let (input, _) = on(&f.base, &x, evidence, 9);
        assert_eq!(input.exit.headers.len(), 6);
        assert!(decided(&input).is_ok());
        // one fewer: in the tail, or among the chain's
        for through in [9, 10] {
            let (mut input, _) = on(&f.base, &x, evidence, through);
            input.exit.headers.pop();
            assert_eq!(
                decided(&input).err(),
                Some(Refusal::Exit(licash_statement::Reject::Depth)),
                "through {through}"
            );
        }
        // a header in the tail that isn't one: a block off the chain's tip
        let (mut input, _) = on(&f.base, &x, evidence, 9);
        input.exit.headers[2][4] ^= 1;
        assert!(matches!(decided(&input), Err(Refusal::Chain(_))));
    }

    /// The inputs the chain program and the statement's guest run on, for
    /// `licash-sp1 chain-prove` and `hp-prove` (`LICASH_HP_INPUTS`, and the
    /// chain program's id from `LICASH_CHAIN_ID` or sp1/hp-guest/chain.id):
    /// the chain proven in two batches, `batch-1.bin` and `batch-2.bin`, then
    /// the answered claim on it, `answered-chained.bin`.
    #[test]
    fn export_chained_inputs() {
        use licash_hp::headers::{Batch, Builder, Origin};
        let Ok(dir) = std::env::var("LICASH_HP_INPUTS") else {
            return;
        };
        let chain = chain_id();
        // On `LICASH_HP_GRAPH` if set, one chained (sp1/host's programs before).
        // Of a graph whose claims are void signed twice, her claim in a
        // leaf's envelope, owed nothing by her other signature on `E`.
        let on = std::env::var("LICASH_HP_GRAPH").map_or(ON, |n| n.parse().unwrap());
        let (f, spent) = stale_on(on);
        let two = licash::recovery::two_claims_void(on);
        let x = match two {
            true => {
                let witness = signed_request(3, &f.e, f.b).1;
                let leaf = licash_statement::testing::leaf_published;
                carried_exit(&f.base, &witness, &f.bytes, 64, leaf)
            }
            false => exit(&f.base, f.b, &f.e, &f.bytes, 64),
        };
        let evidence = match two {
            true => &[][..],
            false => std::slice::from_ref(&spent),
        };
        // the chain through the response's block, in two batches
        let through = Lineage::new(f.base.parts().chain.checkpoint.clone())
            .map(|mut l| {
                x.headers.iter().for_each(|h| l.push(*h).unwrap());
                l.height_of(&x.respond.header).unwrap()
            })
            .unwrap();
        let cut = (through / 2) as usize;
        let cp = f.base.parts().chain.checkpoint.clone();
        let first = Batch {
            chain,
            from: Origin::Start(cp.clone()),
            headers: x.headers[..cut].to_vec(),
        };
        let mut early = Builder::start(cp).unwrap();
        for header in &x.headers[..cut] {
            early.push(*header).unwrap();
        }
        let second = Batch {
            chain,
            from: Origin::Resume {
                journal: early.journal(chain),
                tip: early.tip().clone(),
                tree: early.tree().clone(),
            },
            headers: x.headers[cut..through as usize].to_vec(),
        };
        let (mut input, _) = on_chain(chain, &f.base, &x, evidence, through);
        if two {
            let items = RequestKeys::e_items();
            input.other_e = Some(signed_request(3, &[0x55; 32], f.b).1[..items].to_vec());
            let program = program_of(chain);
            assert_eq!(
                licash_hp::check_on(&input, &program),
                Ok(contract(&f.base).journal())
            );
        }
        for (name, bytes) in [
            ("batch-1", first.to_bytes()),
            ("batch-2", second.to_bytes()),
            ("answered-chained", input.to_bytes()),
        ] {
            println!("{name}: {} bytes", bytes.len());
            std::fs::write(format!("{dir}/{name}.bin"), bytes).unwrap();
        }
    }

    /// The claim of [`point_locks`] on a contract of graph `id`, her request
    /// after the block that activates its lock, the response `b2`: the
    /// exit, and the hub's evidence.
    fn point_locks_exit(id: u32, b2: u32) -> (Filed, Exit, Evidence) {
        let (f, header, spent) = point_locks(id);
        let witness = signed_request(3, &f.e, f.b).1;
        let leaf = licash_statement::testing::leaf_published;
        // Blocks to its refund's expiry at depth (4 and 3), before her publication.
        let mut before = vec![header];
        before.extend(headers_on(&sha256d(&header), 5));
        let start = sha256d(before.last().expect("a header"));
        before.extend(headers_on(&start, pad()));
        let x = carried_exit_after(&f.base, before, &witness, &f.bytes, b2, leaf);
        (f, x, spent)
    }

    /// [`point_locks_exit`] as a hub shows it on a chain proven through the
    /// response's block, under the chain program `chain`.
    fn point_locks_input(id: u32, b2: u32, chain: [u8; 32]) -> (Filed, Exit, HubInput, Evidence) {
        let (f, x, spent) = point_locks_exit(id, b2);
        let through = lineage(&f.base, &x).height_of(&x.respond.header).unwrap();
        let (input, _) = on_chain(chain, &f.base, &x, std::slice::from_ref(&spent), through);
        (f, x, input, spent)
    }

    /// A claim of a point lock paid by its scalar, activated on Bitcoin, and
    /// of the refund of one of her own notes that the hub never certified, is
    /// owed what the library owes it, in a contract of graph
    /// [`POINT_LOCKS_FROM`] (8), and nothing before it; and the statement
    /// holds of the response that owes it, not of one that owes less.
    ///
    /// [`POINT_LOCKS_FROM`]: licash::recovery::POINT_LOCKS_FROM
    #[test]
    fn a_claim_of_point_locks_is_decided_as_the_library_owes_it() {
        let id = licash::recovery::POINT_LOCKS_FROM;
        let (f, x, input, spent) = point_locks_input(id, 8, CHAIN);
        let (want, _) = dense(&f.base, &x, std::slice::from_ref(&spent));
        assert_eq!((want.owed, want.ineligible.as_deref()), (8, None));
        assert_eq!(decided(&input).unwrap().0, want);
        let journal = contract(&f.base).journal();
        assert_eq!(licash_hp::check_on(&input, &program()), Ok(journal));
        let back = HubInput::from_bytes(&input.to_bytes()).unwrap();
        assert_eq!(licash_hp::check_on(&back, &program()), Ok(journal));
        let (_, _, less, _) = point_locks_input(id, 7, CHAIN);
        assert_eq!(licash_hp::check_on(&less, &program()), Err(Refusal::Owed));

        let (f, x, _) = point_locks_exit(id - 1, 0);
        let (before, _) = dense(&f.base, &x, &[]);
        assert_eq!((before.owed, before.ineligible.is_some()), (0, true));
    }

    /// With `LICASH_HP_INPUTS` set, the claim of [`point_locks`] on graph
    /// [`POINT_LOCKS_FROM`], `point-locks.bin`: the input sp1/host runs the
    /// pinned program on, to show it decides point locks as the library does.
    ///
    /// [`POINT_LOCKS_FROM`]: licash::recovery::POINT_LOCKS_FROM
    #[test]
    fn export_point_lock_inputs() {
        let Ok(dir) = std::env::var("LICASH_HP_INPUTS") else {
            return;
        };
        let id = licash::recovery::POINT_LOCKS_FROM;
        let (_, _, input, _) = point_locks_input(id, 8, chain_id());
        let bytes = input.to_bytes();
        println!("point-locks: {} bytes", bytes.len());
        std::fs::write(format!("{dir}/point-locks.bin"), bytes).unwrap();
    }

    /// Writes the statement input and journal of the claim of
    /// [`point_locks`] of contract generation `LICASH_FIXTURE_GRAPH`, of
    /// graph [`POINT_LOCKS_FROM`] or later, beside the answered claim of
    /// [`write_generation_inputs`] (`statement-input-points.bin` and
    /// `statement-journal-points.hex`, on the same chain program), when
    /// `LICASH_FIXTURES_WRITE` is set: once, never over a frozen file.
    ///
    /// [`POINT_LOCKS_FROM`]: licash::recovery::POINT_LOCKS_FROM
    #[test]
    fn write_generation_point_lock_inputs() {
        if std::env::var("LICASH_FIXTURES_WRITE").is_err() {
            return;
        }
        let id: u32 = std::env::var("LICASH_FIXTURE_GRAPH")
            .expect("LICASH_FIXTURE_GRAPH")
            .parse()
            .unwrap();
        if id < licash::recovery::POINT_LOCKS_FROM {
            return;
        }
        let named = std::env::var("LICASH_FIXTURE_PROGRAM").expect("LICASH_FIXTURE_PROGRAM");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../licash-contract/tests/generations/base8-graph{id}-{}",
            &named[..8]
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, _, input, _) = point_locks_input(id, 8, CHAIN);
        let journal = licash_hp::check_on(&input, &program()).unwrap();
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (file, bytes) in [
            ("statement-input-points.bin", input.to_bytes()),
            (
                "statement-journal-points.hex",
                format!("{}\n", hex(&journal)).into_bytes(),
            ),
        ] {
            let mut out = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join(file))
                .unwrap_or_else(|e| panic!("{file} is frozen: {e}"));
            std::io::Write::write_all(&mut out, &bytes).unwrap();
        }
    }

    /// The chain program's id `LICASH_CHAIN_ID`, or the one kept in
    /// sp1/hp-guest/chain.id, which the pinned statement is built with.
    fn chain_id() -> [u8; 32] {
        let hex = std::env::var("LICASH_CHAIN_ID").unwrap_or_else(|_| {
            let kept = format!("{}/../../sp1/hp-guest/chain.id", env!("CARGO_MANIFEST_DIR"));
            std::fs::read_to_string(kept).unwrap()
        });
        let hex = hex.trim();
        let mut chain = [0u8; 32];
        for (i, byte) in chain.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        chain
    }

    /// With `LICASH_HP_INPUTS` set, the inputs sp1/host runs the pinned
    /// program on to show it counts the Hub's disclosure only within the
    /// publication window ([`DISCLOSE_BY_FROM`]): a claim whose evidence
    /// needs the unlock disclosed, the disclosure in the window's last block
    /// (`disclosed-in-time.bin`, proven) and in the block after it
    /// (`disclosed-late.bin`, refused). Each on a chain the program's
    /// [`chain_id`] proved through the disclosure.
    ///
    /// [`DISCLOSE_BY_FROM`]: licash::recovery::DISCLOSE_BY_FROM
    #[test]
    fn export_disclosure_inputs() {
        use licash::recovery::DISCLOSE_BY_FROM;
        use licash_statement::testing::leaf_published;
        let Ok(dir) = std::env::var("LICASH_HP_INPUTS") else {
            return;
        };
        let chain = chain_id();
        let (f, cite, needed) = granted_on(DISCLOSE_BY_FROM);
        let window = f.base.parts().graph.publication_window as usize;
        let witness = signed_request(3, &f.e, f.b).1;
        let program = program_of(chain);
        for (name, after) in [
            ("disclosed-in-time", window),
            ("disclosed-late", window + 1),
        ] {
            let mut x = carried_exit(&f.base, &witness, &f.bytes, 78, leaf_published);
            disclose_after(&mut x, &needed, after, leaf_published);
            let disclosed = &x.disclosure.as_ref().unwrap().header;
            let through = lineage(&f.base, &x).height_of(disclosed).unwrap();
            let (input, _) = on_chain(chain, &f.base, &x, std::slice::from_ref(&cite), through);
            let checked = licash_hp::check_on(&input, &program);
            match after > window {
                true => assert_eq!(checked, Err(Refusal::Undisclosed), "{name}"),
                false => assert_eq!(checked, Ok(contract(&f.base).journal()), "{name}"),
            }
            let bytes = input.to_bytes();
            println!("{name}: {} bytes, {:?}", bytes.len(), checked.err());
            std::fs::write(format!("{dir}/{name}.bin"), bytes).unwrap();
        }
    }

    /// A transaction lock's window on regtest: after Base's checkpoint (its
    /// start, 0), before block `EXPIRY`, its inclusions buried `DEPTH` deep.
    /// `PADDING` blocks come before her request, so that her publication's
    /// chain reaches the expiry at depth.
    const EXPIRY: u32 = 12;
    const DEPTH: u32 = 3;
    const PADDING: usize = (EXPIRY + DEPTH) as usize - 2;

    /// A segwit transaction of `inputs` (a tag and an output index each)
    /// and `outputs` outputs of a taproot script, told apart by `tag`.
    fn transaction(inputs: &[(u8, u32)], outputs: usize, tag: u8) -> bitcoin::Transaction {
        use bitcoin::{absolute, transaction, Amount, ScriptBuf, TxIn, TxOut, Txid};
        bitcoin::Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: (inputs.iter())
                .map(|(txid, vout)| TxIn {
                    previous_output: bitcoin::OutPoint {
                        txid: Txid::from_byte_array([*txid; 32]),
                        vout: *vout,
                    },
                    witness: bitcoin::Witness::from_slice(&[vec![tag; 64]]),
                    ..Default::default()
                })
                .collect(),
            output: (0..outputs)
                .map(|i| TxOut {
                    value: Amount::from_sat(1_000 + i as u64),
                    script_pubkey: ScriptBuf::from_bytes([&[0x51, 0x20][..], &[tag; 32]].concat()),
                })
                .collect(),
        }
    }

    /// What a txid is over: `tx` without its witnesses.
    fn stripped(tx: &bitcoin::Transaction) -> Vec<u8> {
        let mut bare = tx.clone();
        bare.input.iter_mut().for_each(|i| i.witness.clear());
        bitcoin::consensus::serialize(&bare)
    }

    /// Blocks 1 to `n` on `from`, empty but those of `placed`, which hold a
    /// coinbase and the transaction placed at their height: the headers, and
    /// each placed transaction's reference and inclusion, by height.
    fn blocks_with(
        from: &Hash,
        n: usize,
        placed: &[(usize, &bitcoin::Transaction)],
    ) -> (Vec<[u8; 80]>, Vec<(TxReference, Inclusion)>) {
        use bitcoin::{absolute, transaction, Amount, ScriptBuf, TxIn, TxOut};
        let (mut headers, mut found) = (vec![], vec![]);
        let mut prev = *from;
        for height in 1..=n {
            let header = match placed.iter().find(|(at, _)| *at == height) {
                None => header_with(&prev, &[0; 32]),
                Some((_, tx)) => {
                    let coinbase = bitcoin::Transaction {
                        version: transaction::Version::TWO,
                        lock_time: absolute::LockTime::ZERO,
                        input: vec![TxIn {
                            previous_output: bitcoin::OutPoint::null(),
                            script_sig: ScriptBuf::from_bytes(vec![1, height as u8, 0, 0, 0]),
                            ..Default::default()
                        }],
                        output: vec![TxOut {
                            value: Amount::from_sat(50_000),
                            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
                        }],
                    };
                    let (cb, body) = (stripped(&coinbase), stripped(tx));
                    let (cb_id, id) = (sha256d(&cb), sha256d(&body));
                    let header = header_with(&prev, &sha256d(&[&cb_id[..], &id].concat()));
                    found.push((
                        TxReference {
                            height: height as u32,
                            block_hash: sha256d(&header),
                            txid: id,
                        },
                        Inclusion {
                            transaction: body,
                            index: 1,
                            siblings: vec![cb_id],
                            coinbase: cb,
                            coinbase_siblings: vec![id],
                        },
                    ));
                    header
                }
            };
            prev = sha256d(&header);
            headers.push(header);
        }
        (headers, found)
    }

    /// A transaction lock of `outs` Pay and `outs` Refund outputs a hub
    /// certified, on `terms`: its spend, certificate and the outputs'
    /// derivations, told apart from another's by `salt`.
    struct TxLocked {
        signed: SignedProposal,
        certificate: Certificate,
        pay: Vec<Derivation>,
        refund: Vec<Derivation>,
    }

    fn tx_locked(
        issuer: &IssuerKeys,
        outs: u32,
        salt: u8,
        terms: impl FnOnce() -> TxTerms,
    ) -> TxLocked {
        let keyset = issuer.keyset();
        let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
        let notes: Vec<_> = (0..outs)
            .map(|i| mint(issuer, keyset, &derive(41, &bob, 4, salt, i)))
            .collect();
        let owners: Vec<_> = (0..outs).map(|i| owner(41, salt, i)).collect();
        let derived = |shared: u8| -> Vec<_> {
            (0..outs)
                .map(|i| derive(SPEND, &hold(), 4, shared, i))
                .collect()
        };
        let (pay, refund) = (derived(salt + 1), derived(salt + 2));
        let output = |d: &Derivation| Output::from_derivation(keyset, d).unwrap();
        let lock =
            TimedLock::new(terms(), refund.iter().map(output).collect(), Msat::ZERO).unwrap();
        let body = Proposal::new(
            keyset,
            notes.iter().map(|n| n.message().clone()).collect(),
            point(43),
            pay.iter().map(output).collect(),
            Msat::ZERO,
            Some(lock),
        )
        .unwrap();
        let signed = SignedProposal::sign(keyset, body, Authorization::Plain, &owners).unwrap();
        let certificate = Certificate::attest(issuer, &signed).unwrap();
        TxLocked {
            signed,
            certificate,
            pay,
            refund,
        }
    }

    /// The statement's input of a claim of a transaction lock a hub
    /// certified, of `outs` outputs a branch, and its filing's bytes. The
    /// claim names `k` outputs of it (of one branch), and `k` of the Pay of
    /// another lock of as many outputs, which neither a fact nor the chain's
    /// height owes: so the response owes less than it asks. On a chain whose window holds what
    /// `case` says of the first lock:
    /// - `early`: `X`, a CoinJoin of 10 inputs and 13 outputs, included in
    ///   block 4, advertised and shown; the Pay is owed.
    /// - `default`: nothing of it advertised, her publication's chain
    ///   reaching the expiry at depth; the Pay is owed.
    /// - `refund`: `Y`, of as many inputs and outputs, which spends one of
    ///   `X`'s, included in block 5, advertised and shown; the Refund is
    ///   claimed and owed.
    /// - `evidence`: as `default`, `Y` cited by the Hub as a conflict; the
    ///   claim is owed nothing.
    fn tx_input(outs: u32, k: usize, case: &str) -> (HubInput, usize) {
        let id = licash::recovery::TX_LOCK_FROM;
        let issuer = IssuerKeys::random();
        let keyset = issuer.keyset().clone();
        let base = {
            let mut parts = base_on(keyset.clone(), 53, id).parts().clone();
            parts.cap = parts.cap.max(8 * k as u32);
            Base::new(parts).unwrap()
        };
        let anchor = base.parts().chain.checkpoint.clone();
        let inputs: Vec<_> = (1..=10).map(|n| (n, 0)).collect();
        let x = transaction(&inputs, 13, 50);
        let shared: Vec<_> = [(2, 0)]
            .into_iter()
            .chain((11..=19).map(|n| (n, 0)))
            .collect();
        let y = transaction(&shared, 13, 51);
        let terms = |expiry, tx: &bitcoin::Transaction| {
            let txid = sha256d(&stripped(tx));
            move || {
                let c = Checkpoint::genesis(ChainProfile::Core30DefaultRegtest).unwrap();
                TxTerms::new(c.profile(), c.commitment(), 0, expiry, DEPTH, txid).unwrap()
            }
        };
        let (first, second) = (
            tx_locked(&issuer, outs, 61, terms(EXPIRY, &x)),
            tx_locked(
                &issuer,
                outs,
                71,
                terms(1_000, &transaction(&[(30, 0)], 13, 52)),
            ),
        );
        let (source, other) = (first.signed.proposal().id(), second.signed.proposal().id());

        let placed = match case {
            "early" => vec![(4, &x)],
            "refund" | "evidence" => vec![(5, &y)],
            _ => vec![],
        };
        let (padding, mut found) = blocks_with(&contract(&base).checkpoint.hash, PADDING, &placed);
        let shown = match case {
            "early" => found.pop().map(|(reference, inclusion)| {
                (TxFact::Included(reference), TxProof::Included(inclusion))
            }),
            "refund" => found.pop().map(|(reference, inclusion)| {
                let unsigned = stripped(&x);
                (
                    TxFact::Conflicted(reference),
                    TxProof::Conflicted {
                        unsigned,
                        inclusion,
                    },
                )
            }),
            _ => None,
        };
        let evidence: Vec<_> = match case {
            "evidence" => found
                .pop()
                .map(|(reference, inclusion)| Evidence::Conflict {
                    source,
                    conflict: Conflict {
                        unsigned: stripped(&x),
                        reference,
                        inclusion,
                    },
                    anchor: Box::new(anchor.clone()),
                })
                .into_iter()
                .collect(),
            _ => vec![],
        };

        let (branch, derivs) = match case {
            "refund" => (Branch::Refund, &first.refund),
            _ => (Branch::Pay, &first.pay),
        };
        let pending = |source, branch, derivs: &[Derivation]| -> Vec<Item> {
            (derivs.iter().enumerate())
                .map(|(i, d)| Item::Pending {
                    message: d.message().clone(),
                    amount: d.amount(),
                    blinding: d.blinding(),
                    source,
                    branch,
                    index: i as u32,
                    preimage: None,
                })
                .collect()
        };
        let (derivs, others) = (&derivs[..k], &second.pay[..k]);
        let mut items = pending(source, branch, derivs);
        items.extend(pending(other, Branch::Pay, others));
        let named: Vec<_> = derivs.iter().chain(others).cloned().collect();
        let b = 4 * named.len() as u32;
        // Sources, and what each is shown by, in the order of their ids.
        let mut locks = vec![(source, &first, shown.clone()), (other, &second, None)];
        locks.sort_by_key(|(id, _, _)| *id);
        let p = base.parts();
        let unsigned = UnsignedClaim::with_tx(
            claim::Context {
                base: base.digest(),
                deposit: p.deposit,
                cap: p.cap,
            },
            &p.keyset,
            b,
            claim::Parts {
                items,
                sources: (locks.iter())
                    .map(|(_, l, _)| Source::Admitted(l.certificate.clone()))
                    .collect(),
                activations: vec![],
                authorizations: sorted(&named),
            },
            (shown.iter())
                .map(|(fact, _)| TxRecord {
                    source,
                    fact: *fact,
                })
                .collect(),
            LIMIT,
        )
        .unwrap();
        let publication = Publication::sign(unsigned, &hold_keys(&named), LIMIT).unwrap();
        let e = *publication.claim().digest();
        let witness = Witness {
            notes: vec![],
            sources: (locks.iter())
                .map(|(_, l, _)| SourceWitness::Certified {
                    proposal: l.signed.proposal().clone(),
                    signatures: l.signed.signatures().to_vec(),
                })
                .collect(),
            activations: vec![],
            funded: vec![],
        };
        let witnesses = (locks.into_iter())
            .map(|(_, _, shown)| TxWitness {
                anchor: anchor.clone(),
                proof: shown.map(|(_, proof)| proof),
            })
            .collect();
        let filing = Filing::with_tx(publication, witness, witnesses)
            .unwrap()
            .to_bytes(Format::of(&base));
        assert!(filing.len() < licash::recovery::MAX_PUBLICATION_BYTES);

        let owed = if case == "evidence" { 0 } else { b / 2 };
        let witness = signed_request(3, &e, b).1;
        let leaf = licash_statement::testing::leaf_published;
        let x = carried_exit_after(&base, padding, &witness, &filing, owed, leaf);
        let through = lineage(&base, &x).height_of(&x.respond.header).unwrap();
        let chain = chain_id();
        let (input, _) = on_chain(chain, &base, &x, &evidence, through);
        let decided = decided_on(chain, &input).unwrap().0;
        assert_eq!((decided.owed, &decided.ineligible), (owed, &None), "{case}");
        (input, filing.len())
    }

    /// The statement's input of 64 claimed notes each spent in a spend of
    /// the most inputs and outputs a proposal may have: 64 inputs, 64 Pay
    /// outputs and 64 Refund outputs of a transaction lock, cited by her
    /// signature alone, as the Hub cites it. Also the bytes of one such
    /// spend cited by every signature, as a hub retires it.
    fn worst_tx_input() -> (HubInput, usize, usize) {
        use licash::spend::{MAX_INPUTS, MAX_OUTPUTS};
        let n = licash::claim::MAX_ITEMS as u32;
        let id = licash::recovery::TX_LOCK_FROM;
        let issuer = IssuerKeys::random();
        let keyset = issuer.keyset().clone();
        let base = {
            let mut parts = base_on(keyset.clone(), 53, id).parts().clone();
            parts.cap = parts.cap.max(4 * n);
            Base::new(parts).unwrap()
        };
        let anchor = base.parts().chain.checkpoint.clone();
        let ds: Vec<_> = (0..n).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
        let notes: Vec<_> = ds.iter().map(|d| mint(&issuer, &keyset, d)).collect();
        let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
        let signed: Vec<_> = (0..n)
            .map(|i| {
                let shared = 100 + i as u8;
                let mut inputs = vec![notes[i as usize].clone()];
                inputs.extend(
                    (1..MAX_INPUTS as u32)
                        .map(|j| mint(&issuer, &keyset, &derive(SPEND, &hold(), 4, shared, j))),
                );
                let mut owners = vec![owner(SPEND, 23, i)];
                owners.extend((1..MAX_INPUTS as u32).map(|j| owner(SPEND, shared, j)));
                let outputs = |root| -> Vec<Output> {
                    (0..MAX_OUTPUTS as u32)
                        .map(|j| {
                            Output::from_derivation(&keyset, &derive(root, &bob, 4, shared, j))
                                .unwrap()
                        })
                        .collect()
                };
                let terms = TxTerms::new(
                    anchor.profile(),
                    anchor.commitment(),
                    0,
                    EXPIRY,
                    DEPTH,
                    [i as u8; 32],
                )
                .unwrap();
                let lock = TimedLock::new(terms, outputs(42), Msat::ZERO).unwrap();
                let body = Proposal::new(
                    &keyset,
                    inputs.iter().map(|n| n.message().clone()).collect(),
                    point(43),
                    outputs(41),
                    Msat::ZERO,
                    Some(lock),
                )
                .unwrap();
                SignedProposal::sign(&keyset, body, Authorization::Plain, &owners).unwrap()
            })
            .collect();
        let whole =
            licash::recovery::by_signature(&signed[0], None, &(0..MAX_INPUTS).collect()).unwrap();
        let whole = licash::recovery::evidence_to_bytes(&[whole]).len();
        let evidence: Vec<_> = signed
            .iter()
            .map(|s| licash::recovery::by_signature(s, None, &[0].into()).unwrap())
            .collect();
        let parts = claim::Parts {
            items: ds.iter().map(settled).collect(),
            sources: vec![],
            activations: vec![],
            authorizations: sorted(&ds),
        };
        let witness = Witness {
            notes,
            sources: vec![],
            activations: vec![],
            funded: vec![],
        };
        let f = file(issuer, base, parts, &ds, 4 * n, witness);
        let signing = signed_request(3, &f.e, f.b).1;
        let leaf = licash_statement::testing::leaf_published;
        let x = carried_exit(&f.base, &signing, &f.bytes, 0, leaf);
        let through = lineage(&f.base, &x).height_of(&x.respond.header).unwrap();
        let chain = chain_id();
        let (input, _) = on_chain(chain, &f.base, &x, &evidence, through);
        assert_eq!(decided_on(chain, &input).unwrap().0.owed, 0);
        let bodies = (evidence.iter())
            .map(|e| match e {
                Evidence::Signed { body, .. } => body.len(),
                _ => 0,
            })
            .sum();
        (input, bodies, whole)
    }

    /// With `LICASH_HP_INPUTS` set, the chained inputs of graph 20's worst
    /// cases (docs/sp1.md "Measured"), which `licash-sp1 hp-exec` runs the
    /// pinned program on: `worst-tx-64.bin`, the most evidence of the most a
    /// spend may be; and the claims of a transaction lock's outputs on a
    /// chain, of locks of 8 outputs a branch and 8 named a lock, and of 64
    /// and 32 (`-64`: 64 items), each case of
    /// [`tx_input`] as `tx-<case><suffix>.bin`. Printed: their bytes, of
    /// which the filing's against `MAX_PUBLICATION_BYTES`, and the spends'
    /// bodies.
    #[test]
    fn export_txlock_inputs() {
        let Ok(dir) = std::env::var("LICASH_HP_INPUTS") else {
            return;
        };
        let write = |name: &str, input: &HubInput, note: &str| {
            let bytes = input.to_bytes();
            let read = HubInput::from_bytes(&bytes).unwrap();
            assert_eq!(
                licash_hp::check_on(&read, &program_of(chain_id())).unwrap(),
                contract(&read.base).journal(),
                "{name}"
            );
            println!(
                "{name}: {} input bytes, {} headers, {note}",
                bytes.len(),
                input.exit.headers.len()
            );
            std::fs::write(format!("{dir}/{name}.bin"), bytes).unwrap();
        };
        let (worst, bodies, whole) = worst_tx_input();
        write(
            "worst-tx-64",
            &worst,
            &format!("{bodies} of spends' bodies, a spend cited whole {whole} bytes"),
        );
        for (outs, k, suffix) in [(8, 8, ""), (64, 32, "-64")] {
            for case in ["early", "default", "refund", "evidence"] {
                let (input, filing) = tx_input(outs, k, case);
                write(
                    &format!("tx-{case}{suffix}"),
                    &input,
                    &format!(
                        "filing {filing} of {} bytes",
                        licash::recovery::MAX_PUBLICATION_BYTES
                    ),
                );
            }
        }
    }
}

/// [`stale`], but the 16 notes she paid away after her backup went out in
/// one spend of the most a proposal may be: 48 more of hers with them, to
/// the most outputs. The guest's input reads it back
/// (`HubInput::from_bytes`), and the statement holds of the response it
/// decides: the hub proves what its evidence voids. Of more, no proposal
/// is made, nor released by a hub (formerly, one of 129 notes was, and no
/// statement could read it).
#[test]
fn the_largest_spend_a_proposal_may_be_is_proven_against_a_claim() {
    use licash::spend::{LEGACY_MAX_OUTPUTS, MAX_INPUTS};
    let issuer = IssuerKeys::random();
    let keyset = issuer.keyset().clone();
    let base = base_on(keyset.clone(), 53, graph());
    let ds: Vec<_> = (0..32).map(|i| derive(SPEND, &hold(), 4, 23, i)).collect();
    let notes: Vec<_> = ds.iter().map(|d| mint(&issuer, &keyset, d)).collect();
    let extra = MAX_INPUTS as u32 - 16;
    let extra_ds: Vec<_> = (0..extra)
        .map(|i| derive(SPEND, &hold(), 4, 24, i))
        .collect();
    let mut inputs = notes[..16].to_vec();
    inputs.extend(extra_ds.iter().map(|d| mint(&issuer, &keyset, d)));
    let mut owners: Vec<_> = (0..16).map(|i| owner(SPEND, 23, i)).collect();
    owners.extend((0..extra).map(|i| owner(SPEND, 24, i)));
    let bob = HoldRoot::from_seed(&[9; 32]).unwrap();
    // 64 * 4 = 256 = 128 * 2.
    let to: Vec<_> = (0..LEGACY_MAX_OUTPUTS as u32)
        .map(|i| Output::from_derivation(&keyset, &derive(41, &bob, 2, 29, i)).unwrap())
        .collect();
    let proposal = proposal(&keyset, &inputs, to);
    let signed = SignedProposal::sign(&keyset, proposal, Authorization::Plain, &owners).unwrap();
    let parts = claim::Parts {
        items: ds.iter().map(settled).collect(),
        sources: vec![],
        activations: vec![],
        authorizations: sorted(&ds),
    };
    let witness = Witness {
        notes: notes.clone(),
        sources: vec![],
        activations: vec![],
        funded: vec![],
    };
    let f = file(issuer, base, parts, &ds, 128, witness);
    let spent = Evidence::Spend {
        signed,
        unlock: None,
    };
    let x = exit(&f.base, f.b, &f.e, &f.bytes, 64);
    let (owed, _) = decide(&f.base, &keys(), &x, std::slice::from_ref(&spent)).unwrap();
    assert_eq!(owed.owed, 64);
    let bytes = input(&f.base, x, vec![spent]).to_bytes();
    let read = HubInput::from_bytes(&bytes).expect("the guest reads the spend back");
    assert!(check(&read).is_ok());
}
