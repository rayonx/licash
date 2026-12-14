//! LCOS 3 snapshots (3: the contract output on lichenbtc-org/lichen, its
//! internal key both parties' MuSig2 key). Unknown, partial and older formats are rejected, not
//! upgraded or restarted. Drivers must never reuse an abandoned opening ID.
//! Binding contracts retain their pinned program after a trust rotation.
use super::*;
use crate::keys::DERIVATION;
use crate::wire::{Reader, Writer};
use lichen_btc::bitcoin::hashes::sha256;

const MAGIC: [u8; 4] = *b"LCOS";
/// The magic of a compact snapshot ([`Holder::to_compact_bytes`]): the
/// format numbers are the full one's, the header says the dealing is left
/// out. [`Holder::load`] and [`Hub::load`] refuse it as not opening state.
const COMPACT: [u8; 4] = *b"LCOC";
/// 10: of a contract of value notes, its Base of form 8 (its proofs verify
/// under SP1's Groth16 setup). 9 and 8, before, are of notes in
/// denominations: refused by name, played to their end by the release
/// before value notes. 7, before, is of contracts proven with RISC Zero,
/// which this release does not prove or verify: it is refused by name as
/// well, played to its end by the release before. 6 and 5 counted whole
/// satoshis: they are refused too, to be played by the release that wrote
/// them.
pub const FORMAT: u16 = 10;
/// The last format of whole satoshis.
const WHOLE_SATOSHIS: u16 = 6;
/// The format of contracts opened under RISC Zero in millisatoshis.
const RISC_ZERO: u16 = 7;
/// The formats of notes in denominations (SP1's, and the one of her own
/// key): the release before value notes plays them.
const DENOMINATIONS: std::ops::RangeInclusive<u16> = 8..=9;
/// 11: the same, of a contract whose proofs verify under her own key
/// ([`wire::Open::setup`]), which a release before refuses by its format.
/// A snapshot is of 11 exactly when its Open carries a key: one of SP1's is
/// of 10.
pub const OWN_KEY: u16 = 11;

/// Whether `state` (its first bytes are enough) is a snapshot of a contract
/// proven with RISC Zero in millisatoshis: one this release refuses, for
/// the release before to play to its end. One of whole satoshis (formats 5
/// and 6) is refused as the release before refuses it.
pub fn risc_zero(state: &[u8]) -> bool {
    state.len() >= 6 && state[..4] == MAGIC && u16::from_be_bytes([state[4], state[5]]) == RISC_ZERO
}

#[derive(Clone, Debug)]
pub struct Peek {
    pub phase: HubPhase,
    pub id: [u8; 32],
    pub base: Base,
    pub funding: Option<Transaction>,
}
/// The format of a snapshot whose Open is `open`.
fn format_of(open: Option<&wire::Open>) -> u16 {
    match open.is_some_and(|o| o.setup.is_some()) {
        true => OWN_KEY,
        false => FORMAT,
    }
}
/// Refused unless a snapshot of `format` has an Open as that format says.
fn keyed(format: u16, open: Option<&wire::Open>) -> Result<()> {
    ensure!(
        format_of(open) == format,
        "opening state format {format} of an Open that says {}",
        format_of(open)
    );
    Ok(())
}
fn begin(magic: [u8; 4], side: u8, phase: u8, format: u16) -> Writer {
    let mut w = Writer::default();
    w.bytes(&magic);
    w.u16(format);
    w.u8(DERIVATION);
    w.u8(side);
    w.u8(phase);
    w
}
fn finish(mut w: Writer) -> Vec<u8> {
    let digest = sha256::Hash::hash(&w.0).to_byte_array();
    w.bytes(&digest);
    w.0
}
/// A snapshot's body after its header, its phase and its format.
fn read(bytes: &[u8], side: u8) -> Result<(Reader<'_>, u8, u16)> {
    read_as(MAGIC, bytes, side)
}
fn read_as(magic: [u8; 4], bytes: &[u8], side: u8) -> Result<(Reader<'_>, u8, u16)> {
    ensure!(bytes.len() >= 41, "state cut short");
    let (body, digest) = bytes.split_at(bytes.len() - 32);
    ensure!(
        sha256::Hash::hash(body).as_byte_array() == digest,
        "state checksum mismatch"
    );
    let mut r = Reader(body);
    ensure!(r.array::<4>()? == magic, "not opening state");
    let format = r.u16()?;
    ensure!(
        format > WHOLE_SATOSHIS,
        "opening state of format {format}, of notes in whole satoshis: the release that wrote it plays it until the contract closes"
    );
    ensure!(
        format != RISC_ZERO,
        "a contract opened under RISC Zero (opening state format {format}): \
         this release proves with SP1, recover it with the release before"
    );
    ensure!(
        !DENOMINATIONS.contains(&format),
        "opening state format {format}, of notes in denominations: the release before value notes plays it until the contract closes"
    );
    ensure!(
        format <= OWN_KEY,
        "opening state format {format}, of a later release: update"
    );
    ensure!(
        format == FORMAT || format == OWN_KEY,
        "unsupported opening state format"
    );
    ensure!(r.u8()? == DERIVATION, "another key derivation");
    ensure!(r.u8()? == side, "another opening side");
    let phase = r.u8()?;
    Ok((r, phase, format))
}
fn put<T>(w: &mut Writer, value: Option<&T>, encode: impl FnOnce(&T) -> Vec<u8>) {
    w.u8(value.is_some() as u8);
    if let Some(value) = value {
        w.blob(&encode(value));
    }
}
fn get<T>(r: &mut Reader<'_>, decode: impl FnOnce(&[u8]) -> Result<T>) -> Result<Option<T>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(decode(r.blob()?)?)),
        _ => bail!("invalid state flag"),
    }
}
/// A commit without its dealing: her public keys and the commitments.
fn commit_without_dealing(c: &wire::Commit) -> Vec<u8> {
    let mut w = Writer::default();
    w.holder_pub(&c.holder);
    w.hashes(&c.commitments);
    w.0
}
/// A commit read as [`commit_without_dealing`] wrote it, its dealing empty
/// until [`Holder::restore`] regenerates it.
fn commit_missing_dealing(bytes: &[u8]) -> Result<wire::Commit> {
    let mut r = Reader(bytes);
    let commit = wire::Commit {
        holder: r.holder_pub()?,
        commitments: r.hashes()?,
        dealing: lichen_babe::vsss::Dealing {
            commitments: Vec::new(),
        },
    };
    r.end()?;
    Ok(commit)
}
fn tx(bytes: &[u8]) -> Result<Transaction> {
    Ok(lichen_btc::bitcoin::consensus::deserialize(bytes)?)
}
fn stored_context(base: Option<&Base>, binding: bool, ctx: &Context) -> Context {
    Context {
        // Loading is not permission to fund. step checks the current tip.
        tip: 0,
        trust: Trust {
            program: if binding {
                base.expect("binding Base").parts().recipe.program
            } else {
                ctx.trust.program
            },
            setup: if binding {
                base.expect("binding Base").parts().recipe.setup
            } else {
                ctx.trust.setup
            },
            mock: ctx.trust.mock,
            compact: ctx.trust.compact,
            lean: ctx.trust.lean,
            chained: ctx.trust.chained,
            own_claims: ctx.trust.own_claims,
            leaf: ctx.trust.leaf,
            two_claims: ctx.trust.two_claims,
            disclose_by: ctx.trust.disclose_by,
            slim: ctx.trust.slim,
            tx_locks: ctx.trust.tx_locks,
            point_locks: ctx.trust.point_locks,
            before: if binding { None } else { ctx.trust.before },
            before_points: if binding {
                None
            } else {
                ctx.trust.before_points
            },
        },
    }
}

impl Holder {
    /// Her reserve, as the opening stored in `bytes` quotes it: read from
    /// its header and quote alone, nothing else of it checked, for a list
    /// to show without loading it whole. A snapshot of a format this build
    /// does not read is refused, as [`Holder::load`] refuses it. The graph
    /// she signs keeps the quote's reserve ([`Holder::load`] checks it).
    pub fn reserve(bytes: &[u8]) -> Result<u64> {
        let (mut r, _, _) = read(bytes, 0)?;
        r.take(32)?;
        Ok(r.quote()?.graph.reserve_alice)
    }

    /// Every section of the contract, the dealing included: what
    /// [`Holder::load`] reads.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.write(MAGIC, wire::Commit::encode)
    }
    /// The snapshot of [`Holder::to_bytes`] without the dealing, which her
    /// seed and the contract's id regenerate ([`Holder::load_compact`]): the
    /// commit keeps her public keys and her commitments, and the dealing's
    /// commitments to the polynomials' coefficients, a share of the
    /// snapshot that grows with the instances, are left out. The rest stays,
    /// as none of it follows from her seed alone: the hashlocks and the
    /// commitments are the garbled instances' (rebuilt only by garbling
    /// them again), and the hub's signatures and adaptor presignatures, the
    /// graph's offer, are the hub's. The header's magic is `LCOC`, not
    /// `LCOS`: [`Holder::load`] refuses a compact snapshot, and
    /// [`Holder::load_compact`] a whole one.
    pub fn to_compact_bytes(&self) -> Vec<u8> {
        self.write(COMPACT, commit_without_dealing)
    }
    fn write(&self, magic: [u8; 4], commit: impl FnOnce(&wire::Commit) -> Vec<u8>) -> Vec<u8> {
        let mut w = begin(magic, 0, self.phase() as u8, format_of(Some(&self.open)));
        w.bytes(&self.id);
        w.quote(&self.quote);
        w.blob(&self.checkpoint.to_bytes());
        w.blob(&self.open.encode());
        put(&mut w, self.terms.as_ref(), wire::Terms::encode);
        put(&mut w, self.commit.as_ref(), commit);
        w.hashes(&self.hmsg);
        put(&mut w, self.kept.as_ref(), |k| {
            wire::Choose { kept: k.clone() }.encode()
        });
        put(&mut w, self.offer.as_ref(), wire::Offer::encode);
        put(&mut w, self.consent.as_ref(), wire::Consent::encode);
        put(&mut w, self.signed.as_ref(), serialize);
        put(&mut w, self.funded.as_ref(), serialize);
        put(&mut w, self.signed_at.as_ref(), |h| {
            h.to_be_bytes().to_vec()
        });
        finish(w)
    }
    pub fn load(bytes: &[u8], seed: &[u8; 32], ctx: &Context) -> Result<Self> {
        Self::restore(MAGIC, bytes, seed, ctx)
    }
    /// A snapshot of [`Holder::to_compact_bytes`], its dealing regenerated
    /// from `seed` and the contract's id, then checked as
    /// [`Holder::load`] checks a whole one: another seed is refused.
    pub fn load_compact(bytes: &[u8], seed: &[u8; 32], ctx: &Context) -> Result<Self> {
        Self::restore(COMPACT, bytes, seed, ctx)
    }
    fn restore(magic: [u8; 4], bytes: &[u8], seed: &[u8; 32], ctx: &Context) -> Result<Self> {
        let compact = magic == COMPACT;
        let (mut r, phase, format) = read_as(magic, bytes, 0)?;
        let phase = *Phase::ALL
            .get(phase as usize)
            .context("unknown holder phase")?;
        let id = r.array()?;
        let quote = r.quote()?;
        let checkpoint = Checkpoint::from_bytes(r.blob()?)?;
        let open = wire::Open::decode(r.blob()?)?;
        keyed(format, Some(&open))?;
        let terms = get(&mut r, wire::Terms::decode)?;
        let commit = match compact {
            true => get(&mut r, commit_missing_dealing)?,
            false => get(&mut r, wire::Commit::decode)?,
        };
        let hmsg = r.hashes()?;
        let kept = get(&mut r, |b| Ok(wire::Choose::decode(b)?.kept))?;
        let offer = get(&mut r, wire::Offer::decode)?;
        let consent = get(&mut r, wire::Consent::decode)?;
        let signed = get(&mut r, tx)?;
        let funded = get(&mut r, tx)?;
        let signed_at = get(&mut r, |b| {
            Ok(u32::from_be_bytes(
                b.try_into().context("a height is 4 bytes")?,
            ))
        })?;
        r.end()?;
        let mut h = Self {
            id,
            keys: HolderKeys::derive(seed, &id),
            quote,
            checkpoint,
            open,
            terms,
            commit,
            hmsg,
            kept,
            offer,
            consent,
            signed,
            funded,
            signed_at,
        };
        same_kind(h.open.mock, ctx)?;
        ensure!(
            PartyPubKeys {
                payout_spk: h.open.party.payout_spk.clone(),
                ..h.keys.party.public()
            } == h.open.party
                && h.open.claim_key == h.keys.claim_key(),
            "state of another seed"
        );
        check_deposit_for(&h.open, &h.quote.graph, &h.quote.fees, h.quote.rune)?;
        if phase < Phase::Funded {
            h.quote.check(h.checkpoint.profile())?;
        }
        ensure!(h.phase() == phase, "holder phase mismatch");
        ensure!(
            h.terms.is_some() == (phase >= Phase::Committed)
                && h.commit.is_some() == (phase >= Phase::Committed)
                && h.kept.is_some() == (phase >= Phase::Chosen)
                && h.offer.is_some() == (phase >= Phase::Consented)
                && h.consent.is_some() == (phase >= Phase::Consented)
                // Signed by the hub first only under version 2.
                && (h.signed.is_none() || phase >= Phase::Signing)
                && h.funded.is_some() == (phase >= Phase::Funded)
                && (h.signed_at.is_none() || phase >= Phase::Funded),
            "holder sections mismatch"
        );
        let ctx = stored_context(h.base(), phase >= Phase::Funded, ctx);
        if let Some(t) = &h.terms {
            h.check_terms(t, &ctx)?;
            let c = h.commit.as_ref().unwrap();
            let n = t.base.parts().recipe.instances as usize;
            ensure!(
                c.holder == h.keys.public() && c.commitments.len() == n && h.hmsg.len() == n,
                "invalid stored commitments"
            );
            let dealing = h.garbler()?.dealing().clone();
            match compact {
                true => h.commit.as_mut().unwrap().dealing = dealing,
                false => ensure!(
                    h.commit.as_ref().unwrap().dealing == dealing,
                    "stored dealing of another garbler"
                ),
            }
        } else {
            ensure!(h.hmsg.is_empty(), "hashlocks before terms");
        }
        if let Some(k) = &h.kept {
            check_kept(k, h.base().unwrap())?;
        }
        if let Some(o) = &h.offer {
            let (babe, set) = h.graph(&o.funding)?;
            check_funds(
                h.base().unwrap(),
                &h.open,
                &o.funding,
                &o.prevouts,
                &contract_output(&babe)?,
            )?;
            check_sigs(
                &set,
                &graph::party_pub(&h.base().unwrap().parts().parties[1])?.payment,
                &o.sigs,
                HubProves::withheld,
            )?;
            ensure!(
                check_presigs(
                    &h.terms.as_ref().unwrap().hub.adaptor,
                    &HubProves::challenge_sighash(&set)?,
                    &points(&h.commit.as_ref().unwrap().dealing),
                    &o.presigs
                ),
                "invalid stored presignatures"
            );
            check_sigs(
                &set,
                &h.keys.party.public().payment,
                &h.consent.as_ref().unwrap().sigs,
                |_| false,
            )?;
        }
        if let Some(signed) = &h.signed {
            let o = h.offer.as_ref().unwrap();
            ensure!(
                signed.compute_txid() == o.funding.compute_txid(),
                "stored F changed"
            );
            let mine = at(&o.funding, h.deposit());
            ensure!(
                signed.input[mine].witness.is_empty()
                    && signed
                        .input
                        .iter()
                        .enumerate()
                        .all(|(i, input)| input.script_sig.is_empty()
                            && (i == mine || !input.witness.is_empty())),
                "stored F signatures missing"
            );
        }
        if let Some(funded) = &h.funded {
            let o = h.offer.as_ref().unwrap();
            let mine = at(funded, h.deposit());
            // Whole, or her deposit's signature alone, as she signed first.
            match wholly_signed(funded) {
                true => whole(&o.funding, funded)?,
                false => {
                    ensure!(h.signed_at.is_some(), "her F signed first, at no height");
                    let deposit = &h.consent.as_ref().unwrap().deposit;
                    let alone = with_deposit(&o.funding, deposit, mine, &o.prevouts)?;
                    ensure!(alone == *funded, "stored F signed otherwise");
                }
            }
            check_key_spend(funded, mine, &o.prevouts)?;
        }
        Ok(h)
    }
}

impl Hub {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = begin(MAGIC, 1, self.phase() as u8, format_of(self.open.as_ref()));
        w.bytes(&self.secret);
        w.quote(&self.quote);
        put(&mut w, self.id.as_ref(), |id| id.to_vec());
        put(&mut w, self.open.as_ref(), wire::Open::encode);
        put(&mut w, self.base.as_ref(), Base::to_bytes);
        put(&mut w, self.commit.as_ref(), wire::Commit::encode);
        put(&mut w, self.kept.as_ref(), |k| {
            wire::Choose { kept: k.clone() }.encode()
        });
        put(&mut w, self.draft.as_ref(), |out| {
            let mut w = Writer::default();
            w.txout(out);
            w.0
        });
        put(&mut w, self.opened.as_ref(), wire::Opened::encode);
        w.count(self.received.len());
        for (i, hash) in &self.received {
            w.u32(*i);
            w.bytes(hash);
        }
        put(&mut w, self.funds.as_ref(), |(funding, prevouts)| {
            let mut w = Writer::default();
            w.tx(funding);
            w.count(prevouts.len());
            for out in prevouts {
                w.txout(out);
            }
            w.0
        });
        put(&mut w, self.offer.as_ref(), wire::Offer::encode);
        put(&mut w, self.consent.as_ref(), wire::Consent::encode);
        put(&mut w, self.signed.as_ref(), serialize);
        put(&mut w, self.funded.as_ref(), serialize);
        finish(w)
    }
    pub fn load(bytes: &[u8], ctx: &Context) -> Result<Self> {
        let (mut r, phase, format) = read(bytes, 1)?;
        let phase = *HubPhase::ALL
            .get(phase as usize)
            .context("unknown hub phase")?;
        let secret = r.array()?;
        let quote = r.quote()?;
        let mut h = Self::with(&secret, quote, None);
        h.id = get(&mut r, |b| Ok(b.try_into()?))?;
        h.open = get(&mut r, wire::Open::decode)?;
        keyed(format, h.open.as_ref())?;
        h.base = get(&mut r, |b| Ok(Base::from_bytes(b)?))?;
        h.commit = get(&mut r, wire::Commit::decode)?;
        h.kept = get(&mut r, |b| Ok(wire::Choose::decode(b)?.kept))?;
        h.draft = get(&mut r, |b| {
            let mut r = Reader(b);
            let out = r.txout()?;
            r.end()?;
            Ok(out)
        })?;
        h.opened = get(&mut r, wire::Opened::decode)?;
        let n = r.count(36)?;
        for _ in 0..n {
            let i = r.u32()?;
            let hash = r.array()?;
            ensure!(
                h.received.insert(i, hash).is_none(),
                "duplicate stored instance"
            );
        }
        h.funds = get(&mut r, |b| {
            let mut r = Reader(b);
            let tx = r.tx()?;
            let n = r.count(4)?;
            let prevouts = (0..n).map(|_| r.txout()).collect::<Result<_>>()?;
            r.end()?;
            Ok((tx, prevouts))
        })?;
        h.offer = get(&mut r, wire::Offer::decode)?;
        h.consent = get(&mut r, wire::Consent::decode)?;
        h.signed = get(&mut r, tx)?;
        h.funded = get(&mut r, tx)?;
        r.end()?;
        ensure!(h.phase() == phase, "hub phase mismatch");
        ensure!(
            h.open.is_some() == h.id.is_some() && h.base.is_some() == h.id.is_some(),
            "hub terms mismatch"
        );
        ensure!(
            h.commit.is_some() == (phase >= HubPhase::Chosen)
                && h.kept.is_some() == (phase >= HubPhase::Chosen)
                && h.draft.is_some() == (phase >= HubPhase::Chosen)
                && h.offer.is_some() == (phase >= HubPhase::Offered)
                && h.consent.is_some() == (phase >= HubPhase::Consented)
                && h.signed.is_some() == (phase >= HubPhase::Signed)
                && h.funded.is_some() == (phase >= HubPhase::Funded),
            "hub sections mismatch"
        );
        if phase < HubPhase::Signed {
            h.quote.check(h.quote.chain.checkpoint.profile())?;
        }
        h.payout = h
            .base
            .as_ref()
            .map(|b| ScriptBuf::from_bytes(b.parts().parties[1].payout_script.clone()));
        if let Some(open) = &h.open {
            same_kind(open.mock, ctx)?;
            check_deposit_for(open, &h.quote.graph, &h.quote.fees, h.quote.rune)?;
            let ctx = stored_context(h.base(), phase >= HubPhase::Signed, ctx);
            let expected = offer(
                &h.quote,
                h.id.unwrap(),
                open,
                &ctx.trust,
                &h.quote.chain.checkpoint,
                h.party()?,
            )?;
            ensure!(
                h.base.as_ref().unwrap().to_bytes() == expected.to_bytes(),
                "stored terms changed"
            );
        }
        if let Some(c) = &h.commit {
            let b = h.base.as_ref().context("commit before terms")?;
            let recipe = &b.parts().recipe;
            ensure!(
                c.commitments.len() == recipe.instances as usize
                    && c.dealing
                        .commitments
                        .iter()
                        .flatten()
                        .all(|v| v.len() == (recipe.instances - recipe.kept) as usize + 1),
                "stored commitment shape"
            );
            check_kept(h.kept.as_ref().unwrap(), b)?;
        }
        for i in h.received.keys() {
            ensure!(
                h.kept.as_ref().is_some_and(|k| k.contains(i)),
                "stored instance not kept"
            );
        }
        if let Some(o) = &h.opened {
            let c = h.commit.as_ref().context("opened before commit")?;
            let k = h.kept.as_ref().unwrap();
            let n = h.base.as_ref().unwrap().parts().recipe.instances as u32;
            let expected: Vec<_> = (1..=n).filter(|i| !k.contains(i)).collect();
            ensure!(
                o.opened.iter().map(|o| o.i).collect::<Vec<_>>() == expected,
                "stored opened indices"
            );
            let shares = o
                .opened
                .iter()
                .map(|o| (o.i as u64, o.shares.clone()))
                .collect::<Vec<_>>();
            ensure!(
                c.dealing.verify(&shares, &mut OsRng),
                "stored shares not on dealing"
            );
        }
        if let Some((f, prevouts)) = &h.funds {
            check_funds(
                h.base.as_ref().context("funds before terms")?,
                h.open.as_ref().unwrap(),
                f,
                prevouts,
                &h.draft_output()?,
            )?;
        }
        if let Some(o) = &h.offer {
            ensure!(
                h.opened.is_some() && h.missing().is_empty(),
                "offer before instances checked"
            );
            let (f, prevouts) = h.funds.as_ref().context("offer before F")?;
            ensure!(
                o.funding == *f && o.prevouts == *prevouts,
                "stored offer changed F"
            );
            let (_, set) = h.graph(f)?;
            check_sigs(
                &set,
                &h.keys.party.public().payment,
                &o.sigs,
                HubProves::withheld,
            )?;
            ensure!(
                check_presigs(
                    &h.keys.public().adaptor,
                    &HubProves::challenge_sighash(&set)?,
                    &points(&h.commit.as_ref().unwrap().dealing),
                    &o.presigs
                ),
                "stored adaptor signatures invalid"
            );
            if let Some(c) = &h.consent {
                check_sigs(
                    &set,
                    &graph::party_pub(&h.base.as_ref().unwrap().parts().parties[0])?.payment,
                    &c.sigs,
                    |_| false,
                )?;
                if !c.deposit.is_empty() {
                    let mine = at(f, h.open.as_ref().unwrap().deposit);
                    with_deposit(f, &c.deposit, mine, prevouts)?;
                }
            }
        }
        if let Some(s) = &h.signed {
            let f = &h.offer.as_ref().unwrap().funding;
            ensure!(
                s.compute_txid() == f.compute_txid(),
                "stored signed F changed"
            );
            let mine = at(f, h.open.as_ref().unwrap().deposit);
            ensure!(
                s.input[mine].witness.is_empty()
                    && s.input
                        .iter()
                        .enumerate()
                        .all(|(i, v)| v.script_sig.is_empty()
                            && (i == mine || !v.witness.is_empty())),
                "stored hub signatures missing"
            );
        }
        if let Some(f) = &h.funded {
            let o = h.offer.as_ref().unwrap();
            whole(&o.funding, f)?;
            check_key_spend(f, at(f, h.open.as_ref().unwrap().deposit), &o.prevouts)?;
        }
        Ok(h)
    }
    /// Cheap, untrusted metadata for routing only. Never authorizes funding.
    /// What it does not tell is skipped, not decoded: her commitments
    /// alone are thousands of curve points, a second to decompress, and a
    /// hub peeks at each contract it lent to for each `/v1/info`.
    pub fn peek(bytes: &[u8]) -> Result<Peek> {
        let skip = |r: &mut Reader<'_>| get(r, |_| Ok(()));
        let (mut r, phase, format) = read(bytes, 1)?;
        let phase = *HubPhase::ALL
            .get(phase as usize)
            .context("unknown hub phase")?;
        r.take(32)?;
        r.quote()?;
        let id = get(&mut r, |b| Ok(b.try_into()?))?.context("no opening ID")?;
        let open = get(&mut r, wire::Open::decode)?.context("no Open")?;
        keyed(format, Some(&open))?;
        let base = get(&mut r, |b| Ok(Base::from_bytes(b)?))?.context("no Base")?;
        // Commit, Choose, the draft and Opened.
        for _ in 0..4 {
            skip(&mut r)?;
        }
        let n = r.count(36)?;
        r.take(n * 36)?;
        let funds = get(&mut r, |b| {
            let mut r = Reader(b);
            let tx = r.tx()?;
            let n = r.count(4)?;
            for _ in 0..n {
                r.txout()?;
            }
            r.end()?;
            Ok(tx)
        })?;
        // Offer and Consent.
        skip(&mut r)?;
        skip(&mut r)?;
        let signed = get(&mut r, tx)?;
        let funded = get(&mut r, tx)?;
        r.end()?;
        Ok(Peek {
            phase,
            id,
            base,
            funding: funded.or(signed).or(funds),
        })
    }
}

/// Snapshots written by FORMAT 5, of the unit opening's hub and holder
/// ([`super::tests`]), as that format wrote them: of notes in whole
/// satoshis, refused, as those of format 6 are, never misread.
#[cfg(test)]
mod whole_satoshis {
    use super::*;

    const HOLDERS: [&[u8]; 3] = [
        include_bytes!("../../tests/data/format5/holder-consented.bin"),
        include_bytes!("../../tests/data/format5/holder-signing.bin"),
        include_bytes!("../../tests/data/format5/holder-funded.bin"),
    ];
    const HUBS: [&[u8]; 3] = [
        include_bytes!("../../tests/data/format5/hub-consented.bin"),
        include_bytes!("../../tests/data/format5/hub-signed.bin"),
        include_bytes!("../../tests/data/format5/hub-funded.bin"),
    ];

    fn ctx() -> Context {
        Context {
            tip: 1,
            trust: Trust::mock(),
        }
    }

    /// `bytes` as written by `format`, its checksum made again.
    fn of_format(bytes: &[u8], format: u16) -> Vec<u8> {
        let mut body = bytes[..bytes.len() - 32].to_vec();
        body[4..6].copy_from_slice(&format.to_be_bytes());
        let digest = sha256::Hash::hash(&body).to_byte_array();
        body.extend_from_slice(&digest);
        body
    }

    fn refused<T>(loaded: Result<T>, format: u16) {
        let Err(why) = loaded else {
            panic!("format {format} read")
        };
        let why = format!("{why:#}");
        assert!(
            why.contains(&format!("format {format}, of notes in whole satoshis")),
            "{why}"
        );
    }

    #[test]
    fn openings_of_whole_satoshis_are_refused_by_either_side() {
        for format in [5, WHOLE_SATOSHIS] {
            for bytes in HOLDERS {
                let bytes = of_format(bytes, format);
                refused(Holder::load(&bytes, &[1; 32], &ctx()), format);
                refused(Holder::reserve(&bytes), format);
            }
            for bytes in HUBS {
                let bytes = of_format(bytes, format);
                refused(Hub::load(&bytes, &ctx()), format);
                refused(Hub::peek(&bytes), format);
            }
        }
        // As stored, of format 5.
        assert_eq!(HUBS[0][4..6], 5u16.to_be_bytes());
        refused(Hub::peek(HUBS[2]), 5);
    }
}

/// Snapshots of contracts opened under RISC Zero in millisatoshis (format
/// 7, the same header as format 5's): refused by name, on either side, so
/// that her app and the hub say why and leave them to the release before.
#[cfg(test)]
mod risc_zero {
    use super::*;

    const HOLDER_FUNDED: &[u8] = include_bytes!("../../tests/data/format5/holder-funded.bin");
    const HUB_FUNDED: &[u8] = include_bytes!("../../tests/data/format5/hub-funded.bin");

    fn ctx() -> Context {
        Context {
            tip: 1,
            trust: Trust::mock(),
        }
    }

    /// The same snapshot under another header format, its checksum redone.
    fn as_format(bytes: &[u8], format: u16) -> Vec<u8> {
        let mut body = bytes[..bytes.len() - 32].to_vec();
        body[4..6].copy_from_slice(&format.to_be_bytes());
        let digest = sha256::Hash::hash(&body).to_byte_array();
        body.extend(digest);
        body
    }

    #[test]
    fn a_contract_opened_under_risc_zero_is_refused_by_name() {
        let holder = as_format(HOLDER_FUNDED, RISC_ZERO);
        let hub = as_format(HUB_FUNDED, RISC_ZERO);
        for e in [
            Holder::load(&holder, &[1; 32], &ctx())
                .map(|_| ())
                .unwrap_err(),
            Holder::reserve(&holder).map(|_| ()).unwrap_err(),
            Hub::load(&hub, &ctx()).map(|_| ()).unwrap_err(),
            Hub::peek(&hub).map(|_| ()).unwrap_err(),
        ] {
            assert!(e.to_string().contains("opened under RISC Zero"), "{e}");
            assert!(e.to_string().contains("format 7"), "{e}");
        }
        let e = Hub::peek(&as_format(HUB_FUNDED, OWN_KEY + 1))
            .map(|_| ())
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "opening state format 12, of a later release: update"
        );
    }

    /// Formats 8 and 9, of notes in denominations, are refused by name on
    /// either side, as RISC Zero's 7 is.
    #[test]
    fn a_contract_of_notes_in_denominations_is_refused_by_name() {
        for format in [8, 9] {
            let holder = as_format(HOLDER_FUNDED, format);
            let hub = as_format(HUB_FUNDED, format);
            for e in [
                Holder::load(&holder, &[1; 32], &ctx())
                    .map(|_| ())
                    .unwrap_err(),
                Holder::reserve(&holder).map(|_| ()).unwrap_err(),
                Hub::load(&hub, &ctx()).map(|_| ()).unwrap_err(),
                Hub::peek(&hub).map(|_| ()).unwrap_err(),
            ] {
                assert_eq!(
                    e.to_string(),
                    format!("opening state format {format}, of notes in denominations: the release before value notes plays it until the contract closes")
                );
            }
        }
    }

    /// Told by its header alone, for a wallet to list it as such.
    #[test]
    fn a_risc_zero_snapshot_is_told_by_its_header() {
        assert!(super::risc_zero(&as_format(HOLDER_FUNDED, RISC_ZERO)[..6]));
        for format in [FORMAT, OWN_KEY, 4, 5, WHOLE_SATOSHIS] {
            assert!(!super::risc_zero(&as_format(HOLDER_FUNDED, format)));
        }
        assert!(!super::risc_zero(b"LCOS"));
        assert!(!super::risc_zero(b"LCOP\x00\x05"));
    }
}
