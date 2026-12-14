//! Bitcoin Runes terms and spec-exact Runestone codec/verifier (matching `ord` 0.29.2).
//!
//! Licash delegates chain-level Runes indexing to an external `ord` server and uses
//! this module in-process to:
//! - commit a contract's `RuneId` and `unit_subunits` into `Base` (`RuneTerms`),
//! - deterministically build `OP_RETURN OP_13` Runestones for funding, cooperative
//!   fold, and pre-signed binary forced-exit payouts, and
//! - decipher & simulate Runestones before signing so a cenotaph (permanent burn)
//!   or misrouted output can never be signed.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::str::FromStr;

use bitcoin::opcodes::all::{OP_PUSHNUM_13, OP_RETURN};
use bitcoin::script::{Builder, Instruction, PushBytesBuf};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut};
use serde::{Deserialize, Serialize};

use crate::Error;

/// Canonical Runes identifier (`BLOCK:TX`, e.g. `194:1` or `840000:3`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RuneId {
    pub block: u64,
    pub tx: u32,
}

impl RuneId {
    /// Construct a `RuneId` enforcing the Runes invariant (`block == 0 => tx == 0`).
    pub fn new(block: u64, tx: u32) -> Option<Self> {
        let id = Self { block, tx };
        if id.block == 0 && id.tx > 0 {
            return None;
        }
        Some(id)
    }

    /// Delta-encode `next` relative to `self`, matching `ordinals::RuneId::delta`.
    pub fn delta(self, next: Self) -> Option<(u128, u128)> {
        let block = next.block.checked_sub(self.block)?;
        let tx = if block == 0 {
            next.tx.checked_sub(self.tx)?
        } else {
            next.tx
        };
        Some((u128::from(block), u128::from(tx)))
    }

    /// Decode the next `RuneId` from `(block_delta, tx_delta)`, matching `ordinals::RuneId::next`.
    pub fn next(self, block: u128, tx: u128) -> Option<Self> {
        let block = self.block.checked_add(u64::try_from(block).ok()?)?;
        let tx = if block == self.block {
            self.tx.checked_add(u32::try_from(tx).ok()?)?
        } else {
            u32::try_from(tx).ok()?
        };
        Self::new(block, tx)
    }
}

impl fmt::Display for RuneId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.block, self.tx)
    }
}

impl FromStr for RuneId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (b, t) = s
            .split_once(':')
            .ok_or_else(|| Error::Protocol(format!("invalid rune id {s:?}: expected BLOCK:TX")))?;
        let block = b
            .parse::<u64>()
            .map_err(|_| Error::Protocol(format!("invalid rune block in {s:?}")))?;
        let tx = t
            .parse::<u32>()
            .map_err(|_| Error::Protocol(format!("invalid rune tx index in {s:?}")))?;
        Self::new(block, tx)
            .ok_or_else(|| Error::Protocol(format!("invalid rune id {s:?}")))
    }
}

/// Maximum divisibility allowed by the Bitcoin Runes protocol (`0..=38`).
pub const MAX_DIVISIBILITY: u8 = 38;

/// Maximum single script pushdata element size in Bitcoin Script (`520` bytes).
/// Matching `ordinals::Runestone::encipher`, payloads longer than 520 bytes are
/// split into 520-byte pushdata chunks (shorter payloads stay a single push).
pub const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;

/// Default currency symbol defined by the Runes protocol when an etching omits one.
pub const DEFAULT_RUNE_SYMBOL: &str = "¤";

/// Normalize any human or machine Rune identifier into the canonical form `ord` expects:
/// - Numeric `BLOCK:TX` (`block >= 1`, `tx: u32`) -> `"BLOCK:TX"`
/// - Spaced or unspaced name (`A-Z`, spacers `•`, `.`, or `·`, case-insensitive, 1..=28 letters)
///   -> uppercase with `•` spacers (e.g. `"dog.go.to.the.moon"` -> `"DOG•GO•TO•THE•MOON"`).
pub fn normalize_rune_query(query: &str) -> Result<String, Error> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(Error::Protocol("empty rune specification".into()));
    }
    if trimmed.contains(':') {
        let id: RuneId = trimmed.parse()?;
        if id.block == 0 {
            return Err(Error::Protocol(format!(
                "invalid rune id {trimmed:?}: block must be >= 1"
            )));
        }
        return Ok(id.to_string());
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut letters = 0usize;
    let mut prev_spacer = true; // disallow leading spacer
    for ch in trimmed.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' => {
                out.push(ch.to_ascii_uppercase());
                letters += 1;
                prev_spacer = false;
            }
            '•' | '.' | '·' => {
                if prev_spacer {
                    return Err(Error::Protocol(format!(
                        "invalid rune name {trimmed:?}: leading or consecutive spacer"
                    )));
                }
                out.push('•');
                prev_spacer = true;
            }
            _ => {
                return Err(Error::Protocol(format!(
                    "invalid character {ch:?} in rune specification {trimmed:?}"
                )));
            }
        }
    }
    if letters == 0 || letters > 28 {
        return Err(Error::Protocol(format!(
            "invalid rune name {trimmed:?}: expected 1..=28 letters, got {letters}"
        )));
    }
    if prev_spacer {
        return Err(Error::Protocol(format!(
            "invalid rune name {trimmed:?}: trailing spacer"
        )));
    }
    Ok(out)
}

/// Parse a `unit_subunits` specification (`>= 1`, `<= u128::MAX`):
/// - Plain or grouped decimal integer: `"1"`, `"100_000_000"`, `"1,000,000"`
/// - Power-of-10 shorthand: `"10^8"`, `"10^18"`, `"1e18"`, `"5e12"`
pub fn parse_unit_subunits(raw: &str) -> Result<u128, Error> {
    let s = raw.trim().replace(['_', ','], "");
    if s.is_empty() {
        return Err(Error::Protocol("empty rune unit_subunits".into()));
    }
    let val = if let Some((base_s, exp_s)) = s.split_once('^') {
        let base: u128 = base_s
            .parse()
            .map_err(|_| Error::Protocol(format!("invalid base in rune unit {raw:?}")))?;
        let exp: u32 = exp_s
            .parse()
            .map_err(|_| Error::Protocol(format!("invalid exponent in rune unit {raw:?}")))?;
        base.checked_pow(exp)
            .ok_or_else(|| Error::Protocol(format!("rune unit {raw:?} overflows u128")))?
    } else if let Some((mant_s, exp_s)) = s.split_once(['e', 'E']) {
        let mant: u128 = mant_s
            .parse()
            .map_err(|_| Error::Protocol(format!("invalid mantissa in rune unit {raw:?}")))?;
        let exp: u32 = exp_s
            .parse()
            .map_err(|_| Error::Protocol(format!("invalid exponent in rune unit {raw:?}")))?;
        let pow = 10u128
            .checked_pow(exp)
            .ok_or_else(|| Error::Protocol(format!("rune unit {raw:?} overflows u128")))?;
        mant.checked_mul(pow)
            .ok_or_else(|| Error::Protocol(format!("rune unit {raw:?} overflows u128")))?
    } else {
        s.parse::<u128>()
            .map_err(|_| Error::Protocol(format!("invalid rune unit {raw:?}")))?
    };
    if val == 0 {
        return Err(Error::Protocol("rune unit_subunits must be >= 1".into()));
    }
    Ok(val)
}

/// Format raw Runes subunits using exact integer arithmetic for any protocol
/// divisibility (`0..=38`) and optional Unicode symbol (defaulting to `¤`).
pub fn format_subunits(subunits: u128, divisibility: u8, symbol: Option<&str>) -> String {
    let sym = symbol.filter(|s| !s.is_empty()).unwrap_or(DEFAULT_RUNE_SYMBOL);
    let div = usize::from(divisibility.min(MAX_DIVISIBILITY));
    let digits = subunits.to_string();
    let (whole_raw, frac_raw) = if div == 0 {
        (digits.as_str(), "")
    } else if digits.len() <= div {
        ("0", "")
    } else {
        digits.split_at(digits.len() - div)
    };
    let frac_padded = if div == 0 {
        String::new()
    } else if digits.len() <= div {
        format!("{}{digits}", "0".repeat(div - digits.len()))
    } else {
        frac_raw.to_owned()
    };
    let frac_trimmed = frac_padded.trim_end_matches('0');
    let whole_grouped = group_thousands(whole_raw);
    if frac_trimmed.is_empty() {
        format!("{whole_grouped} {sym}")
    } else {
        format!("{whole_grouped}.{frac_trimmed} {sym}")
    }
}

fn group_thousands(digits: &str) -> String {
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    let rem = digits.len() % 3;
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (i >= rem && (i - rem) % 3 == 0) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Serialized size of [`RuneTerms`] in `Base` (`block: u64` + `tx: u32` + `unit_subunits: u128`).
pub const RUNE_TERMS_BYTES: usize = 8 + 4 + 16;

/// Contract-level Runes denomination committed into `Base`.
///
/// Off-chain value notes, claims (`b`, `b'`), and caps remain `u32` contract units;
/// each contract unit equals `unit_subunits` raw Runes subunits on Bitcoin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuneTerms {
    pub id: RuneId,
    /// Raw Runes subunits represented by 1 contract unit (`>= 1`).
    pub unit_subunits: u128,
}

impl RuneTerms {
    pub fn validate(&self) -> Result<(), Error> {
        if self.id.block == 0 || self.unit_subunits == 0 {
            return Err(Error::Protocol("invalid rune terms".into()));
        }
        Ok(())
    }

    /// Convert `units` contract units to raw Runes subunits.
    pub fn subunits(&self, units: u32) -> Result<u128, Error> {
        u128::from(units)
            .checked_mul(self.unit_subunits)
            .ok_or_else(|| Error::Protocol("rune subunit overflow".into()))
    }

    pub fn to_bytes(&self) -> [u8; RUNE_TERMS_BYTES] {
        let mut out = [0u8; RUNE_TERMS_BYTES];
        out[..8].copy_from_slice(&self.id.block.to_be_bytes());
        out[8..12].copy_from_slice(&self.id.tx.to_be_bytes());
        out[12..28].copy_from_slice(&self.unit_subunits.to_be_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8; RUNE_TERMS_BYTES]) -> Result<Self, Error> {
        let block = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
        let tx = u32::from_be_bytes(bytes[8..12].try_into().expect("4 bytes"));
        let unit_subunits = u128::from_be_bytes(bytes[12..28].try_into().expect("16 bytes"));
        let id = RuneId::new(block, tx)
            .ok_or_else(|| Error::Protocol("invalid rune id in Base".into()))?;
        let terms = Self { id, unit_subunits };
        terms.validate()?;
        Ok(terms)
    }
}

/// A single Runestone transfer edict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edict {
    pub id: RuneId,
    pub amount: u128,
    pub output: u32,
}

/// Cenotaph reason matching `ordinals::Flaw`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flaw {
    EdictOutput,
    EdictRuneId,
    InvalidScript,
    Opcode,
    TrailingIntegers,
    TruncatedField,
    UnrecognizedEvenTag,
    Varint,
}

impl fmt::Display for Flaw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Result of deciphering a transaction's Runestone output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Artifact {
    Runestone(Runestone),
    Cenotaph(Flaw),
}

/// Transfer-focused Runestone (edicts + optional pointer).
///
/// Licash contracts never etch or mint inside contract/fold/payout transactions,
/// only transfer existing Runes via edicts and a default `pointer`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Runestone {
    pub edicts: Vec<Edict>,
    pub pointer: Option<u32>,
}

const TAG_BODY: u128 = 0;
const TAG_POINTER: u128 = 22;

/// Encode a `u128` using Runes LEB128 varint encoding (`ordinals::varint::encode_to_vec`).
pub fn encode_varint(mut n: u128, out: &mut Vec<u8>) {
    while n >> 7 > 0 {
        out.push((n as u8) | 0b1000_0000);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Decode a Runes LEB128 varint (`ordinals::varint::decode`), rejecting truncation and overflow.
pub fn decode_varint(bytes: &[u8]) -> Result<(u128, usize), Flaw> {
    let mut n = 0u128;
    for (i, &byte) in bytes.iter().enumerate() {
        if i > 18 {
            return Err(Flaw::Varint);
        }
        let value = u128::from(byte & 0b0111_1111);
        if i == 18 && value & 0b0111_1100 != 0 {
            return Err(Flaw::Varint);
        }
        n |= value << (7 * i);
        if byte & 0b1000_0000 == 0 {
            return Ok((n, i + 1));
        }
    }
    Err(Flaw::Varint)
}

impl Runestone {
    /// Encode as an `OP_RETURN OP_13 <payload>` script matching `ord >= 0.21.3` (unchunked).
    pub fn encipher(&self) -> ScriptBuf {
        let mut payload = Vec::new();

        if let Some(pointer) = self.pointer {
            encode_varint(TAG_POINTER, &mut payload);
            encode_varint(u128::from(pointer), &mut payload);
        }

        if !self.edicts.is_empty() {
            encode_varint(TAG_BODY, &mut payload);
            let mut edicts = self.edicts.clone();
            edicts.sort_by_key(|e| e.id);
            let mut previous = RuneId::default();
            for edict in edicts {
                let (block, tx) = previous
                    .delta(edict.id)
                    .expect("sorted edicts have non-decreasing RuneIds");
                encode_varint(block, &mut payload);
                encode_varint(tx, &mut payload);
                encode_varint(edict.amount, &mut payload);
                encode_varint(u128::from(edict.output), &mut payload);
                previous = edict.id;
            }
        }

        let mut builder = Builder::new()
            .push_opcode(OP_RETURN)
            .push_opcode(OP_PUSHNUM_13);
        for chunk in payload.chunks(MAX_SCRIPT_ELEMENT_SIZE) {
            let push =
                PushBytesBuf::try_from(chunk.to_vec()).expect("520-byte chunk fits in PushBytesBuf");
            builder = builder.push_slice(push);
        }
        builder.into_script()
    }

    /// Build a zero-value `TxOut` carrying this Runestone.
    pub fn to_txout(&self) -> TxOut {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: self.encipher(),
        }
    }

    /// Returns true if `script` begins with `OP_RETURN OP_13` (a Runestone candidate).
    pub fn is_runestone_script(script: &ScriptBuf) -> bool {
        let mut ins = script.instructions();
        ins.next() == Some(Ok(Instruction::Op(OP_RETURN)))
            && ins.next() == Some(Ok(Instruction::Op(OP_PUSHNUM_13)))
    }

    /// Decipher the first `OP_RETURN OP_13` output in `tx`, matching `ord 0.29.2` rules
    /// for transfer Runestones (edicts + pointer; any unexpected even tag is a cenotaph).
    pub fn decipher(tx: &Transaction) -> Option<Artifact> {
        let mut payload = None;
        for output in &tx.output {
            let mut ins = output.script_pubkey.instructions();
            if ins.next() != Some(Ok(Instruction::Op(OP_RETURN))) {
                continue;
            }
            if ins.next() != Some(Ok(Instruction::Op(OP_PUSHNUM_13))) {
                continue;
            }
            let mut bytes = Vec::new();
            for item in ins {
                match item {
                    Ok(Instruction::PushBytes(push)) => bytes.extend_from_slice(push.as_bytes()),
                    Ok(Instruction::Op(_)) => return Some(Artifact::Cenotaph(Flaw::Opcode)),
                    Err(_) => return Some(Artifact::Cenotaph(Flaw::InvalidScript)),
                }
            }
            payload = Some(bytes);
            break;
        }
        let payload = payload?;

        let mut integers = Vec::new();
        let mut i = 0;
        while i < payload.len() {
            let Ok((val, len)) = decode_varint(&payload[i..]) else {
                return Some(Artifact::Cenotaph(Flaw::Varint));
            };
            integers.push(val);
            i += len;
        }

        let mut flaw: Option<Flaw> = None;
        let mut edicts = Vec::new();
        let mut fields: BTreeMap<u128, VecDeque<u128>> = BTreeMap::new();

        let mut idx = 0;
        while idx < integers.len() {
            let tag = integers[idx];
            if tag == TAG_BODY {
                let mut id = RuneId::default();
                for chunk in integers[idx + 1..].chunks(4) {
                    if chunk.len() != 4 {
                        flaw.get_or_insert(Flaw::TrailingIntegers);
                        break;
                    }
                    let Some(next) = id.next(chunk[0], chunk[1]) else {
                        flaw.get_or_insert(Flaw::EdictRuneId);
                        break;
                    };
                    let Ok(output) = u32::try_from(chunk[3]) else {
                        flaw.get_or_insert(Flaw::EdictOutput);
                        break;
                    };
                    if usize::try_from(output).map_or(true, |o| o > tx.output.len()) {
                        flaw.get_or_insert(Flaw::EdictOutput);
                        break;
                    }
                    id = next;
                    edicts.push(Edict {
                        id: next,
                        amount: chunk[2],
                        output,
                    });
                }
                break;
            }
            let Some(&value) = integers.get(idx + 1) else {
                flaw.get_or_insert(Flaw::TruncatedField);
                break;
            };
            fields.entry(tag).or_default().push_back(value);
            idx += 2;
        }

        let pointer = if let Some(q) = fields.get_mut(&TAG_POINTER) {
            if let Some(&raw) = q.front() {
                if let Ok(p) = u32::try_from(raw) {
                    if (p as usize) < tx.output.len() {
                        q.pop_front();
                        if q.is_empty() {
                            fields.remove(&TAG_POINTER);
                        }
                        Some(p)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if fields.keys().any(|tag| tag % 2 == 0) {
            flaw.get_or_insert(Flaw::UnrecognizedEvenTag);
        }

        if let Some(flaw) = flaw {
            return Some(Artifact::Cenotaph(flaw));
        }

        Some(Artifact::Runestone(Runestone { edicts, pointer }))
    }

    /// Simulate Runes allocation across `tx.output` given total input Rune balances.
    ///
    /// Returns `Err(flaw)` if `tx` produces a cenotaph (which burns 100% of input Runes).
    /// Otherwise returns a `Vec` parallel to `tx.output` containing the exact Rune balances
    /// allocated to each output (zero entries omitted; `OP_RETURN` outputs always empty).
    pub fn simulate(
        tx: &Transaction,
        input_balances: &BTreeMap<RuneId, u128>,
    ) -> Result<Vec<BTreeMap<RuneId, u128>>, Flaw> {
        let mut allocated: Vec<BTreeMap<RuneId, u128>> = vec![BTreeMap::new(); tx.output.len()];
        let mut unallocated: BTreeMap<RuneId, u128> = input_balances
            .iter()
            .filter(|(_, &v)| v > 0)
            .map(|(&k, &v)| (k, v))
            .collect();

        let default_output = |pointer: Option<u32>| -> Option<usize> {
            if let Some(p) = pointer {
                return Some(p as usize);
            }
            tx.output
                .iter()
                .position(|o| !o.script_pubkey.is_op_return())
        };

        let pointer = match Self::decipher(tx) {
            Some(Artifact::Cenotaph(flaw)) => return Err(flaw),
            None => None,
            Some(Artifact::Runestone(rs)) => {
                for edict in rs.edicts {
                    let Some(balance) = unallocated.get_mut(&edict.id) else {
                        continue;
                    };
                    if *balance == 0 {
                        continue;
                    }
                    let out_idx = edict.output as usize;
                    if out_idx == tx.output.len() {
                        // Broadcast / divide across all non-OP_RETURN outputs
                        let targets: Vec<usize> = tx
                            .output
                            .iter()
                            .enumerate()
                            .filter(|(_, o)| !o.script_pubkey.is_op_return())
                            .map(|(i, _)| i)
                            .collect();
                        if targets.is_empty() {
                            continue;
                        }
                        if edict.amount == 0 {
                            let count = targets.len() as u128;
                            let base = *balance / count;
                            let rem = (*balance % count) as usize;
                            *balance = 0;
                            for (pos, vout) in targets.into_iter().enumerate() {
                                let share = base + u128::from(pos < rem);
                                if share > 0 {
                                    *allocated[vout].entry(edict.id).or_default() += share;
                                }
                            }
                        } else {
                            for vout in targets {
                                let take = (*balance).min(edict.amount);
                                if take == 0 {
                                    break;
                                }
                                *balance -= take;
                                *allocated[vout].entry(edict.id).or_default() += take;
                            }
                        }
                    } else if out_idx < tx.output.len() {
                        let take = if edict.amount == 0 {
                            *balance
                        } else {
                            (*balance).min(edict.amount)
                        };
                        *balance -= take;
                        if take > 0 && !tx.output[out_idx].script_pubkey.is_op_return() {
                            *allocated[out_idx].entry(edict.id).or_default() += take;
                        }
                    }
                }
                rs.pointer
            }
        };

        if let Some(target) = default_output(pointer) {
            if target < tx.output.len() && !tx.output[target].script_pubkey.is_op_return() {
                for (id, amount) in unallocated {
                    if amount > 0 {
                        *allocated[target].entry(id).or_default() += amount;
                    }
                }
            }
        }

        Ok(allocated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::transaction::Version;

    fn dummy_tx(outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![],
            output: outputs,
        }
    }

    fn p2tr_out(sats: u64) -> TxOut {
        let mut s = vec![0x51, 0x20];
        s.extend([0x11u8; 32]);
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::from_bytes(s),
        }
    }

    #[test]
    fn varint_roundtrip_and_limits() {
        for v in [
            0u128,
            1,
            127,
            128,
            16_383,
            16_384,
            194,
            840_000,
            100_000_000_000_000_000,
            u128::MAX,
        ] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (dec, len) = decode_varint(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(len, buf.len());
        }
        // Overflow 19th byte (> 3) must fail as Flaw::Varint
        let mut bad = vec![0x80u8; 18];
        bad.push(0x04);
        assert_eq!(decode_varint(&bad), Err(Flaw::Varint));
        // Truncated varint must fail
        assert_eq!(decode_varint(&[0x80]), Err(Flaw::Varint));
    }

    #[test]
    fn binary_payout_runestone_roundtrips_and_allocates_exact_powers_of_two() {
        // 16-bit UNCOMMON•GOODS (194:1, unit=1) forced-exit payout:
        // vout 0..15 = 330-sat bit outputs, vout 16 = hub remainder, vout 17 = Runestone
        let id = RuneId::new(194, 1).unwrap();
        let mut outputs: Vec<TxOut> = (0..16).map(|_| p2tr_out(330)).collect();
        outputs.push(p2tr_out(30_000)); // hub remainder (vout 16)
        let edicts: Vec<Edict> = (0..16u32)
            .map(|i| Edict {
                id,
                amount: 1u128 << i,
                output: i,
            })
            .collect();
        let rs = Runestone {
            edicts: edicts.clone(),
            pointer: Some(16),
        };
        let rs_out = rs.to_txout();
        // Compact enough for clean relay
        assert!(rs_out.script_pubkey.len() <= 90, "len={}", rs_out.script_pubkey.len());
        outputs.push(rs_out);

        let tx = dummy_tx(outputs);
        assert_eq!(Runestone::decipher(&tx), Some(Artifact::Runestone(rs)));

        // Input holds 65_535 (exact cap) + 500 extra -> 500 routes to pointer (vout 16)
        let inputs = BTreeMap::from([(id, 66_035u128)]);
        let alloc = Runestone::simulate(&tx, &inputs).unwrap();
        for i in 0..16usize {
            assert_eq!(alloc[i].get(&id).copied(), Some(1u128 << i));
        }
        assert_eq!(alloc[16].get(&id).copied(), Some(500));
        assert!(alloc[17].is_empty());
    }

    #[test]
    fn intermediate_hop_without_runestone_routes_all_to_vout_0() {
        let id = RuneId::new(194, 2).unwrap();
        let tx = dummy_tx(vec![p2tr_out(90_000), p2tr_out(330), p2tr_out(330)]);
        assert_eq!(Runestone::decipher(&tx), None);
        let inputs = BTreeMap::from([(id, 200_000_0000_0000u128)]);
        let alloc = Runestone::simulate(&tx, &inputs).unwrap();
        assert_eq!(alloc[0].get(&id).copied(), Some(200_000_0000_0000));
        assert!(alloc[1].is_empty());
        assert!(alloc[2].is_empty());
    }

    #[test]
    fn out_of_range_pointer_or_edict_is_cenotaph() {
        let id = RuneId::new(194, 1).unwrap();
        let bad_ptr = Runestone {
            edicts: vec![Edict {
                id,
                amount: 1,
                output: 0,
            }],
            pointer: Some(9),
        };
        let tx = dummy_tx(vec![p2tr_out(330), bad_ptr.to_txout()]);
        assert_eq!(
            Runestone::decipher(&tx),
            Some(Artifact::Cenotaph(Flaw::UnrecognizedEvenTag))
        );
        let bad_out = Runestone {
            edicts: vec![Edict {
                id,
                amount: 1,
                output: 9,
            }],
            pointer: None,
        };
        let tx2 = dummy_tx(vec![p2tr_out(330), bad_out.to_txout()]);
        assert_eq!(
            Runestone::decipher(&tx2),
            Some(Artifact::Cenotaph(Flaw::EdictOutput))
        );
    }
    #[test]
    fn rune_terms_and_id_extreme_boundaries() {
        // block == 0 with tx > 0 is forbidden by Runes spec
        assert_eq!(RuneId::new(0, 1), None);
        assert_eq!(RuneId::new(0, 0), Some(RuneId { block: 0, tx: 0 }));

        // Max u64 block + u32 tx roundtrip through LEB128 varints and Base bytes
        let max_id = RuneId::new(u64::MAX, u32::MAX).unwrap();
        let terms = RuneTerms {
            id: max_id,
            unit_subunits: u128::MAX,
        };
        assert_eq!(RuneTerms::from_bytes(&terms.to_bytes()).unwrap(), terms);
        assert_eq!(terms.subunits(1).unwrap(), u128::MAX);
        assert!(terms.subunits(2).is_err(), "u128::MAX * 2 must overflow cleanly");

        // Zero block or zero unit_subunits rejected
        assert!(RuneTerms { id: RuneId { block: 0, tx: 0 }, unit_subunits: 1 }.validate().is_err());
        assert!(RuneTerms { id: RuneId::new(194, 2).unwrap(), unit_subunits: 0 }.validate().is_err());
    }

    #[test]
    fn cenotaph_and_op_return_burn_attacks() {
        let id_a = RuneId::new(194, 2).unwrap();
        let id_b = RuneId::new(840_000, 3).unwrap();

        // 1. Unrecognized even tag (tag 24) -> Cenotaph
        let mut p1 = Vec::new();
        encode_varint(24, &mut p1);
        encode_varint(1, &mut p1);
        let s1 = Builder::new()
            .push_opcode(OP_RETURN)
            .push_opcode(OP_PUSHNUM_13)
            .push_slice(PushBytesBuf::try_from(p1).unwrap())
            .into_script();
        let tx1 = dummy_tx(vec![p2tr_out(330), TxOut { value: Amount::ZERO, script_pubkey: s1 }]);
        assert_eq!(Runestone::decipher(&tx1), Some(Artifact::Cenotaph(Flaw::UnrecognizedEvenTag)));
        assert_eq!(Runestone::simulate(&tx1, &BTreeMap::from([(id_a, 500)])), Err(Flaw::UnrecognizedEvenTag));

        // 2. Truncated varint (trailing continuation bit 0x80) -> Cenotaph(Flaw::Varint)
        let s2 = Builder::new()
            .push_opcode(OP_RETURN)
            .push_opcode(OP_PUSHNUM_13)
            .push_slice(PushBytesBuf::try_from(vec![0x80u8]).unwrap())
            .into_script();
        let tx2 = dummy_tx(vec![p2tr_out(330), TxOut { value: Amount::ZERO, script_pubkey: s2 }]);
        assert_eq!(Runestone::decipher(&tx2), Some(Artifact::Cenotaph(Flaw::Varint)));

        // 3. Trailing edict integers (not a multiple of 4 after TAG_BODY) -> Cenotaph(Flaw::TrailingIntegers)
        let mut p3 = Vec::new();
        for v in [0u128, 194, 2, 100] {
            encode_varint(v, &mut p3);
        }
        let s3 = Builder::new()
            .push_opcode(OP_RETURN)
            .push_opcode(OP_PUSHNUM_13)
            .push_slice(PushBytesBuf::try_from(p3).unwrap())
            .into_script();
        let tx3 = dummy_tx(vec![p2tr_out(330), TxOut { value: Amount::ZERO, script_pubkey: s3 }]);
        assert_eq!(Runestone::decipher(&tx3), Some(Artifact::Cenotaph(Flaw::TrailingIntegers)));

        // 4. Silent burn via pointer pointing at the OP_RETURN output itself (vout 1):
        // valid Runestone, but simulate() accurately shows total output runes == 0 < input!
        let burn_rs = Runestone { edicts: vec![], pointer: Some(1) };
        let tx4 = dummy_tx(vec![p2tr_out(330), burn_rs.to_txout()]);
        let alloc4 = Runestone::simulate(&tx4, &BTreeMap::from([(id_a, 1_000)])).unwrap();
        assert!(alloc4[0].is_empty() && alloc4[1].is_empty(), "pointer to OP_RETURN must model burn");

        // 5. Broadcast edict (output == tx.output.len(), amount == 0) divides evenly across non-OP_RETURN
        // outputs with remainder to earliest outputs, while foreign Rune routes cleanly to pointer.
        let bc_rs = Runestone {
            edicts: vec![Edict { id: id_a, amount: 0, output: 3 }],
            pointer: Some(1),
        };
        let tx5 = dummy_tx(vec![p2tr_out(330), p2tr_out(330), bc_rs.to_txout()]);
        let alloc5 = Runestone::simulate(&tx5, &BTreeMap::from([(id_a, 5), (id_b, 99)])).unwrap();
        assert_eq!(alloc5[0].get(&id_a), Some(&3));
        assert_eq!(alloc5[1].get(&id_a), Some(&2));
        assert_eq!(alloc5[1].get(&id_b), Some(&99));
        assert!(alloc5[2].is_empty());
    }

    #[test]
    fn runestone_scaling_stays_compact_through_24_bits() {
        let id = RuneId::new(840_000, 3).unwrap();
        let unit = 100_000u128;
        for bits in [17u32, 20, 24] {
            let cap_units: u128 = (1u128 << bits) - 1;
            let mut outputs: Vec<TxOut> = (0..bits).map(|_| p2tr_out(330)).collect();
            outputs.push(p2tr_out(25_000)); // hub BTC remainder at vout = bits
            let edicts: Vec<Edict> = (0..bits)
                .map(|i| Edict { id, amount: (1u128 << i) * unit, output: i })
                .collect();
            let rs = Runestone { edicts, pointer: Some(bits) };
            let rs_out = rs.to_txout();
            // Delta-encoded (0, 0) RuneIds keep even a 24-bit mainnet payout Runestone compact!
            assert!(
                rs_out.script_pubkey.len() <= 240,
                "{bits}-bit runestone too large: {} bytes",
                rs_out.script_pubkey.len()
            );
            outputs.push(rs_out);
            let tx = dummy_tx(outputs);
            assert_eq!(Runestone::decipher(&tx), Some(Artifact::Runestone(rs)));
            let total_in = cap_units * unit;
            let alloc = Runestone::simulate(&tx, &BTreeMap::from([(id, total_in)])).unwrap();
            let total_out: u128 = alloc.iter().filter_map(|m| m.get(&id).copied()).sum();
            assert_eq!(total_out, total_in, "{bits}-bit payout burned runes");
            assert!(alloc[bits as usize].is_empty(), "exact cap leaves 0 remainder on hub BTC out");
        }
    }

    #[test]
    fn high_divisibility_38_chunked_runestone_roundtrips_with_zero_burn() {
        // Extreme Runes spec: divisibility = 38, unit_subunits = 10^30, 27-bit mainnet payout.
        // Payload exceeds 520 bytes and must chunk at MAX_SCRIPT_ELEMENT_SIZE cleanly matching ord.
        let id = RuneId::new(1_050_000, 4_095).unwrap();
        let unit = parse_unit_subunits("1e30").unwrap();
        assert_eq!(unit, 10u128.pow(30));
        let bits = 27u32;
        let cap_units: u128 = (1u128 << bits) - 1;
        let mut outputs: Vec<TxOut> = (0..bits).map(|_| p2tr_out(330)).collect();
        outputs.push(p2tr_out(25_000));
        let edicts: Vec<Edict> = (0..bits)
            .map(|i| Edict {
                id,
                amount: (1u128 << i).checked_mul(unit).unwrap(),
                output: i,
            })
            .collect();
        let rs = Runestone { edicts, pointer: Some(bits) };
        let rs_out = rs.to_txout();
        assert!(
            rs_out.script_pubkey.len() > MAX_SCRIPT_ELEMENT_SIZE,
            "expected >520-byte chunked script, got {} bytes",
            rs_out.script_pubkey.len()
        );
        // Verify every push element in the script is <= 520 bytes.
        for ins in rs_out.script_pubkey.instructions() {
            if let Ok(Instruction::PushBytes(pb)) = ins {
                assert!(pb.len() <= MAX_SCRIPT_ELEMENT_SIZE);
            }
        }
        outputs.push(rs_out);
        let tx = dummy_tx(outputs);
        assert_eq!(Runestone::decipher(&tx), Some(Artifact::Runestone(rs)));
        let total_in = cap_units.checked_mul(unit).unwrap();
        let alloc = Runestone::simulate(&tx, &BTreeMap::from([(id, total_in)])).unwrap();
        let total_out: u128 = alloc.iter().filter_map(|m| m.get(&id).copied()).sum();
        assert_eq!(total_out, total_in);
    }

    #[test]
    fn normalize_parse_and_format_any_rune_spec() {
        assert_eq!(normalize_rune_query("840000:3").unwrap(), "840000:3");
        assert_eq!(normalize_rune_query("  1:0 ").unwrap(), "1:0");
        assert_eq!(normalize_rune_query("dog.go.to.the.moon").unwrap(), "DOG•GO•TO•THE•MOON");
        assert_eq!(normalize_rune_query("UNCOMMON·GOODS").unwrap(), "UNCOMMON•GOODS");
        assert_eq!(normalize_rune_query("satoshi").unwrap(), "SATOSHI");
        assert!(normalize_rune_query("0:1").is_err());
        assert!(normalize_rune_query("•LEADING").is_err());
        assert!(normalize_rune_query("TRAILING•").is_err());
        assert!(normalize_rune_query("DOUBLE••SPACER").is_err());
        assert!(normalize_rune_query(&"A".repeat(29)).is_err());

        assert_eq!(parse_unit_subunits("1").unwrap(), 1);
        assert_eq!(parse_unit_subunits("100_000_000").unwrap(), 100_000_000);
        assert_eq!(parse_unit_subunits("10^18").unwrap(), 10u128.pow(18));
        assert_eq!(parse_unit_subunits("5e30").unwrap(), 5 * 10u128.pow(30));
        assert!(parse_unit_subunits("0").is_err());
        assert!(parse_unit_subunits("1e39").is_err());

        assert_eq!(format_subunits(42_001, 0, Some("⧉")), "42,001 ⧉");
        assert_eq!(format_subunits(42_001, 2, None), "420.01 ¤");
        assert_eq!(format_subunits(1, 8, Some("₿")), "0.00000001 ₿");
        assert_eq!(format_subunits(10u128.pow(38), 38, Some("🐕")), "1 🐕");
        assert_eq!(format_subunits(1, 38, None), format!("0.{}1 ¤", "0".repeat(37)));
        assert_eq!(
            format_subunits(u128::MAX, 38, Some("¤")),
            "3.40282366920938463463374607431768211455 ¤"
        );
    }
}
