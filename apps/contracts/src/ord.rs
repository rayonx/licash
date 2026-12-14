//! Minimal async HTTP client for an external `ord` indexer (`--index-runes`).
//!
//! Architecture boundary: `ord` owns all chain-level Runes UTXO indexing,
//! rune-name resolution, and inscription safety checks; Licash owns the
//! deterministic Runestone encoding/simulation (`licash::rune`) and Taproot
//! contract graph (`licash-contract`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context as _, Result};
use bitcoin::{OutPoint, Transaction, TxOut};
use licash::rune::{RuneId, RuneTerms, Runestone};
use serde::de::{self, Deserializer};
use serde::Deserialize;
use tokio::sync::RwLock;

/// An unspent coin reported by Bitcoin Core's `listunspent`, before `ord`
/// classifies it as Runic, Inscription-bearing, or BTC-only.
#[derive(Clone, Debug)]
pub struct UnspentCoin {
    pub outpoint: OutPoint,
    pub txout: TxOut,
    pub confirmations: u32,
}

/// Summary of `ord`'s `/status` JSON response.
#[derive(Clone, Debug, Deserialize)]
pub struct OrdStatus {
    pub chain: String,
    pub height: Option<u64>,
    #[serde(default)]
    pub rune_index: bool,
    #[serde(default)]
    pub inscription_index: bool,
}

/// Resolved metadata for a single Rune from `GET /rune/<id_or_name>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuneInfo {
    pub id: RuneId,
    pub spaced_rune: String,
    pub divisibility: u8,
    pub symbol: Option<String>,
}

impl RuneInfo {
    /// Convert into the public [`licash_api::RuneAsset`] advertised by a hub.
    pub fn to_asset(&self, unit_subunits: u128) -> licash_api::RuneAsset {
        licash_api::RuneAsset {
            id: self.id.to_string(),
            spaced_rune: self.spaced_rune.clone(),
            divisibility: self.divisibility,
            symbol: self.symbol.clone(),
            unit_subunits: unit_subunits.to_string(),
        }
    }
}

/// Parsed UTXO state from `GET /output/<txid>:<vout>`.
#[derive(Clone, Debug)]
pub struct OutputInfo {
    pub outpoint: OutPoint,
    pub value: u64,
    pub spent: bool,
    pub indexed: bool,
    pub confirmations: u32,
    pub inscriptions: Vec<String>,
    /// Map from `spaced_rune` name (as returned by `ord 0.29.x`) to raw subunit amount.
    pub runes: BTreeMap<String, u128>,
}

impl OutputInfo {
    /// True only when `ord` has indexed this output and it carries neither
    /// Runes nor Inscriptions (safe to spend as a pure BTC fee/deposit coin).
    pub fn is_btc_only(&self) -> bool {
        self.indexed && self.runes.is_empty() && self.inscriptions.is_empty()
    }
}

/// Exact `u128` deserializer accepting both raw unquoted JSON integers up to
/// `u128::MAX` (as emitted by `ord` for high-divisibility/large-supply Runes)
/// and quoted decimal strings without falling back to lossy `f64`.
fn de_u128<'de, D>(deserializer: D) -> std::result::Result<u128, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Box::<serde_json::value::RawValue>::deserialize(deserializer)?;
    let s = raw.get().trim();
    let digits = if s.starts_with('"') && s.ends_with('"') && s.len() >= 2 {
        &s[1..s.len() - 1]
    } else {
        s
    };
    digits
        .parse::<u128>()
        .map_err(|e| de::Error::custom(format!("invalid u128 amount {s}: {e}")))
}

#[derive(Deserialize)]
struct RawRuneResponse {
    id: String,
    entry: RawRuneEntry,
}

#[derive(Deserialize)]
struct RawRuneEntry {
    spaced_rune: String,
    #[serde(default)]
    divisibility: u8,
    #[serde(default)]
    symbol: Option<String>,
}

#[derive(Deserialize)]
struct RawPile {
    #[serde(deserialize_with = "de_u128")]
    amount: u128,
}

#[derive(Deserialize)]
struct RawOutputResponse {
    #[serde(default)]
    value: u64,
    #[serde(default)]
    spent: bool,
    #[serde(default)]
    indexed: bool,
    #[serde(default)]
    confirmations: u32,
    #[serde(default)]
    inscriptions: Option<Vec<String>>,
    #[serde(default)]
    runes: Option<BTreeMap<String, RawPile>>,
}

/// Async client talking to an `ord server` JSON API (`Accept: application/json`).
#[derive(Clone, Debug)]
pub struct OrdClient {
    base_url: String,
    http: reqwest::Client,
    id_to_name: Arc<RwLock<HashMap<RuneId, String>>>,
    name_to_id: Arc<RwLock<HashMap<String, RuneId>>>,
}

impl OrdClient {
    pub fn new(base_url: impl Into<String>) -> Result<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        ensure!(!base_url.is_empty(), "empty ord URL");
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("building ord HTTP client")?;
        Ok(Self {
            base_url,
            http,
            id_to_name: Arc::new(RwLock::new(HashMap::new())),
            name_to_id: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn url(&self) -> &str {
        &self.base_url
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, path: &str) -> Result<T> {
        let url = format!("{}{path}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            bail!("ord {url} returned {status}: {body}");
        }
        resp.json::<T>()
            .await
            .with_context(|| format!("decoding JSON from {url}"))
    }

    /// Fetch `GET /status` and verify `--index-runes` is enabled.
    pub async fn status(&self) -> Result<OrdStatus> {
        let status: OrdStatus = self.get_json("/status").await?;
        ensure!(
            status.rune_index,
            "ord server at {} does not have --index-runes enabled",
            self.base_url
        );
        Ok(status)
    }

    /// Resolve a Rune by ID (`"194:2"`, `"840000:3"`), spaced name (`"DOG•GO•TO•THE•MOON"`),
    /// dotted/lowercase name (`"dog.go.to.the.moon"`), or unspaced name (`"doggotothemoon"`).
    pub async fn rune(&self, query: &str) -> Result<RuneInfo> {
        let normalized = licash::rune::normalize_rune_query(query)?;
        let encoded = pct_encode_segment(&normalized);
        let raw: RawRuneResponse = self.get_json(&format!("/rune/{encoded}")).await?;
        let id: RuneId = raw
            .id
            .parse()
            .with_context(|| format!("invalid RuneId '{}' from ord", raw.id))?;
        ensure!(
            raw.entry.divisibility <= licash::rune::MAX_DIVISIBILITY,
            "rune {} has invalid divisibility {} (max {})",
            raw.entry.spaced_rune,
            raw.entry.divisibility,
            licash::rune::MAX_DIVISIBILITY
        );
        let info = RuneInfo {
            id,
            spaced_rune: raw.entry.spaced_rune,
            divisibility: raw.entry.divisibility,
            symbol: raw.entry.symbol,
        };
        self.id_to_name
            .write()
            .await
            .insert(info.id, info.spaced_rune.clone());
        self.name_to_id
            .write()
            .await
            .insert(info.spaced_rune.clone(), info.id);
        Ok(info)
    }

    /// Resolve a `spaced_rune` name (as found in `GET /output/...`) to its `RuneId`.
    pub async fn rune_id_of(&self, spaced_rune: &str) -> Result<RuneId> {
        if let Some(&id) = self.name_to_id.read().await.get(spaced_rune) {
            return Ok(id);
        }
        Ok(self.rune(spaced_rune).await?.id)
    }

    /// Fetch UTXO metadata from `GET /output/<txid>:<vout>`.
    pub async fn output(&self, op: OutPoint) -> Result<OutputInfo> {
        let raw: RawOutputResponse = self
            .get_json(&format!("/output/{}:{}", op.txid, op.vout))
            .await?;
        let runes = raw
            .runes
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, v.amount))
            .collect();
        Ok(OutputInfo {
            outpoint: op,
            value: raw.value,
            spent: raw.spent,
            indexed: raw.indexed,
            confirmations: raw.confirmations,
            inscriptions: raw.inscriptions.unwrap_or_default(),
            runes,
        })
    }

    /// Fetch the confirmed Runes balances (keyed by `RuneId`) on `op`.
    pub async fn output_runes(&self, op: OutPoint) -> Result<BTreeMap<RuneId, u128>> {
        let info = self.output(op).await?;
        ensure!(info.indexed, "output {} is not yet indexed by ord", op);
        let mut out = BTreeMap::new();
        for (name, amount) in info.runes {
            let id = self.rune_id_of(&name).await?;
            *out.entry(id).or_insert(0) += amount;
        }
        Ok(out)
    }

    /// Verify that `op` is indexed and carries zero Runes and zero Inscriptions.
    pub async fn is_btc_only(&self, op: OutPoint) -> Result<bool> {
        Ok(self.output(op).await?.is_btc_only())
    }

    /// Partition Bitcoin Core unspent coins into:
    /// 1. Confirmed Runic UTXOs containing `target` (sorted largest balance first;
    ///    skipping any UTXO with inscriptions or not yet indexed), and
    /// 2. Confirmed pure BTC-only UTXOs (no runes, no inscriptions, indexed;
    ///    sorted largest BTC value first).
    pub async fn partition_unspent(
        &self,
        coins: &[UnspentCoin],
        target: RuneId,
    ) -> Result<(Vec<(UnspentCoin, u128)>, Vec<UnspentCoin>)> {
        // Pre-warm cache for `target` so we know its spaced_rune name.
        let target_name = if let Some(n) = self.id_to_name.read().await.get(&target).cloned() {
            n
        } else {
            self.rune(&target.to_string()).await?.spaced_rune
        };
        let mut runic = Vec::new();
        let mut btc_only = Vec::new();
        for coin in coins {
            let info = match self.output(coin.outpoint).await {
                Ok(info) => info,
                Err(e) => {
                    tracing::debug!(outpoint = %coin.outpoint, "skipping UTXO not known to ord: {e:#}");
                    continue;
                }
            };
            if !info.indexed || info.spent || !info.inscriptions.is_empty() {
                continue;
            }
            if info.runes.is_empty() {
                btc_only.push(coin.clone());
            } else if let Some(&bal) = info.runes.get(&target_name) {
                if bal > 0 {
                    runic.push((coin.clone(), bal));
                }
            }
        }
        runic.sort_by(|a, b| b.1.cmp(&a.1));
        btc_only.sort_by(|a, b| b.txout.value.cmp(&a.txout.value));
        Ok((runic, btc_only))
    }

    /// Independently verify a Runes funding transaction `F` against `ord`:
    /// - Every input UTXO must be indexed and unspent in `ord`.
    /// - Sum all input Rune balances and run `Runestone::simulate(funding, &inputs)`.
    /// - Reject any cenotaph or Rune burn (output totals must equal input totals for every Rune).
    /// - Confirm `F:0` (contract output) receives exactly `cap_units * rt.unit_subunits` of `rt.id`
    ///   and carries no stray Runes of other IDs.
    pub async fn verify_funding(
        &self,
        funding: &Transaction,
        rt: RuneTerms,
        cap_units: u32,
    ) -> Result<u128> {
        let cap_subunits = rt.subunits(cap_units)?;
        let mut input_runes: BTreeMap<RuneId, u128> = BTreeMap::new();
        for inp in &funding.input {
            let info = self.output(inp.previous_output).await?;
            ensure!(
                info.indexed,
                "funding input {} is not indexed by ord",
                inp.previous_output
            );
            ensure!(
                !info.spent,
                "funding input {} is already spent according to ord",
                inp.previous_output
            );
            ensure!(
                info.inscriptions.is_empty(),
                "funding input {} carries inscription(s) {:?}; refusing to risk burning/transferring them",
                inp.previous_output,
                info.inscriptions
            );
            for (name, amt) in info.runes {
                let id = self.rune_id_of(&name).await?;
                let entry = input_runes.entry(id).or_insert(0);
                *entry = entry.checked_add(amt).context("input rune sum overflow")?;
            }
        }
        let alloc = Runestone::simulate(funding, &input_runes)
            .map_err(|flaw| anyhow::anyhow!("funding tx is a Runes cenotaph: {flaw:?}"))?;

        // Check zero burn across every Rune present in inputs.
        let mut out_totals: BTreeMap<RuneId, u128> = BTreeMap::new();
        for out_map in &alloc {
            for (&id, &amt) in out_map {
                *out_totals.entry(id).or_insert(0) += amt;
            }
        }
        ensure!(
            out_totals == input_runes,
            "funding tx burns or alters runes: inputs={input_runes:?}, outputs={out_totals:?}"
        );

        let vout0 = alloc.first().context("funding tx has no outputs")?;
        let got = vout0.get(&rt.id).copied().unwrap_or(0);
        ensure!(
            got == cap_subunits,
            "F:0 receives {got} subunits of {}, expected {cap_subunits}",
            rt.id
        );
        ensure!(
            vout0.len() == 1,
            "F:0 must carry only contract rune {}, got {vout0:?}",
            rt.id
        );
        Ok(got)
    }
}

fn pct_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b':' => {
                out.push(*b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ord_029_output_and_rune_json() {
        let raw_output = r#"{
            "address": "bcrt1p9p2rykquf2y87ym28g2xkq37486s9q2d4acumunzsywjq45mupxsfnqhr0",
            "confirmations": 1,
            "indexed": true,
            "inscriptions": [],
            "outpoint": "5062e4f1be22f396e89089e2b0277b187c4c5297aa84722c8a364230a74e43a0:1",
            "runes": {
                "COMMON\u2022GOODS\u2022MOCK": {
                    "amount": 18765432109877,
                    "divisibility": 8,
                    "symbol": "\u2ffb"
                }
            },
            "spent": false,
            "value": 10000
        }"#;
        let parsed: RawOutputResponse = serde_json::from_str(raw_output).unwrap();
        assert!(parsed.indexed);
        assert!(!parsed.spent);
        assert_eq!(parsed.value, 10_000);
        let runes = parsed.runes.unwrap();
        assert_eq!(runes["COMMON•GOODS•MOCK"].amount, 18_765_432_109_877u128);

        let raw_rune = r#"{
            "entry": {
                "block": 194,
                "divisibility": 0,
                "spaced_rune": "UNCOMMON\u2022GOODS",
                "symbol": "\u29c9"
            },
            "id": "194:1"
        }"#;
        let parsed_rune: RawRuneResponse = serde_json::from_str(raw_rune).unwrap();
        assert_eq!(parsed_rune.id, "194:1");
        assert_eq!(parsed_rune.entry.spaced_rune, "UNCOMMON•GOODS");
        assert_eq!(pct_encode_segment("UNCOMMON•GOODS"), "UNCOMMON%E2%80%A2GOODS");

        // Arbitrary Runes spec: u128::MAX raw JSON integer (> u64::MAX), quoted u128 string,
        // max divisibility 38, null symbol, and multi-byte emoji symbol.
        let extreme_output = r#"{
            "confirmations": 6,
            "indexed": true,
            "inscriptions": [],
            "runes": {
                "MAX\u2022DIVISIBILITY\u2022RUNE": {
                    "amount": 340282366920938463463374607431768211455,
                    "divisibility": 38,
                    "symbol": null
                },
                "DOG\u2022GO\u2022TO\u2022THE\u2022MOON": {
                    "amount": "100000000000000000000000000000",
                    "divisibility": 18,
                    "symbol": "\ud83d\udc15"
                }
            },
            "spent": false,
            "value": 330
        }"#;
        let parsed_extreme: RawOutputResponse = serde_json::from_str(extreme_output).unwrap();
        let ex_runes = parsed_extreme.runes.unwrap();
        assert_eq!(ex_runes["MAX•DIVISIBILITY•RUNE"].amount, u128::MAX);
        assert_eq!(
            ex_runes["DOG•GO•TO•THE•MOON"].amount,
            100_000_000_000_000_000_000_000_000_000u128
        );
    }
    #[tokio::test]
    async fn verify_funding_rejects_malicious_funding_and_accepts_clean() {
        use axum::{extract::Path as AxPath, routing::get, Json, Router};
        use bitcoin::absolute::LockTime;
        use bitcoin::hashes::Hash;
        use bitcoin::opcodes::all::{OP_PUSHNUM_13, OP_RETURN};
        use bitcoin::script::{Builder, PushBytesBuf};
        use bitcoin::transaction::Version;
        use bitcoin::{Amount, ScriptBuf, Sequence, TxIn, TxOut, Txid, Witness};
        use licash::rune::{encode_varint, Edict};
        use std::sync::Arc;

        let p2tr = || {
            let mut b = vec![0x51u8, 0x20];
            b.extend_from_slice(&[0x33u8; 32]);
            ScriptBuf::from_bytes(b)
        };
        let txid_a = Txid::from_byte_array([0x11; 32]);
        let txid_b = Txid::from_byte_array([0x22; 32]);
        let txid_insc = Txid::from_byte_array([0x33; 32]);
        let txid_wrong = Txid::from_byte_array([0x44; 32]);
        let txid_mixed = Txid::from_byte_array([0x55; 32]);

        let op_clean = OutPoint { txid: txid_a, vout: 0 };
        let op_btc = OutPoint { txid: txid_b, vout: 0 };
        let op_insc = OutPoint { txid: txid_insc, vout: 0 };
        let op_wrong = OutPoint { txid: txid_wrong, vout: 0 };
        let op_mixed = OutPoint { txid: txid_mixed, vout: 0 };

        let mut outputs_map = std::collections::HashMap::new();
        outputs_map.insert(op_clean.to_string(), serde_json::json!({
            "indexed": true, "spent": false, "value": 10000, "inscriptions": [],
            "runes": { "COMMON•GOODS•MOCK": { "amount": 20000000000u64, "divisibility": 8 } }
        }));
        outputs_map.insert(op_btc.to_string(), serde_json::json!({
            "indexed": true, "spent": false, "value": 100000, "inscriptions": [], "runes": {}
        }));
        outputs_map.insert(op_insc.to_string(), serde_json::json!({
            "indexed": true, "spent": false, "value": 10000,
            "inscriptions": ["9a4b40720406e87cc32a7ea7bda823de2a0a908342048173ccfdcc00c8476a68i0"],
            "runes": {}
        }));
        outputs_map.insert(op_wrong.to_string(), serde_json::json!({
            "indexed": true, "spent": false, "value": 10000, "inscriptions": [],
            "runes": { "WRONG•RUNE": { "amount": 20000000000u64, "divisibility": 8 } }
        }));
        outputs_map.insert(op_mixed.to_string(), serde_json::json!({
            "indexed": true, "spent": false, "value": 10000, "inscriptions": [],
            "runes": {
                "COMMON•GOODS•MOCK": { "amount": 20000000000u64, "divisibility": 8 },
                "WRONG•RUNE": { "amount": 777u64, "divisibility": 0 }
            }
        }));
        let outputs_map = Arc::new(outputs_map);
        let om = outputs_map.clone();

        let app = Router::new()
            .route(
                "/output/{op}",
                get(move |AxPath(op): AxPath<String>| {
                    let om = om.clone();
                    async move { Json(om.get(&op).cloned().unwrap_or_else(|| serde_json::json!({"indexed": false}))) }
                }),
            )
            .route(
                "/rune/{spec}",
                get(|AxPath(spec): AxPath<String>| async move {
                    if spec == "194:2" || spec.contains("COMMON") {
                        Json(serde_json::json!({
                            "id": "194:2",
                            "entry": { "spaced_rune": "COMMON•GOODS•MOCK", "divisibility": 8 }
                        }))
                    } else {
                        Json(serde_json::json!({
                            "id": "194:99",
                            "entry": { "spaced_rune": "WRONG•RUNE", "divisibility": 0 }
                        }))
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ord = OrdClient::new(format!("http://{addr}")).unwrap();
        let rt = RuneTerms { id: RuneId::new(194, 2).unwrap(), unit_subunits: 100_000 };
        let cap_units = 131_071u32;
        let cap_sub = rt.subunits(cap_units).unwrap();

        let mk_tx = |ins: Vec<OutPoint>, outs: Vec<TxOut>| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: ins.into_iter().map(|op| TxIn {
                previous_output: op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }).collect(),
            output: outs,
        };

        // 1. Clean funding tx (exact cap_sub to F:0, change to F:1, zero burn) -> ACCEPTED
        let clean_rs = Runestone {
            edicts: vec![Edict { id: rt.id, amount: cap_sub, output: 0 }],
            pointer: Some(1),
        };
        let clean_tx = mk_tx(
            vec![op_btc, op_clean],
            vec![
                TxOut { value: Amount::from_sat(100_000), script_pubkey: p2tr() },
                TxOut { value: Amount::from_sat(330), script_pubkey: p2tr() },
                clean_rs.to_txout(),
            ],
        );
        assert_eq!(ord.verify_funding(&clean_tx, rt, cap_units).await.unwrap(), cap_sub);

        // 2. Short by 1 subunit -> REJECTED
        let short_rs = Runestone {
            edicts: vec![Edict { id: rt.id, amount: cap_sub - 1, output: 0 }],
            pointer: Some(1),
        };
        let short_tx = mk_tx(
            vec![op_btc, op_clean],
            vec![
                TxOut { value: Amount::from_sat(100_000), script_pubkey: p2tr() },
                TxOut { value: Amount::from_sat(330), script_pubkey: p2tr() },
                short_rs.to_txout(),
            ],
        );
        assert!(ord.verify_funding(&short_tx, rt, cap_units).await.is_err());

        // 3. Wrong Rune ID in inputs -> REJECTED
        let wrong_tx = mk_tx(
            vec![op_btc, op_wrong],
            vec![
                TxOut { value: Amount::from_sat(100_000), script_pubkey: p2tr() },
                TxOut { value: Amount::from_sat(330), script_pubkey: p2tr() },
                clean_rs.to_txout(),
            ],
        );
        assert!(ord.verify_funding(&wrong_tx, rt, cap_units).await.is_err());

        // 4. Piggybacked foreign Rune routed onto F:0 (pointer=0) -> REJECTED
        let piggy_rs = Runestone {
            edicts: vec![Edict { id: rt.id, amount: cap_sub, output: 0 }],
            pointer: Some(0),
        };
        let piggy_tx = mk_tx(
            vec![op_btc, op_mixed],
            vec![
                TxOut { value: Amount::from_sat(100_000), script_pubkey: p2tr() },
                TxOut { value: Amount::from_sat(330), script_pubkey: p2tr() },
                piggy_rs.to_txout(),
            ],
        );
        assert!(ord.verify_funding(&piggy_tx, rt, cap_units).await.is_err());

        // 5. Inscribed input -> REJECTED
        let insc_tx = mk_tx(
            vec![op_insc, op_clean],
            vec![
                TxOut { value: Amount::from_sat(100_000), script_pubkey: p2tr() },
                TxOut { value: Amount::from_sat(330), script_pubkey: p2tr() },
                clean_rs.to_txout(),
            ],
        );
        assert!(ord.verify_funding(&insc_tx, rt, cap_units).await.is_err());

        // 6. Silent burn via pointer targeting OP_RETURN (vout 2) -> REJECTED
        let burn_rs = Runestone {
            edicts: vec![Edict { id: rt.id, amount: cap_sub, output: 0 }],
            pointer: Some(2),
        };
        let burn_tx = mk_tx(
            vec![op_btc, op_clean],
            vec![
                TxOut { value: Amount::from_sat(100_000), script_pubkey: p2tr() },
                TxOut { value: Amount::from_sat(330), script_pubkey: p2tr() },
                burn_rs.to_txout(),
            ],
        );
        assert!(ord.verify_funding(&burn_tx, rt, cap_units).await.is_err());

        // 7. Cenotaph Runestone (unrecognized even tag 24) -> REJECTED
        let mut bad_payload = Vec::new();
        encode_varint(24, &mut bad_payload);
        encode_varint(1, &mut bad_payload);
        let bad_spk = Builder::new()
            .push_opcode(OP_RETURN)
            .push_opcode(OP_PUSHNUM_13)
            .push_slice(PushBytesBuf::try_from(bad_payload).unwrap())
            .into_script();
        let ceno_tx = mk_tx(
            vec![op_btc, op_clean],
            vec![
                TxOut { value: Amount::from_sat(100_000), script_pubkey: p2tr() },
                TxOut { value: Amount::from_sat(330), script_pubkey: p2tr() },
                TxOut { value: Amount::ZERO, script_pubkey: bad_spk },
            ],
        );
        assert!(ord.verify_funding(&ceno_tx, rt, cap_units).await.is_err());

        srv.abort();
    }
}
