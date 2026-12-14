//! What the hub's node does for its openings: fund F with its wallet's
//! coins, sign them, lock them meanwhile, and broadcast.

use anyhow::{Context as _, Result};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{absolute, transaction, OutPoint, Transaction, TxIn, TxOut};
use serde_json::{json, Value};

use super::{terms, Openings};

/// What spending a taproot key path weighs: her deposit's input, which
/// the node cannot sign and so cannot weigh itself.
const KEY_SPEND_WEIGHT: u64 = 230;

/// The rate F pays when the node estimates none, in sat/vB.
const FALLBACK_RATE: f64 = 2.0;

/// How many times F is funded again at a lower rate to fit the ceiling.
const FITS: usize = 3;

/// F's fee, of `prevouts`, and the most the quote's ceiling lets it pay:
/// its rate over F unsigned, as the opening checks it.
fn fee_and_ceiling(funding: &Transaction, prevouts: &[TxOut]) -> Result<(u64, u64)> {
    let sum = |outputs: &[TxOut]| {
        outputs
            .iter()
            .try_fold(0u64, |s, o| s.checked_add(o.value.to_sat()))
    };
    let fee = sum(prevouts)
        .zip(sum(&funding.output))
        .and_then(|(in_, out)| in_.checked_sub(out))
        .context("F creates money")?;
    let most = terms::MAX_RATE_SAT_PER_KVB * funding.vsize() as u64 / 1000;
    Ok((fee, most))
}

/// Whether a coin is to lock, as `gettxout` (`found`) says of it: not
/// when it says none, spent; when it cannot say, as before.
fn unspent(found: &Result<Value>) -> bool {
    !matches!(found, Ok(Value::Null))
}

fn coin(o: &OutPoint) -> Value {
    json!({ "txid": o.txid.to_string(), "vout": o.vout })
}

impl Openings {
    /// F: her `deposit`, worth `value`, and coins of the node's wallet,
    /// paying `outputs`, with the contract fixed at vout zero, and the
    /// coins it spends, in input order. Its coins are not locked: the caller
    /// stores F, then locks them, all under [`Openings::funding`].
    pub(super) async fn fund(
        &self,
        deposit: OutPoint,
        value: &TxOut,
        outputs: Vec<TxOut>,
    ) -> Result<(Transaction, Vec<TxOut>)> {
        let mut rate = self.rate().await;
        // Its fee at most the quote's ceiling on F unsigned, as she checks
        // it: a rate near the ceiling, over F signed, pays more. Funded again
        // at a rate lowered by as much.
        for _ in 0..FITS {
            let (funding, prevouts) = self.fund_at(deposit, value, &outputs, rate).await?;
            let (fee, most) = fee_and_ceiling(&funding, &prevouts)?;
            if fee <= most || rate <= 1.0 {
                return Ok((funding, prevouts));
            }
            tracing::debug!(
                fee,
                most,
                rate,
                "F over the fee ceiling at its rate: funded again lower"
            );
            // To 0.001 sat/vB, the finest rate the node takes.
            let lower = (rate * most as f64 / fee as f64 * 0.98 * 1_000.0).floor() / 1_000.0;
            rate = lower.max(1.0);
        }
        self.fund_at(deposit, value, &outputs, rate).await
    }


    /// Fund a Bitcoin Runes contract output `F:0` using `ord` for safe Runic +
    /// BTC-only UTXO selection (never touches inscriptions or stray Runes, and
    /// verifies the resulting `F` against `ord` before returning).
    pub(super) async fn fund_runes(
        &self,
        deposit: OutPoint,
        value: &TxOut,
        outputs: Vec<TxOut>,
        rt: licash::rune::RuneTerms,
        cap_units: u32,
    ) -> Result<(Transaction, Vec<TxOut>)> {
        use anyhow::{bail, ensure};
        use bitcoin::{Address, Amount, ScriptBuf, Sequence, Witness};
        use licash::rune::{Edict, Runestone};
        use std::str::FromStr;

        let ord = self
            .ord()
            .context("Runes contract requires an --ord-url indexer on the hub")?;
        let cap_subunits = rt.subunits(cap_units)?;
        let contract_out = outputs
            .first()
            .cloned()
            .context("runes funding missing F:0 contract output")?;
        let dust = 330u64;

        // Reject any holder deposit carrying Runes or Ordinals inscriptions:
        // opening fees must be clean BTC-only UTXOs (symmetric with Alice's guard).
        let deposit_info = ord.output(deposit).await?;
        ensure!(
            deposit_info.indexed && !deposit_info.spent,
            "holder deposit {} is not indexed/unspent in ord",
            deposit
        );
        ensure!(
            deposit_info.inscriptions.is_empty(),
            "holder deposit {} carries inscription(s) {:?}; opening fee must be BTC-only",
            deposit,
            deposit_info.inscriptions
        );
        ensure!(
            deposit_info.runes.is_empty(),
            "holder deposit {} carries rune(s) {:?}; opening fee must be BTC-only",
            deposit,
            deposit_info.runes
        );
        let mut input_target_runes: u128 = 0;
        let mut has_other_runes = false;

        // Fetch confirmed wallet UTXOs from Bitcoin Core and partition via `ord`.
        let raw_unspent: Value = self
            .wallet
            .rpc("listunspent", json!([1]))
            .await
            .context("listunspent for runes funding")?;
        let mut coins = Vec::new();
        for entry in raw_unspent.as_array().context("listunspent not array")? {
            let spendable = entry["spendable"].as_bool().unwrap_or(true);
            let safe = entry["safe"].as_bool().unwrap_or(true);
            if !spendable || !safe {
                continue;
            }
            let txid: bitcoin::Txid = entry["txid"]
                .as_str()
                .context("unspent txid")?
                .parse()?;
            let vout = entry["vout"].as_u64().context("unspent vout")? as u32;
            let op = OutPoint { txid, vout };
            if op == deposit {
                continue;
            }
            let spk_hex = entry["scriptPubKey"]
                .as_str()
                .context("unspent scriptPubKey")?;
            let spk = ScriptBuf::from_hex(spk_hex)?;
            if !(spk.is_p2wpkh() || spk.is_p2wsh() || spk.is_p2tr()) {
                continue;
            }
            let btc = entry["amount"].as_f64().context("unspent amount")?;
            let sat = Amount::from_btc(btc)?;
            let confirmations = entry["confirmations"].as_u64().unwrap_or(0) as u32;
            coins.push(crate::ord::UnspentCoin {
                outpoint: op,
                txout: TxOut {
                    value: sat,
                    script_pubkey: spk,
                },
                confirmations,
            });
        }

        let (runic_coins, btc_only_coins) = ord.partition_unspent(&coins, rt.id).await?;

        let mut chosen_inputs: Vec<(OutPoint, TxOut)> = vec![(deposit, value.clone())];
        let mut total_btc = value.value.to_sat();

        // 1. Select confirmed Hub Runic UTXOs until `input_target_runes >= cap_subunits`.
        for (coin, bal) in runic_coins {
            if input_target_runes >= cap_subunits {
                break;
            }
            let info = ord.output(coin.outpoint).await?;
            if info.runes.len() > 1 {
                has_other_runes = true;
            }
            input_target_runes = input_target_runes
                .checked_add(bal)
                .context("hub rune balance overflow")?;
            total_btc = total_btc
                .checked_add(coin.txout.value.to_sat())
                .context("hub btc sum overflow")?;
            chosen_inputs.push((coin.outpoint, coin.txout));
        }
        ensure!(
            input_target_runes >= cap_subunits,
            "hub wallet has {input_target_runes} subunits of {}, need {cap_subunits}",
            rt.id
        );

        let needs_rune_change = input_target_runes > cap_subunits || has_other_runes;
        let rune_change_spk = if needs_rune_change {
            let addr_s: String = serde_json::from_value(
                self.wallet
                    .rpc("getrawchangeaddress", json!(["bech32m"]))
                    .await
                    .context("getrawchangeaddress for rune change")?,
            )?;
            Some(Address::from_str(&addr_s)?.assume_checked().script_pubkey())
        } else {
            None
        };
        let btc_change_spk = {
            let addr_s: String = serde_json::from_value(
                self.wallet
                    .rpc("getrawchangeaddress", json!(["bech32m"]))
                    .await
                    .context("getrawchangeaddress for btc change")?,
            )?;
            Address::from_str(&addr_s)?.assume_checked().script_pubkey()
        };

        let rs = Runestone {
            edicts: vec![Edict {
                id: rt.id,
                amount: cap_subunits,
                output: 0,
            }],
            pointer: if needs_rune_change { Some(1) } else { None },
        };
        let rs_out = rs.to_txout();

        // 2. Select BTC-only UTXOs to cover contract BTC reserve + change carrier + fee.
        let rate = self.rate().await.min(terms::quote_ceiling() * 0.8).max(1.0);
        let rune_change_sat = if needs_rune_change { dust } else { 0 };
        let base_out_sat = contract_out.value.to_sat() + rune_change_sat;

        let estimate_fee = |n_inputs: usize, has_btc_change: bool| -> u64 {
            let n_p2tr_outs = 1 + usize::from(needs_rune_change) + usize::from(has_btc_change);
            let rs_bytes = 9 + rs_out.script_pubkey.len();
            // Conservative Taproot signed vsize: 11 overhead + 58 per P2TR input + 43 per P2TR out + runestone
            let vsize = 11 + n_inputs * 58 + n_p2tr_outs * 43 + rs_bytes;
            ((vsize as f64) * rate).ceil() as u64
        };

        for coin in btc_only_coins {
            let needed = base_out_sat + estimate_fee(chosen_inputs.len(), true) + dust;
            if total_btc >= needed {
                break;
            }
            total_btc = total_btc
                .checked_add(coin.txout.value.to_sat())
                .context("hub btc-only sum overflow")?;
            chosen_inputs.push((coin.outpoint, coin.txout));
        }

        let fee_with_change = estimate_fee(chosen_inputs.len(), true);
        let mut tx_outputs = vec![contract_out];
        if let Some(spk) = rune_change_spk {
            tx_outputs.push(TxOut {
                value: Amount::from_sat(dust),
                script_pubkey: spk,
            });
        }
        let leftover = total_btc
            .checked_sub(base_out_sat)
            .context("hub wallet has insufficient BTC-only UTXOs for runes funding")?;
        if leftover >= fee_with_change + dust {
            tx_outputs.push(TxOut {
                value: Amount::from_sat(leftover - fee_with_change),
                script_pubkey: btc_change_spk,
            });
        } else {
            let fee_no_change = estimate_fee(chosen_inputs.len(), false);
            if leftover < fee_no_change {
                bail!(
                    "hub wallet has insufficient BTC-only UTXOs: leftover {leftover} sat < fee {fee_no_change} sat"
                );
            }
        }
        tx_outputs.push(rs_out);

        let funding = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: chosen_inputs
                .iter()
                .map(|(op, _)| TxIn {
                    previous_output: *op,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: Witness::new(),
                })
                .collect(),
            output: tx_outputs,
        };
        let prevouts: Vec<TxOut> = chosen_inputs.into_iter().map(|(_, o)| o).collect();

        let (fee, most) = fee_and_ceiling(&funding, &prevouts)?;
        ensure!(
            fee <= most,
            "runes funding F fee {fee} sat exceeds quote ceiling {most} sat"
        );
        ord.verify_funding(&funding, rt, cap_units).await?;
        Ok((funding, prevouts))
    }

    /// [`Openings::fund`] at `rate`, in sat/vB.
    async fn fund_at(
        &self,
        deposit: OutPoint,
        value: &TxOut,
        outputs: &[TxOut],
        rate: f64,
    ) -> Result<(Transaction, Vec<TxOut>)> {
        let outputs = outputs.to_vec();
        let unsigned = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: deposit,
                ..Default::default()
            }],
            output: outputs,
        };
        let options = json!({
            "add_inputs": true,
            "lock_unspents": false,
            "fee_rate": rate,
            "changePosition": unsigned.output.len(),
            "input_weights": [{
                "txid": deposit.txid.to_string(),
                "vout": deposit.vout,
                "weight": KEY_SPEND_WEIGHT,
            }],
        });
        let funded: Value = self
            .wallet
            .rpc(
                "fundrawtransaction",
                json!([serialize_hex(&unsigned), options]),
            )
            .await
            .context("funding F")?;
        let hex = funded["hex"].as_str().context("F funded, no hex")?;
        let funding: Transaction = deserialize_hex(hex)?;
        let mut prevouts = Vec::with_capacity(funding.input.len());
        for input in &funding.input {
            let o = input.previous_output;
            if o == deposit {
                prevouts.push(value.clone());
                continue;
            }
            let found: Value = self
                .wallet
                .rpc("gettransaction", json!([o.txid.to_string()]))
                .await?;
            let hex = found["hex"].as_str().context("a coin of F, no hex")?;
            let tx: Transaction = deserialize_hex(hex)?;
            let out = tx.output.get(o.vout as usize).context("a coin of F")?;
            prevouts.push(out.clone());
        }
        Ok((funding, prevouts))
    }

    /// The rate F pays, in sat/vB: the node's estimate for six blocks, at
    /// most the quote's ceiling.
    async fn rate(&self) -> f64 {
        let ceiling = terms::quote_ceiling();
        match self.source.fee_rate(6).await {
            Ok(Some(rate)) => (rate.to_sat_per_kwu() as f64 * 4.0 / 1_000.0).clamp(1.0, ceiling),
            _ => FALLBACK_RATE,
        }
    }

    /// F with the node's wallet's inputs signed, `theirs` (the coins it
    /// spends that are not the node's, with what they hold) left unsigned.
    pub(super) async fn sign(
        &self,
        funding: &Transaction,
        theirs: &[(OutPoint, TxOut)],
    ) -> Result<Transaction> {
        let theirs: Vec<Value> = theirs
            .iter()
            .map(|(o, coin)| {
                json!({
                    "txid": o.txid.to_string(),
                    "vout": o.vout,
                    "scriptPubKey": coin.script_pubkey.to_hex_string(),
                    "amount": coin.value.to_btc(),
                })
            })
            .collect();
        let signed: Value = self
            .wallet
            .rpc(
                "signrawtransactionwithwallet",
                json!([serialize_hex(funding), theirs]),
            )
            .await
            .context("signing F")?;
        let hex = signed["hex"].as_str().context("F signed, no hex")?;
        Ok(deserialize_hex(hex)?)
    }

    /// Whether `deposit` is a confirmed coin of the chain as `value` says.
    pub(super) async fn confirmed(&self, deposit: OutPoint, value: &TxOut) -> Result<bool> {
        let found: Value = self
            .wallet
            .rpc(
                "gettxout",
                json!([deposit.txid.to_string(), deposit.vout, false]),
            )
            .await?;
        if found.is_null() {
            return Ok(false);
        }
        let sats = found["value"]
            .as_f64()
            .map(|btc| (btc * 100_000_000.0).round() as u64);
        let script = found["scriptPubKey"]["hex"].as_str();
        Ok(found["confirmations"].as_u64().unwrap_or(0) >= 1
            && sats == Some(value.value.to_sat())
            && script == Some(value.script_pubkey.to_hex_string().as_str()))
    }

    /// Lock `coins` in the node's wallet, across its restarts where it
    /// can: a failure is logged, the coin spent or locked already.
    pub(super) async fn lock_coins(&self, coins: &[OutPoint]) {
        self.lock(coins, false).await;
    }

    /// Lock again, as the hub starts, those of `coins` still unspent: one
    /// an F spent, confirmed or in the mempool, needs none. Asked with
    /// `gettxout`, which the node's RPC whitelist allows the hub already.
    pub(super) async fn relock_coins(&self, coins: &[OutPoint]) {
        let mut free = Vec::with_capacity(coins.len());
        for o in coins {
            let args = json!([o.txid.to_string(), o.vout, true]);
            if unspent(&self.wallet.rpc::<Value>("gettxout", args).await) {
                free.push(*o);
            }
        }
        self.lock(&free, false).await;
    }

    pub(super) async fn unlock_coins(&self, coins: &[OutPoint]) {
        self.lock(coins, true).await;
    }

    async fn lock(&self, coins: &[OutPoint], unlock: bool) {
        for o in coins {
            let args = json!([unlock, [coin(o)], true]);
            let mut done: Result<bool> = self.wallet.rpc("lockunspent", args).await;
            if done.is_err() {
                // Nodes before 0.25 persist no lock.
                let args = json!([unlock, [coin(o)]]);
                done = self.wallet.rpc("lockunspent", args).await;
            }
            if let Err(e) = done {
                tracing::warn!(coin = %o, unlock, "locking a coin of F: {e:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_coin_gettxout_says_is_spent_is_not_locked_again() {
        assert!(!unspent(&Ok(Value::Null)));
        assert!(unspent(&Ok(json!({ "confirmations": 3, "value": 0.001 }))));
        assert!(unspent(&Err(anyhow::anyhow!("HTTP 403 Forbidden"))));
    }

    /// F's fee is what its coins hold beyond its outputs, its ceiling the
    /// quote's rate over F unsigned, as `check_funds` judges it.
    #[test]
    fn fs_fee_is_judged_against_the_ceiling_over_f_unsigned() {
        let coin = |sat| TxOut {
            value: bitcoin::Amount::from_sat(sat),
            script_pubkey: bitcoin::ScriptBuf::new_op_return([1]),
        };
        // As the node funds it: unsigned.
        let funding = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default(), TxIn::default()],
            output: vec![coin(60_000), coin(30_000)],
        };
        let (fee, most) = fee_and_ceiling(&funding, &[coin(50_000), coin(41_000)]).unwrap();
        assert_eq!(fee, 1_000);
        assert_eq!(
            most,
            terms::MAX_RATE_SAT_PER_KVB * funding.vsize() as u64 / 1000
        );
        assert!(fee_and_ceiling(&funding, &[coin(1), coin(1)]).is_err());
    }
}
