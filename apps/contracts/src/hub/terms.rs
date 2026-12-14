//! The hub's terms for contracts, on each network it offers them on.

use anyhow::{ensure, Result};
use licash::base::{Base, ChainTerms, Fees, GraphTerms, Limits, Recipe};
use licash::chain::Checkpoint;
use licash::note::Keyset;
use licash::recovery::{
    DISCLOSE_BY_FROM, PI1_ALONE_FROM, POINT_LOCKS_FROM, SLIM_FROM, TX_LOCK_FROM,
};
use licash::spend::ChainProfile;
use licash_contract::opening::{Bounds, Ceilings, Floors, Quote};

/// The headers a contract's budget reaches past its close, beyond the blocks
/// its collateral is locked for. Her request is spent by the hub's
/// response, and her publication of her claim stays valid until the hub's
/// default confirms, after the close: a claim judged on a chain cut short
/// there could never be proven. The slack covers the checkpoint's age, the
/// hub's default confirming, and the work buried on top of the publication.
pub const HEADER_SLACK: u32 = 144;

/// The blocks `quote`'s collateral is locked for: its header budget
/// ([`HEADER_SLACK`] more) less the slack.
pub fn lock_of(quote: &Quote) -> u32 {
    quote.chain.max_headers.saturating_sub(HEADER_SLACK)
}

/// The fewest notes a contract protects, in sat: the least cap
/// ([`licash_api::MIN_CAP`]), and a hub's least by default.
pub const CAP: u32 = licash_api::MIN_CAP;

/// The holder's reserve in a contract of a graph before the slim one
/// ([`SLIM_FROM`]), from her deposit: of the widest filing, a forced
/// close at 3 sat/vB of a contract carrying it in leaf envelopes, of a cap
/// of 27 bits at most, as many notes as a claim holds
/// ([`licash::claim::MAX_ITEMS`], 64) (`licash_contract::reserve::reserve_for`:
/// 32,040 sat of the least cap, 34,620 of 27 bits, 35,652 of 31, which it
/// affords at 2.9 sat/vB). Her purse is half of the hub's reserve at most, so
/// a hub quoting these graphs needs 69,400 sat of its own: more than
/// `RESERVE_HUB_MAINNET`, which no contract of one opens under (a program
/// trusted there quotes the slim graph). The slim graph has none of hers
/// ([`reserve_alice`]): her own coins pay its forced close, so this affords
/// nothing there.
pub const RESERVE_ALICE: u64 = 34_700;

/// Her reserve in a contract of graph `id`, from her deposit: none from
/// the slim graph on ([`licash::recovery::reserve_free`]), which she may not
/// force closed but from coins of her own on Bitcoin, else
/// [`RESERVE_ALICE`].
pub fn reserve_alice(id: u32) -> u64 {
    match licash::recovery::reserve_free(id) {
        true => 0,
        false => RESERVE_ALICE,
    }
}

/// The hub's fee for an opening, from her deposit, unless its operator
/// sets another ([`Timing::with_opening_fee`]): for its own 100 000 sat
/// reserve, which it locks in every contract, whoever funds its cap.
pub const OPENING_FEE: u64 = 10_000;

/// The hub's reserve in F, from its wallet, on regtest and signet.
const RESERVE_HUB: u64 = 100_000;

/// The hub's reserve on Bitcoin's network, and on Mutinynet, which rehearses
/// its terms. A hub locks it in every contract, so it is kept near the
/// least a graph is built with, 58,252 sat (its links' floors and anchors
/// and the holder's purse: `licash_contract::graph`). Only what it holds
/// above that repays a holder the fee of a challenge of a false proof above
/// that transaction's floor of 1 sat/vB, 20,717 sat for each sat/vB more:
/// about 1.1 sat/vB in all, the holder paying what a higher rate costs. So
/// the holder has two days to challenge in ([`MAINNET`]), for a block that
/// takes the challenge at a low rate. The hub's own transactions pay their
/// fees from its wallet, not from this.
const RESERVE_HUB_MAINNET: u64 = 60_000;

/// The most notes a contract protects on Bitcoin's network, in sat: of a
/// graph of 27 bits. In a graph before the slim one ([`SLIM_FROM`]) it is
/// the widest whose forced close the holder's reserve ([`RESERVE_ALICE`])
/// affords at the network's floor of 3 sat/vB
/// (`licash_contract::opening::Floors`), and a quote of a wider one is
/// refused by every wallet. From the slim graph on, no reserve of hers
/// affords anything, and no wallet's check weighs the width of a graph against
/// a rate: this is what the hub offers, the hub's collateral at risk and the
/// size of the terminal her coins pay the fee of (an output for each bit,
/// [`licash_contract::reserve::terminal_vsize`]) grow with it. The value
/// was set for the reserve and is kept as it was, not derived again for her
/// coins.
pub const MAX_CAP_MAINNET: u32 = (1 << 28) - 2;

/// What the hub's wallet keeps besides a contract's collateral and its
/// reserve, for F's fee and those of the hub's exits, in sat.
const FUNDING_MARGIN: u64 = 50_000;

/// The highest step of the hub's surcharge ([`Timing::at_step`]): its fee
/// 16 times its own, short of its most contracts.
pub const MAX_STEP: u32 = 4;

/// The step of the hub's surcharge with `live` of its most `max`
/// contracts live: none below half, then one more at each eighth more,
/// up to [`MAX_STEP`]. None once all are: it opens no more.
pub fn step(live: usize, max: usize) -> Option<u32> {
    if live >= max {
        return None;
    }
    let eighths = (live as u128 * 8 / max as u128) as u32;
    Some(eighths.saturating_sub(3).min(MAX_STEP))
}

/// The most F's and the graph's transactions pay, in sat per 1 000 vB.
pub(super) const MAX_RATE_SAT_PER_KVB: u64 = 10_000;

/// The most F's and the graph's transactions pay, in sat/vB.
pub fn quote_ceiling() -> f64 {
    MAX_RATE_SAT_PER_KVB as f64 / 1_000.0
}

/// The most notes a contract may protect, in sat: of a 31-bit graph
/// ([`licash_api::MAX_CAP`]).
pub const MAX_CAP: u32 = licash_api::MAX_CAP;

/// The terms a hub offers unless its operator says otherwise: caps up to
/// 33 554 431 sat over a year of Bitcoin's blocks at most, at 5% a year
/// of the part it lends, none of the part its holder funds.
pub const RANGE: Range = Range {
    min_cap: CAP,
    max_cap: (1 << 25) - 1,
    max_blocks: licash_api::YEAR_BLOCKS,
    ppm_year: 50_000,
    ppm_year_funded: 0,
};

/// What the hub lends its holders, in sat, as its operator sets it: the
/// part of a contract's cap she does not fund, which the hub locks in it
/// besides its reserve. None by default: holders fund their contracts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lending {
    /// The most of one contract's cap.
    pub per_contract: u32,
    /// The most of all its live contracts' together.
    pub total: u64,
}

/// What the hub lends a contract whatever it lends, in sat: what rounds
/// its holder's part up to a cap ([`licash_api::cap_at_least`]), under
/// the least output of a payout ([`licash_api::MIN_REST`]).
pub const ROUNDING: u32 = licash_api::MIN_REST - 1;

/// The blocks the hub's prover has for a proof of an exit of a contract
/// of `base`, as [`Timing::proof_blocks`] of the terms it opened on: a
/// contract keeps its windows when the hub's terms change.
pub fn proof_blocks_of(base: &Base) -> u32 {
    let p = base.parts();
    proof_blocks(p.graph.assert_window, p.chain.work_depth)
}

/// The blocks a prover has for a proof asserted within `assert_window`
/// blocks of a response buried `work_depth` deep: the window less that
/// burial, the block the assertion confirms in and the deadline margin (2).
fn proof_blocks(assert_window: u16, work_depth: u32) -> u32 {
    u32::from(assert_window)
        .saturating_sub(work_depth)
        .saturating_sub(1 + 2)
}

/// The hub's windows, depths and reserve on a network, in blocks and sat.
#[derive(Clone, Copy, Debug)]
struct Network {
    /// Blocks the holder has to challenge the hub's proof.
    challenge_window: u16,
    /// Blocks the hub has to answer that challenge, showing its proof
    /// valid: one it does not answer in them pays the claim all it asks
    /// and the hub's reserve, so it is the hub's downtime too, as its
    /// response window is, at any block the holder chooses of that window.
    answer_window: u16,
    /// Blocks each party's own outputs wait to be spent.
    to_self_delay: u16,
    /// Blocks deep F, a request and a publication are taken as final.
    depth: u32,
    /// Blocks it has to respond to the holder's request, at least: how long
    /// the hub may be down before a claim is paid all it asks.
    response_window: u16,
    /// Blocks from its response to its assertion's deadline, at the
    /// network's floor of work: the response buried, then its proof made
    /// and its assertion confirmed.
    assert_window: u16,
    /// The fewest blocks a contract lasts: the holder's deadlines leave
    /// time to recover in after a quote a few blocks old.
    min_blocks: u32,
    /// The hub's reserve in F, from its wallet.
    reserve_hub: u64,
    /// The most notes a contract protects, in sat.
    max_cap: u32,
}

/// A test's few blocks. Its proof is the mock authority's, made at once.
const REGTEST: Network = Network {
    challenge_window: 6,
    answer_window: 12,
    to_self_delay: 6,
    depth: 1,
    response_window: 2,
    assert_window: 12,
    min_blocks: 200,
    reserve_hub: RESERVE_HUB,
    max_cap: MAX_CAP,
};

/// The least signet's floors allow ([`Quote::check`]): a day to answer and
/// to wait, 3 blocks deep, and 12 blocks at least to respond to a request,
/// for the publication to confirm 3 deep in them. Its proof took about 3.4
/// hours on a CPU (`hp-prove`, some 21 blocks), so 48 leave as many again
/// for a slow prover or blocks. Four days at least: the holder's deadlines
/// 180 blocks before the close, the day to contest a response before them.
const SIGNET: Network = Network {
    challenge_window: 144,
    answer_window: 12,
    to_self_delay: 144,
    depth: 3,
    response_window: 12,
    assert_window: 48,
    min_blocks: 576,
    reserve_hub: RESERVE_HUB,
    max_cap: MAX_CAP,
};

/// Bitcoin's network, where a hub's downtime costs it what a claim asks: a
/// day to respond to a request in, for a hub that dropped to be brought
/// back or its standby started, and a day to prove and assert in, for
/// machines to be rented when many holders exit at once. Two days for the
/// holder to challenge a false proof in, which the hub's reserve repays at
/// a low rate only ([`RESERVE_HUB_MAINNET`]), and a day for the hub to
/// answer a challenge in, which may come at any block of those two days:
/// 12 blocks, as on signet, would have it lose a claim to two hours down.
/// 6 blocks deep, as its floors ask. Nine days at least: the holder's
/// deadlines 456 blocks before the close, the three days to respond,
/// contest and assert before them, and the 302 blocks a request waits
/// after the quote.
const MAINNET: Network = Network {
    challenge_window: 288,
    answer_window: 144,
    to_self_delay: 144,
    depth: 6,
    response_window: 144,
    assert_window: 144,
    min_blocks: 1_296,
    reserve_hub: RESERVE_HUB_MAINNET,
    max_cap: MAX_CAP_MAINNET,
};

impl Network {
    /// The terms of `profile` unless the hub's operator chooses others.
    fn of(profile: ChainProfile) -> Self {
        match profile {
            ChainProfile::Core30DefaultRegtest => REGTEST,
            ChainProfile::Core30Signet => SIGNET,
            ChainProfile::Core30Mainnet => MAINNET,
            ChainProfile::Mutinynet => Network::mutinynet(),
        }
    }

    /// Mutinynet's: Bitcoin's network's, counted in blocks as on every
    /// network but regtest, but for what its quicker blocks cannot hold.
    /// The hub's proof takes as long in hours there, so its assert window
    /// is as many times the blocks as its day has more of them (20), the
    /// one window counted in time; the fewest blocks a contract lasts are
    /// as many blocks more. As deep as signet, and no
    /// bound on the cap by a reserve whose floor is Bitcoin's alone.
    fn mutinynet() -> Self {
        let quicker =
            ChainProfile::Mutinynet.blocks_a_day() / ChainProfile::Core30Mainnet.blocks_a_day();
        let assert_window = MAINNET.assert_window * quicker as u16;
        let longer = u32::from(assert_window - MAINNET.assert_window);
        Self {
            depth: SIGNET.depth,
            assert_window,
            min_blocks: MAINNET.min_blocks + longer,
            max_cap: MAX_CAP,
            ..MAINNET
        }
    }
}

/// The caps and durations holders choose their contracts' among, as the
/// hub's operator sets them: its network's fewest blocks to `max_blocks`,
/// and `min_cap` to `max_cap` sat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    /// The least a contract protects, in sat: [`CAP`] at least, taken up
    /// to a cap ([`licash_api::cap_at_least`]).
    pub min_cap: u32,
    /// The most a contract protects, in sat: `min_cap` to [`MAX_CAP`],
    /// taken down to a cap ([`licash_api::cap_at_most`]).
    pub max_cap: u32,
    /// The most blocks one lasts: its network's fewest at least.
    pub max_blocks: u32,
    /// Millionths of the part of its cap the hub funds a contract costs
    /// for each year it lasts, over its opening fee
    /// ([`licash_api::rate`]).
    pub ppm_year: u32,
    /// Millionths of the part its holder funds herself, likewise.
    pub ppm_year_funded: u32,
}

/// The hub's timing on a network: the windows, delays and depths of its
/// quote, and its bounds; the terms holders choose among.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    profile: ChainProfile,
    /// Its windows, depths and reserve on that network.
    on: Network,
    /// The terms holders choose among.
    range: Range,
    /// The step of the hub's surcharge: its fee and rates alike, `2^step`
    /// times its own.
    step: u32,
    /// Blocks of work its statement reads on top of her request's
    /// response, at least the network's floor ([`Timing::with_work_depth`]).
    work_depth: u32,
    /// The hub's own fee for an opening, before its surcharge.
    opening_fee: u64,
    /// Whether it quotes the graph before the slim one where the program
    /// reads that too ([`Timing::with_before_slim`]).
    before_slim: bool,
    /// What it lends ([`Timing::with_lending`]).
    lending: Lending,
    /// What it charges besides its fee for a contract under its holder's
    /// own Groth16 setup, unsurcharged: none if it opens none
    /// ([`Timing::with_own_setup_fee`]).
    own_setup_fee: Option<u64>,
    /// Whether these are the terms of such a contract ([`Timing::own_setup`]).
    own: bool,
    /// Optional Bitcoin Runes collateral terms (`None` for native BTC).
    rune: Option<licash::rune::RuneTerms>,
}

/// The most blocks of work a hub may ask for beyond its network's floor:
/// a day's, which its windows and her deadlines lengthen by, as much as
/// wallets take ([`licash_contract::opening::MAX_EXTRA_WORK`]).
pub const MAX_EXTRA_WORK: u32 = licash_contract::opening::MAX_EXTRA_WORK as u32;

/// The windows of a recovery without the hub its operator chooses, in
/// blocks, of the contracts it quotes from then on: each its network's
/// unless chosen ([`Timing::with_windows`]). Longer ones give a hub that
/// may be down a while the time to respond and prove in; shorter ones
/// recover its holders sooner, and are worth more to them. Each its
/// network's floor at least ([`Floors`]) and a week at most
/// ([`Ceilings`]), as wallets take them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Windows {
    /// Blocks it has to respond to a holder's request in, at least: how
    /// long it may be down before a claim is paid all it asks.
    pub response: Option<u16>,
    /// Blocks from its response to its assertion's deadline, at the
    /// network's floor of work: what more work asked adds to
    /// ([`Timing::with_work_depth`]).
    pub assert: Option<u16>,
    /// Blocks it has to answer a holder's challenge of its proof in.
    pub answer: Option<u16>,
    /// Blocks the holder has to challenge its proof in.
    pub challenge: Option<u16>,
}

impl Timing {
    /// The hub's timing on `profile`: regtest's, signet's, Bitcoin's
    /// network's or Mutinynet's, which are that network's but for the time
    /// to prove, its depth and its year. Terms alone open no contract: none opens
    /// on a network without a program trusted there ([`crate::trust`]), as
    /// Bitcoin's has none yet. Holders choose their terms within `range`.
    pub fn of(profile: ChainProfile, range: Range) -> Result<Self> {
        let on = Network::of(profile);
        let r = range;
        ensure!(
            (CAP..=on.max_cap).contains(&r.max_cap),
            "a contract's cap of {} sat at most: not {CAP} to {} on {profile}",
            r.max_cap,
            on.max_cap
        );
        let max_cap = licash_api::cap_at_most(u64::from(r.max_cap)).unwrap_or(CAP);
        let min_cap = licash_api::cap_at_least(u64::from(r.min_cap.max(CAP)));
        let min_cap = min_cap.filter(|&c| r.min_cap >= CAP && c <= max_cap);
        let min_cap = min_cap.ok_or_else(|| {
            anyhow::anyhow!(
                "a contract's cap of {} sat at least: not {CAP} to its most, {max_cap}",
                r.min_cap
            )
        })?;
        ensure!(
            r.max_blocks >= on.min_blocks,
            "contracts of {} blocks at most: not {} at least",
            r.max_blocks,
            on.min_blocks
        );
        let range = Range {
            min_cap,
            max_cap,
            ..r
        };
        Ok(Self {
            profile,
            on,
            range,
            step: 0,
            work_depth: Floors::of(profile).work_depth,
            opening_fee: OPENING_FEE,
            before_slim: false,
            lending: Lending::default(),
            own_setup_fee: None,
            own: false,
            rune: None,
        })
    }

    /// These terms, the hub lending its holders as much as `lending` says.
    pub fn with_lending(self, lending: Lending) -> Self {
        Self { lending, ..self }
    }

    /// These terms, collateralized by the Bitcoin Rune `rune`.
    pub fn with_rune(self, rune: licash::rune::RuneTerms) -> Self {
        Self {
            rune: Some(rune),
            ..self
        }
    }

    /// The Bitcoin Rune collateral terms, if this hub quotes Runes contracts.
    pub fn rune(&self) -> Option<licash::rune::RuneTerms> {
        self.rune
    }

    /// These terms, quoting the graph before the slim one
    /// ([`DISCLOSE_BY_FROM`]: a Lamport key for π1, her reserve and its
    /// default close) where they would quote the slim one
    /// ([`SLIM_FROM`]). Only under a mock program: a genuine program has
    /// frozen fixtures for the graph it reads now alone, so no profile opens
    /// an earlier id under it.
    pub fn with_before_slim(self) -> Self {
        Self {
            before_slim: true,
            ..self
        }
    }

    /// These terms, quoting the slim graph again after
    /// [`Timing::with_before_slim`].
    pub fn with_slim(self) -> Self {
        Self {
            before_slim: false,
            ..self
        }
    }

    /// These terms, the hub's own fee for an opening `fee` sat: what it
    /// charges for what it brings, its part of the cap priced by its rate
    /// besides.
    pub fn with_opening_fee(self, fee: u64) -> Self {
        Self {
            opening_fee: fee,
            ..self
        }
    }

    /// These terms, the hub opening contracts under their holder's own
    /// Groth16 setup for `fee` sat more than its fee, or none if `None`:
    /// what keeping her proving key (gigabytes) and checking her setup
    /// cost it. Not surcharged: that cost does not grow as its contracts
    /// fill up.
    pub fn with_own_setup_fee(self, fee: Option<u64>) -> Self {
        Self {
            own_setup_fee: fee,
            ..self
        }
    }

    /// What it charges for a contract under its holder's own Groth16
    /// setup besides its fee: none if it opens none.
    pub fn own_setup_fee(&self) -> Option<u64> {
        self.own_setup_fee
    }

    /// These terms, of a contract under its holder's own Groth16 setup:
    /// its fee [`Timing::with_own_setup_fee`] more. None if the hub opens
    /// none.
    pub fn own_setup(self) -> Option<Self> {
        self.own_setup_fee?;
        Some(Self { own: true, ..self })
    }

    /// These terms, its statement reading `depth` blocks of work on top
    /// of her request's response, from the network's floor to
    /// [`MAX_EXTRA_WORK`] more: the more a private chain must carry to
    /// fool it, so the more value the hub's contracts may protect. Its
    /// assertion window and the fewest blocks a contract lasts grow as
    /// much, so that its prover has as long as at the floor.
    pub fn with_work_depth(self, depth: u32) -> Result<Self> {
        let floor = Floors::of(self.profile).work_depth;
        ensure!(
            (floor..=floor + MAX_EXTRA_WORK).contains(&depth),
            "{depth} blocks of work: not {floor} to {}",
            floor + MAX_EXTRA_WORK
        );
        let deeper = Self {
            work_depth: depth,
            ..self
        };
        ensure!(
            deeper.range.max_blocks >= deeper.min_blocks(),
            "{depth} blocks of work: contracts of {} blocks at most, not {} at least",
            deeper.range.max_blocks,
            deeper.min_blocks()
        );
        Ok(deeper)
    }

    /// These terms, the windows of a recovery without the hub as
    /// `windows` chooses them, each its network's unless chosen. Refused
    /// unless wallets take each, whatever work it asks: its network's
    /// floor at least, a week at most ([`Ceilings`]), and the assertion's
    /// a block to prove in at least. The fewest blocks a contract lasts
    /// grow by as many as they are longer than the network's, so that her
    /// deadlines leave her as long to recover in, the response window's
    /// twice: before her request, for its funding gate, and after it;
    /// shorter ones leave it as it is.
    pub fn with_windows(self, windows: Windows) -> Result<Self> {
        let profile = self.profile;
        let (network, floors) = (Network::of(profile), Floors::of(profile));
        let ceilings = Ceilings::of(profile);
        let most = ceilings.window;
        let response = windows.response.unwrap_or(network.response_window);
        let assert = windows.assert.unwrap_or(network.assert_window);
        let answer = windows.answer.unwrap_or(network.answer_window);
        let challenge = windows.challenge.unwrap_or(network.challenge_window);
        // No shorter than wallets ask it ([`crate::holder::RESPONSE_WINDOW`],
        // her publication confirmed deep within it), so that what its info
        // says and its locks cover are what contracts get; but for its
        // network's own (regtest's 2, which she raises as ever).
        let least = crate::holder::RESPONSE_WINDOW.max(floors.publication_window + 2);
        ensure!(
            response == network.response_window || (least..=most).contains(&response),
            "a response window of {response} blocks: not {least} to {most} on {profile}"
        );
        ensure!(
            (2..=most).contains(&answer),
            "an answer window of {answer} blocks: not 2 to {most}"
        );
        ensure!(
            (floors.challenge_window..=most).contains(&challenge),
            "a challenge window of {challenge} blocks: not {} to {most} on {profile}",
            floors.challenge_window
        );
        // Its response buried, a block to prove in, the block its
        // assertion confirms in and the deadline margin (2): with any work
        // asked, within the wallets' ceiling.
        let least = floors.work_depth + 4;
        let longest = u32::from(ceilings.assert_window) - MAX_EXTRA_WORK;
        ensure!(
            (least..=longest).contains(&u32::from(assert)),
            "an assert window of {assert} blocks: not {least} to {longest} on {profile}"
        );
        let longer: u32 = [
            (response, network.response_window),
            (response, network.response_window),
            (assert, network.assert_window),
            (answer, network.answer_window),
            (challenge, network.challenge_window),
        ]
        .into_iter()
        .map(|(chosen, its)| u32::from(chosen.saturating_sub(its)))
        .sum();
        let chosen = Self {
            on: Network {
                response_window: response,
                assert_window: assert,
                answer_window: answer,
                challenge_window: challenge,
                min_blocks: network.min_blocks + longer,
                ..self.on
            },
            ..self
        };
        ensure!(
            chosen.range.max_blocks >= chosen.min_blocks(),
            "windows {longer} blocks longer than {profile}'s: contracts of {} blocks at most, \
             not {} at least",
            chosen.range.max_blocks,
            chosen.min_blocks()
        );
        Ok(chosen)
    }

    /// The windows of a recovery without the hub, as its info says them:
    /// those it quotes, her window to contest its response the network's
    /// floor.
    pub fn windows(&self) -> licash_api::ContractWindows {
        licash_api::ContractWindows {
            response: u32::from(self.on.response_window),
            contest: u32::from(Floors::of(self.profile).contest_window),
            assert: u32::from(self.assert_window()),
            challenge: u32::from(self.on.challenge_window),
            answer: u32::from(self.on.answer_window),
        }
    }

    /// Blocks of work asked beyond the network's floor.
    fn extra_work(&self) -> u32 {
        self.work_depth - Floors::of(self.profile).work_depth
    }

    /// Blocks from her request's response to its assertion's deadline,
    /// grown by the work asked beyond the floor.
    fn assert_window(&self) -> u16 {
        let extra = u16::try_from(self.extra_work()).expect("MAX_EXTRA_WORK fits");
        self.on.assert_window + extra
    }

    /// The fewest blocks a contract chosen lasts, grown by the work asked
    /// beyond the floor.
    fn min_blocks(&self) -> u32 {
        self.on.min_blocks + self.extra_work()
    }

    /// The most the hub lends of one more contract's cap, in sat, having
    /// lent its live contracts `lent`, its wallet holding `balance` if
    /// known: what its lending leaves, what its wallet holds past its
    /// reserve and a margin for fees, and what rounds a holder's part up
    /// to a cap ([`ROUNDING`]) whatever its lending. None if its wallet
    /// holds too little for its reserve: it opens none.
    pub fn lendable(&self, balance: Option<u64>, lent: u64) -> Option<u32> {
        if self.rune.is_some() {
            // For Runes contracts the BTC wallet only locks `reserve_hub` + fee margin;
            // the pool collateral comes from confirmed Runic UTXOs checked via `ord`.
            let reserve = self.on.reserve_hub.max(RESERVE_HUB);
            if let Some(b) = balance {
                b.checked_sub(reserve + FUNDING_MARGIN)?;
            }
            let cap_limit = u64::from(self.range.max_cap);
            let lends = if self.lending.total > 0 && self.lending.per_contract > 0 {
                self.lending
                    .total
                    .saturating_sub(lent)
                    .min(u64::from(self.lending.per_contract))
                    .max(u64::from(ROUNDING))
                    .min(cap_limit)
            } else {
                cap_limit
            };
            return Some(u32::try_from(lends).unwrap_or(MAX_CAP));
        }
        let left = self.lending.total.saturating_sub(lent);
        let lends = left.min(u64::from(self.lending.per_contract));
        let lends = lends.max(u64::from(ROUNDING)).min(u64::from(MAX_CAP));
        let lends = match balance {
            Some(b) => lends.min(b.checked_sub(self.on.reserve_hub + FUNDING_MARGIN)?),
            None => lends,
        };
        Some(u32::try_from(lends).unwrap_or(MAX_CAP))
    }

    /// These terms, the hub's fee surcharged `step` steps
    /// ([`MAX_STEP`] at most): `2^step` times its own, as its contracts
    /// fill up ([`step`]).
    pub fn at_step(self, step: u32) -> Self {
        Self {
            step: step.min(MAX_STEP),
            ..self
        }
    }

    /// What the hub's fee is multiplied by, at its step.
    fn surcharge(&self) -> u32 {
        1 << self.step
    }

    /// The hub's fee for an opening, surcharged at its step, and what it
    /// charges for her own setup if these terms are of one.
    fn opening_fee(&self) -> u64 {
        let own = match self.own {
            true => self.own_setup_fee.unwrap_or(0),
            false => 0,
        };
        self.opening_fee
            .saturating_mul(u64::from(self.surcharge()))
            .saturating_add(own)
    }

    /// The terms holders choose among, as the hub's info says them.
    pub fn range(&self) -> licash_api::ContractRange {
        let r = self.range;
        licash_api::ContractRange {
            min_cap: r.min_cap,
            max_cap: r.max_cap,
            min_blocks: self.min_blocks(),
            max_blocks: r.max_blocks,
            // No bound on the cap by her coin: what she pays prices the hub's
            // part. Announced as none for wallets that read it as a bound.
            per_coin: u32::MAX,
            reserve: reserve_alice(self.graph_id()),
            fee: self.opening_fee(),
            ppm_year: r.ppm_year.saturating_mul(self.surcharge()),
            ppm_year_funded: r.ppm_year_funded.saturating_mul(self.surcharge()),
            year_blocks: self.profile.blocks_a_year(),
            own_setup_fee: self.own_setup_fee.filter(|_| !self.own),
        }
    }

    /// Refused unless a holder may ask for `cap` sat over `blocks`: terms
    /// within the hub's range, its cap any it pays exactly
    /// ([`licash_api::is_cap`]).
    pub fn allows(&self, cap: u32, blocks: u32) -> Result<()> {
        let range = self.range();
        ensure!(
            range.allows_cap(cap),
            "a cap of {cap} sat: not one of {} to {} (its payout's rest, past 2^n - 1 sat, \
             none or {} sat at least)",
            range.min_cap,
            range.max_cap,
            licash_api::MIN_REST
        );
        ensure!(
            (range.min_blocks..=range.max_blocks).contains(&blocks),
            "{blocks} blocks: not {} to {}",
            range.min_blocks,
            range.max_blocks
        );
        Ok(())
    }

    /// What the hub's opening fee is for `cap` sat over `blocks`,
    /// `funded` of them funded by its holder: its opening fee, and its
    /// rates by the year on its part and on hers, all surcharged at its
    /// step, as its info says them ([`licash_api::ContractRange::fee`]).
    fn fee(&self, cap: u32, blocks: u32, funded: u32) -> u64 {
        self.range().fee(cap, blocks, funded).total()
    }

    /// What opening a contract of `cap` sat over `blocks`, `funded` of
    /// them hers, costs its holder, from her deposit: her reserve and the
    /// hub's fee.
    pub fn price(&self, cap: u32, blocks: u32, funded: u32) -> u64 {
        self.range().price(cap, blocks, funded)
    }

    /// The least blocks the hub has to respond to a request in.
    pub fn response_window(&self) -> u32 {
        u32::from(self.on.response_window)
    }

    /// The shorter of its response window and its network's: what may be
    /// quoted by a copy of the hub run with its network's windows.
    pub fn least_response_window(&self) -> u32 {
        let network = Network::of(self.profile).response_window;
        u32::from(self.on.response_window.min(network))
    }

    /// How far beyond `quote` a holder may ask: the close its headers
    /// reach at most, and the hub's least response window.
    pub fn bounds(&self, quote: &Quote) -> Bounds {
        Bounds {
            lock: lock_of(quote),
            response_window: self.on.response_window,
        }
    }

    /// That the hub's locks, living `window` blocks at most
    /// (`--lock-window`), give a swap provider time to force its contract
    /// closed: it reads that window as the blocks the hub may take to
    /// respond ([`licash::route::Hop::window`]), so one below the
    /// contracts' least response window leaves its lead too short to be
    /// refunded in.
    pub fn covers_locks(&self, window: u32) -> Result<()> {
        ensure!(
            window >= u32::from(self.on.response_window),
            "a lock window of {window} blocks, below the contracts' response window of {}",
            self.on.response_window
        );
        Ok(())
    }

    /// The fewest blocks a contract lasts for [`crate::holder::least_useful`]
    /// of them to be of use to a holder with no exit margin, its locks
    /// living `lock` blocks at most ([`crate::holder::least_blocks`]): what
    /// the hub's least contract should reach.
    pub fn least_useful_blocks(&self, keyset: Keyset, lock: u32) -> Result<u32> {
        let checkpoint = Checkpoint::genesis(self.profile)?;
        let quote = self.quote_for(keyset, checkpoint, CAP, self.min_blocks(), 0);
        let offer = crate::Offer {
            bounds: self.bounds(&quote),
            quote,
        };
        Ok(crate::holder::least_blocks(self.profile, &offer, 0, lock))
    }

    /// The blocks the hub's prover has for a proof its quotes commit it
    /// to: the assert window less its response's burial, the block the
    /// assertion confirms in and the deadline margin (2).
    pub fn proof_blocks(&self) -> u32 {
        proof_blocks(self.assert_window(), self.work_depth)
    }

    /// The id of the graphs it quotes: the one of point locks if the program
    /// contracts open under reads it ([`Trust::point_locks`]), else the one
    /// of transaction locks and spends of 64 outputs if it reads that
    /// ([`Trust::tx_locks`]), else the slim graph if it reads that
    /// ([`Trust::slim`]), else the last before it if it reads that, else the
    /// first Licash builds ([`PI1_ALONE_FROM`]): a program that reads less
    /// is refused by a holder's opening ([`Trust`]).
    ///
    /// Each (id, program) pair a hub opens has frozen fixtures
    /// (docs/releases.md), and the newest graph's is of the program that
    /// reads it: [`Timing::with_before_slim`] is heeded under a mock program
    /// alone, where no fixture binds it, and ignored under a genuine one.
    pub(super) fn graph_id(&self) -> u32 {
        if self.rune.is_some() {
            return licash::recovery::RUNES_FROM;
        }
        match crate::trust(self.profile) {
            Ok(t)
                if t.point_locks
                    && t.tx_locks
                    && t.slim
                    && t.chained.is_some()
                    && t.own_claims
                    && t.leaf
                    && t.two_claims
                    && t.disclose_by
                    && !(t.mock && self.before_slim) =>
            {
                POINT_LOCKS_FROM
            }
            Ok(t)
                if t.tx_locks
                    && t.slim
                    && t.chained.is_some()
                    && t.own_claims
                    && t.leaf
                    && t.two_claims
                    && t.disclose_by
                    && !(t.mock && self.before_slim) =>
            {
                TX_LOCK_FROM
            }
            Ok(t)
                if t.slim
                    && t.chained.is_some()
                    && t.own_claims
                    && t.leaf
                    && t.two_claims
                    && t.disclose_by
                    && !(t.mock && self.before_slim) =>
            {
                SLIM_FROM
            }
            Ok(t)
                if t.chained.is_some()
                    && t.own_claims
                    && t.leaf
                    && t.two_claims
                    && t.disclose_by =>
            {
                DISCLOSE_BY_FROM
            }
            _ => PI1_ALONE_FROM,
        }
    }

    /// The hub's quote on `keyset` at `checkpoint` of `cap` sat over
    /// `blocks`, `funded` of them by its holder: a graph of 1-sat units
    /// whose payout pays the cap exactly ([`licash_api::payout_bits`], and
    /// one output of the rest), 17 bits at least, its headers reaching the
    /// close, its challenge 12 blocks, her reserve 20 000 sat and its fee
    /// 3 000 and its rates, its graph returning the hub its reserve if it
    /// never responds (`RETURNING`).
    pub fn quote_for(
        &self,
        keyset: Keyset,
        checkpoint: Checkpoint,
        cap: u32,
        blocks: u32,
        funded: u32,
    ) -> Quote {
        let id = self.graph_id();
        let bits = licash_api::payout_bits(cap);
        let floors = Floors::of(self.profile);
        let (instances, kept) = match self.profile {
            ChainProfile::Core30DefaultRegtest => (4, 2),
            _ => (78, 10),
        };
        Quote {
            keyset,
            cap,
            graph: GraphTerms {
                id,
                unit_sats: 1,
                bits: bits.max(licash_api::payout_bits(CAP)),
                low_bits: if self.rune.is_some() { 0 } else { 9 },
                deposit_units: funded,
                close_height: 0,
                reserve_alice: reserve_alice(id),
                reserve_hub: if self.rune.is_some() {
                    self.on.reserve_hub.max(RESERVE_HUB)
                } else {
                    self.on.reserve_hub
                },
                to_self_delay: self.on.to_self_delay,
                commit_fee: 1_000,
                presign_fee: 1_000,
                dust: 330,
                delta: 6,
                delta_prime: 6,
                deadline_margin: 2,
                response_window: 0,
                request_height: 0,
                publication_window: floors.publication_window,
                contest_window: floors.contest_window,
                assert_window: self.assert_window(),
                challenge_window: self.on.challenge_window,
                answer_window: self.on.answer_window,
            },
            recipe: Recipe {
                graph_version: licash::base::GRAPH_VERSION,
                // both hers to name, from her trust (`offer`)
                program: [0; 32],
                setup: [0; 32],
                instances,
                kept,
            },
            chain: ChainTerms {
                checkpoint,
                funding_depth: self.on.depth,
                work_depth: self.work_depth,
                max_headers: blocks.saturating_add(HEADER_SLACK),
            },
            limits: quoted_limits(),
            fees: Fees {
                max_rate_sat_per_kvb: MAX_RATE_SAT_PER_KVB,
                opening_fee_quote: self.fee(cap, blocks, funded),
            },
            rune: self.rune,
        }
    }
}

/// The limits the hub quotes: its statement reads any spend a proposal may
/// be ([`licash::base::MIN_AUTHORIZATIONS`]), so that whatever its ledger
/// retired notes for, it can cite against a claim of one.
pub(super) fn quoted_limits() -> Limits {
    Limits {
        max_transaction_bytes: 100_000,
        max_publication_bytes: 64_000,
        max_authorizations: 128,
        max_source_inputs: 128,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use licash_contract::opening::Hub;
    use licash_contract::wire::Writer;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_quoted_limits_read_every_spend_the_hub_retires_notes_for() {
        let quoted = quoted_limits();
        assert!(quoted.max_authorizations >= licash::base::MIN_AUTHORIZATIONS);
        assert!(quoted.max_authorizations as usize >= licash::spend::MAX_INPUTS);
    }

    /// A hub lends none of a contract by default but what rounds its
    /// holder's part up to a cap; as much as its operator lets it, of one
    /// and of all, and its wallet holds past its reserve and margin.
    #[test]
    fn a_hub_lends_what_its_operator_and_its_wallet_let_it() {
        let signet = Timing::of(ChainProfile::Core30Signet, RANGE).unwrap();
        let floor = RESERVE_HUB + FUNDING_MARGIN;
        assert_eq!(signet.lendable(None, 0), Some(ROUNDING));
        assert_eq!(signet.lendable(Some(u64::MAX), 1 << 40), Some(511));
        assert_eq!(signet.lendable(Some(floor), 0), Some(0));
        assert_eq!(signet.lendable(Some(floor + 100), 0), Some(100));
        // Short of its reserve: none opens.
        assert_eq!(signet.lendable(Some(floor - 1), 0), None);
        assert_eq!(signet.lendable(Some(0), 0), None);

        let lends = signet.with_lending(Lending {
            per_contract: 1_000_000,
            total: 2_500_000,
        });
        assert_eq!(lends.lendable(None, 0), Some(1_000_000));
        assert_eq!(lends.lendable(Some(floor + 400_000), 0), Some(400_000));
        assert_eq!(lends.lendable(None, 2_000_000), Some(500_000));
        assert_eq!(lends.lendable(None, 2_500_000), Some(ROUNDING));
        assert_eq!(lends.lendable(None, u64::MAX), Some(ROUNDING));
        let all = signet.with_lending(Lending {
            per_contract: u32::MAX,
            total: u64::MAX,
        });
        assert_eq!(all.lendable(None, 0), Some(MAX_CAP));
        assert_eq!(all.lendable(Some(u64::MAX), 0), Some(MAX_CAP));
        // Of the reserve of its network: 40,000 sat less on Bitcoin's.
        let mainnet = Timing::of(ChainProfile::Core30Mainnet, RANGE).unwrap();
        assert_eq!(mainnet.lendable(Some(floor - 40_000), 0), Some(0));
        assert_eq!(mainnet.lendable(Some(floor - 40_001), 0), None);
    }

    /// A hub's opening at Funded, of a mock opening on regtest: its keyset
    /// and checkpoint.
    fn funded() -> &'static [u8] {
        &crate::testing::opened().hub
    }

    fn digest(q: &Quote) -> String {
        let mut w = Writer(Vec::new());
        w.quote(q);
        hex::encode(Sha256::digest(&w.0))
    }

    /// `timing`'s quote of the least it offers: its least cap over its
    /// fewest blocks, none of it funded by its holder.
    fn least(timing: &Timing, keyset: &Keyset, checkpoint: &Checkpoint) -> Quote {
        let r = timing.range();
        timing.quote_for(
            keyset.clone(),
            checkpoint.clone(),
            r.min_cap,
            r.min_blocks,
            0,
        )
    }

    /// The quote of the least cap over 1 000 blocks, none of it funded by
    /// its holder: byte for byte as the hub quotes it, on each network, as
    /// it did when hubs offered it as their fixed terms, priced by the
    /// range's rate (at 1% a year, 24 sat over a fee of 3 000). Every
    /// profile quotes graph 21 (the slim graph, her reserve none and a
    /// Winternitz key for π1, with transaction locks, spends of 64 outputs
    /// and point locks) where its program reads it, which the signets' do. The
    /// graph before it (17, her reserve 34 700) stays pinned as regtest's
    /// mock quotes it when told to ([`Timing::with_before_slim`]): none of
    /// the genuine program's does, as it has no fixture of that graph.
    #[test]
    fn the_least_quote_is_pinned() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        let quoted = |timing: Timing, reserve: u64, fee: u64| {
            let timing = timing.with_opening_fee(3_000);
            let quote = timing.quote_for(keyset.clone(), checkpoint.clone(), CAP, 1_000, 0);
            assert_eq!(quote.fees.opening_fee_quote, fee);
            assert_eq!((quote.cap, quote.graph.bits), (CAP, 17));
            assert_eq!(quote.graph.deposit_units, 0);
            assert_eq!(quote.graph.reserve_alice, reserve);
            assert_eq!(timing.range().reserve, reserve);
            (digest(&quote), timing.bounds(&quote))
        };
        let on = |profile| Timing::of(profile, RANGE).unwrap();
        let regtest = on(ChainProfile::Core30DefaultRegtest);
        // The graph before the slim one, as every hub quoted it.
        let (before, bounds) = quoted(regtest.with_before_slim(), RESERVE_ALICE, 3_024);
        assert_eq!(
            before,
            "bd896d5d887c76068aa65bd27c0dc0bdb73df549c1d4e80ffb9533a4f621f420"
        );
        assert_eq!((bounds.lock, bounds.response_window), (1_000, 2));
        // The newest graph (21: point locks, with graph 20's transaction locks
        // and spends of 64 outputs).
        let (slim, bounds) = quoted(regtest, 0, 3_024);
        assert_eq!(
            slim,
            "e655c75f3c6039c2e66b698d9ab5dda063d4774a616659b80605a50996b0d2c4"
        );
        assert_eq!((bounds.lock, bounds.response_window), (1_000, 2));
        let (signet, bounds) = quoted(on(ChainProfile::Core30Signet), 0, 3_024);
        assert_eq!(
            signet,
            "b32a2e059f18d4e39a3782b25cb6e52d0fd84f554125a2ee10ca90390bf7644a"
        );
        assert_eq!((bounds.lock, bounds.response_window), (1_000, 12));
        // Mutinynet's year is of more blocks: less interest.
        let (mutinynet, _) = quoted(on(ChainProfile::Mutinynet), 0, 3_001);
        assert_eq!(
            mutinynet,
            "56d6cf0e5b17350c7801b91fbf06db46106abead5a316fa5eff8b15b8325e490"
        );
        let graph = |t: Timing| least(&t, &keyset, &checkpoint).graph.id;
        for profile in [ChainProfile::Core30Signet, ChainProfile::Mutinynet] {
            let timing = on(profile);
            assert_eq!(graph(timing), licash::recovery::POINT_LOCKS_FROM);
            // No option quotes an earlier id under a genuine program.
            assert_eq!(
                graph(timing.with_before_slim()),
                licash::recovery::POINT_LOCKS_FROM
            );
        }
        // Regtest's mock reads every graph: the newest, and the one
        // before the slim one told to.
        assert_eq!(graph(regtest), licash::recovery::POINT_LOCKS_FROM);
        assert_eq!(
            graph(regtest.with_before_slim()),
            licash::recovery::DISCLOSE_BY_FROM
        );
    }

    /// A graph of the compact filing is quoted where the program trusted
    /// decides it, and only there: under one that doesn't, her claim would
    /// be owed nothing.
    #[test]
    fn a_hub_quotes_the_compact_filing_only_under_a_program_that_decodes_it() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        for profile in [
            ChainProfile::Core30DefaultRegtest,
            ChainProfile::Core30Signet,
            ChainProfile::Mutinynet,
        ] {
            let trust = crate::trust(profile).unwrap();
            let timing = Timing::of(profile, RANGE).unwrap();
            let quote = least(&timing, &parts.keyset, &parts.chain.checkpoint);
            let compact = quote.graph.id >= licash::recovery::COMPACT_FROM;
            assert_eq!(compact, trust.compact, "{profile}");
            // No program that decodes only the legacy filing is the one
            // contracts open under.
            assert!(!crate::programs_before(profile).contains(&trust.program));
        }
    }

    /// Up to 100 M sat (67 108 863, a size) over half a year, at 1% a year.
    const RANGE: Range = Range {
        min_cap: CAP,
        max_cap: 100_000_000,
        max_blocks: 26_280,
        ppm_year: 10_000,
        ppm_year_funded: 0,
    };

    /// Her publication of her claim may land until the hub's default
    /// confirms after the close, the claim's work buried on it: whatever
    /// close the bounds allow, the quote's headers reach past both.
    #[test]
    fn the_header_budget_outlasts_the_latest_close_the_bounds_allow() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset.clone(), parts.chain.checkpoint.clone());
        // A tip as far past the checkpoint as a quote is still taken at.
        let skew = 12;
        for profile in [
            ChainProfile::Core30DefaultRegtest,
            ChainProfile::Core30Signet,
            ChainProfile::Mutinynet,
        ] {
            let timing = Timing::of(profile, RANGE).unwrap();
            let r = timing.range();
            for blocks in [r.min_blocks, r.max_blocks] {
                let quote = timing.quote_for(keyset.clone(), checkpoint.clone(), CAP, blocks, 0);
                let bounds = timing.bounds(&quote);
                assert_eq!(bounds.lock, blocks, "{profile:?}");
                let close = checkpoint.height() + skew + bounds.lock;
                let budget = checkpoint.height() + quote.chain.max_headers;
                let after = u32::from(quote.graph.publication_window) + quote.chain.work_depth;
                assert!(
                    budget >= close + after,
                    "{profile:?}: {budget} < {close} + {after}"
                );
            }
        }
    }

    #[test]
    fn a_quote_chosen_is_as_wide_as_its_cap_and_as_long_as_its_blocks() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset.clone(), parts.chain.checkpoint.clone());
        let timing = Timing::of(ChainProfile::Core30Signet, RANGE).unwrap();
        let fixed = timing.quote_for(keyset.clone(), checkpoint.clone(), CAP, 1_000, 0);
        let quote =
            |cap, blocks| timing.quote_for(keyset.clone(), checkpoint.clone(), cap, blocks, 0);

        // 16 777 215 sat for half a year, 83 886 sat of interest over the
        // opening fee, of a 24-bit graph its headers reaching the close.
        let chosen = quote(16_777_215, 26_280);
        assert_eq!(chosen.cap, 16_777_215);
        assert_eq!(chosen.graph.bits, 24);
        assert_eq!(chosen.chain.max_headers, 26_280 + HEADER_SLACK);
        assert_eq!(lock_of(&chosen), 26_280);
        assert_eq!(chosen.fees.opening_fee_quote, OPENING_FEE + 83_886);
        assert_eq!(chosen.graph.deposit_units, 0);
        // Half of it hers: interest on the hub's half only, her part in
        // the graph's deposit.
        let half = timing.quote_for(
            keyset.clone(),
            checkpoint.clone(),
            16_777_215,
            26_280,
            8_388_607,
        );
        assert_eq!(half.fees.opening_fee_quote, OPENING_FEE + 41_943);
        assert_eq!(half.graph.deposit_units, 8_388_607);
        // Of the slim graph she has no reserve to pay: the fee and its
        // interest alone. The graph before it asked 34 700 sat more.
        assert_eq!(
            timing.price(16_777_215, 26_280, 8_388_607),
            OPENING_FEE + 41_943
        );
        let before = Timing::of(ChainProfile::Core30DefaultRegtest, RANGE)
            .unwrap()
            .with_before_slim();
        assert_eq!(
            before.price(16_777_215, 26_280, 8_388_607),
            34_700 + OPENING_FEE + 41_943
        );
        assert_eq!(timing.bounds(&chosen).lock, 26_280);
        // But for those, as the least quote is.
        let mut same = chosen.clone();
        same.cap = fixed.cap;
        same.graph.bits = fixed.graph.bits;
        same.chain.max_headers = fixed.chain.max_headers;
        same.fees.opening_fee_quote = fixed.fees.opening_fee_quote;
        assert_eq!(digest(&same), digest(&fixed));

        // Each 2^n - 1 of n bits, its graph's payout all ones, and any
        // other cap of as many as its binary outputs pay at most, its rest
        // one output more: the hub locks what it protects, 17 bits to 31.
        let base = |q: &Quote| {
            licash::base::Base::new(licash::base::Parts {
                cap: q.cap,
                graph: GraphTerms {
                    bits: q.graph.bits,
                    ..parts.graph.clone()
                },
                ..parts.clone()
            })
        };
        for n in 17..=31u8 {
            let q = quote(((1u64 << n) - 1) as u32, 1_000);
            assert_eq!(q.graph.bits, n);
            assert_eq!(base(&q).unwrap().parts().pool().unwrap(), q.cap);
        }
        for (cap, bits) in [
            (200_000, 17),
            (1_000_000, 19),
            (CAP + 512, 17),
            (MAX_CAP, 31),
        ] {
            let q = quote(cap, 1_000);
            assert_eq!(q.graph.bits, bits, "{cap}");
            let base = base(&q).unwrap();
            assert_eq!(
                base.parts().pool().unwrap(),
                cap,
                "the pool the cap exactly"
            );
            assert_eq!(
                base.parts().graph_value().unwrap(),
                u64::from(cap) + 120_000
            );
        }
    }

    /// Past half its most contracts, the hub's fee doubles at each eighth
    /// more, up to 16 times; it opens none once all are live.
    #[test]
    fn the_fee_doubles_at_each_eighth_past_half_the_most_contracts() {
        let steps: Vec<_> = (0..=32).map(|live| step(live, 32)).collect();
        assert_eq!(&steps[..16], &[Some(0); 16]);
        assert_eq!(&steps[16..20], &[Some(1); 4]);
        assert_eq!(&steps[20..24], &[Some(2); 4]);
        assert_eq!(&steps[24..28], &[Some(3); 4]);
        assert_eq!(&steps[28..32], &[Some(4); 4]);
        assert_eq!(steps[32], None);
        assert_eq!((step(0, 1), step(1, 1), step(5, 0)), (Some(0), None, None));
        assert_eq!(step(usize::MAX - 1, usize::MAX), Some(MAX_STEP));
    }

    /// At each step, the quote, the price and the range wallets price
    /// with agree: the hub's fee and rate surcharged alike, her reserve
    /// not.
    #[test]
    fn a_surcharged_quote_costs_what_the_info_says() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        let on = |profile| Timing::of(profile, RANGE).unwrap();
        let timing = on(ChainProfile::Core30Signet);
        // Of the slim graph she pays no reserve; of the graph before it,
        // as regtest's mock quotes it when told to, 34 700 sat.
        let before = on(ChainProfile::Core30DefaultRegtest).with_before_slim();
        for (timing, reserve) in [(timing, 0), (before, RESERVE_ALICE)] {
            for step in 0..=MAX_STEP + 1 {
                let at = timing.at_step(step);
                let m = 1u64 << step.min(MAX_STEP);
                let range = at.range();
                assert_eq!((range.reserve, range.fee), (reserve, OPENING_FEE * m));
                assert_eq!(u64::from(range.ppm_year), 10_000 * m);
                for (cap, blocks, funded) in [
                    (CAP, 1_000, 0),
                    (16_777_215, 26_280, 0),
                    (16_777_215, 26_280, 8_388_607),
                ] {
                    let quote =
                        at.quote_for(keyset.clone(), checkpoint.clone(), cap, blocks, funded);
                    assert_eq!(quote.graph.reserve_alice, reserve);
                    let fee = quote.fees.opening_fee_quote;
                    assert_eq!(at.price(cap, blocks, funded), reserve + fee);
                    assert_eq!(range.price(cap, blocks, funded), reserve + fee);
                }
                let chosen =
                    at.quote_for(keyset.clone(), checkpoint.clone(), 16_777_215, 26_280, 0);
                let year = licash_api::YEAR_BLOCKS;
                let interest = licash_api::rate(10_000 * m as u32, 16_777_215, 26_280, year);
                assert_eq!(chosen.fees.opening_fee_quote, OPENING_FEE * m + interest);
            }
        }
        // Step 0, the quote as it always was.
        let quote = |t: Timing| digest(&least(&t, &keyset, &checkpoint));
        assert_eq!(quote(timing.at_step(0)), quote(timing));
        assert_ne!(quote(timing.at_step(1)), quote(timing));
    }

    /// The operator's fee for an opening is the one quoted, announced and
    /// surcharged; by default, the quote as it always was.
    #[test]
    fn the_operators_opening_fee_is_the_one_quoted_and_announced() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        let quote = |t: Timing| digest(&least(&t, &keyset, &checkpoint));
        let on = |profile| Timing::of(profile, RANGE).unwrap();
        let before = on(ChainProfile::Core30DefaultRegtest).with_before_slim();
        // The slim graph has no reserve of hers in its price, the one
        // before it 34 700 sat.
        for (timing, reserve) in [(on(ChainProfile::Core30Signet), 0), (before, RESERVE_ALICE)] {
            assert_eq!(quote(timing.with_opening_fee(OPENING_FEE)), quote(timing));
            for (fee, step) in [(0, 0), (50_000, 0), (50_000, 2), (u64::MAX, MAX_STEP)] {
                let at = timing.with_opening_fee(fee).at_step(step);
                let fee = fee.saturating_mul(1 << step);
                let least = at.quote_for(keyset.clone(), checkpoint.clone(), CAP, 1_000, 0);
                let interest = least.fees.opening_fee_quote.checked_sub(fee).unwrap();
                assert_eq!(
                    at.price(CAP, 1_000, 0),
                    reserve.saturating_add(fee + interest)
                );
                assert_eq!(at.range().fee, fee);
            }
        }
    }

    /// A contract under her own setup costs the hub's fee for it more,
    /// unsurcharged, as its info says; a hub that opens none says none and
    /// quotes none. Without one, the quote is as it was.
    #[test]
    fn her_own_setup_costs_the_fee_announced_for_it_more() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        let timing = Timing::of(ChainProfile::Core30Signet, RANGE).unwrap();
        assert!(timing.own_setup().is_none());
        assert_eq!(timing.range().own_setup_fee, None);
        let whale = timing.with_own_setup_fee(Some(40_000));
        let quote = |t: &Timing| t.quote_for(keyset.clone(), checkpoint.clone(), CAP, 1_000, 0);
        assert_eq!(digest(&quote(&whale)), digest(&quote(&timing)));
        assert_eq!(whale.range().own_setup_fee, Some(40_000));
        for step in [0, 3] {
            let at = whale.at_step(step);
            let own = at.own_setup().unwrap();
            assert_eq!(
                quote(&own).fees.opening_fee_quote,
                quote(&at).fees.opening_fee_quote + 40_000
            );
            assert_eq!(own.range(), at.range().own_setup().unwrap());
            assert_eq!(own.price(CAP, 1_000, 0), at.price(CAP, 1_000, 0) + 40_000);
        }
    }

    /// Work asked beyond the floor lengthens the assertion window and the
    /// shortest contract by as much, the prover's time unchanged; at the
    /// floor, the quote is as it always was.
    #[test]
    fn more_work_lengthens_the_assertion_window_by_as_much() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        for profile in [
            ChainProfile::Core30DefaultRegtest,
            ChainProfile::Core30Signet,
            ChainProfile::Mutinynet,
        ] {
            let timing = Timing::of(profile, RANGE).unwrap();
            let floor = Floors::of(profile).work_depth;
            let quote = |t: &Timing| t.quote_for(keyset.clone(), checkpoint.clone(), CAP, 1_000, 0);
            let at_floor = timing.with_work_depth(floor).unwrap();
            assert_eq!(digest(&quote(&at_floor)), digest(&quote(&timing)));
            let deeper = timing.with_work_depth(floor + MAX_EXTRA_WORK).unwrap();
            let (base, more) = (quote(&timing), quote(&deeper));
            assert_eq!(more.chain.work_depth, floor + MAX_EXTRA_WORK);
            assert_eq!(
                u32::from(more.graph.assert_window),
                u32::from(base.graph.assert_window) + MAX_EXTRA_WORK
            );
            more.check(profile).unwrap();
            assert_eq!(deeper.proof_blocks(), timing.proof_blocks());
            let (shortest, longer) = (timing.range(), deeper.range());
            assert_eq!(longer.min_blocks, shortest.min_blocks + MAX_EXTRA_WORK);
            for wrong in [floor.saturating_sub(1), floor + MAX_EXTRA_WORK + 1] {
                if wrong != floor {
                    assert!(timing.with_work_depth(wrong).is_err(), "{profile} {wrong}");
                }
            }
        }
    }

    /// Windows its operator leaves unchosen, or chooses as its network's,
    /// quote as they always did, on every network.
    #[test]
    fn unchosen_windows_quote_as_ever() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        for profile in ChainProfile::ALL {
            let timing = Timing::of(profile, RANGE).unwrap();
            let on = Network::of(profile);
            let its = Windows {
                response: Some(on.response_window),
                assert: Some(on.assert_window),
                answer: Some(on.answer_window),
                challenge: Some(on.challenge_window),
            };
            for windows in [Windows::default(), its] {
                let same = timing.with_windows(windows).unwrap();
                let (a, b) = (
                    least(&same, &keyset, &checkpoint),
                    least(&timing, &keyset, &checkpoint),
                );
                assert_eq!(digest(&a), digest(&b), "{profile}");
                assert_eq!(same.bounds(&a), timing.bounds(&b));
                assert_eq!(same.range(), timing.range());
                assert_eq!(same.windows(), timing.windows());
                assert_eq!(same.proof_blocks(), timing.proof_blocks());
            }
        }
        // As its info says them on Bitcoin's network: six days in all.
        let mainnet = Timing::of(ChainProfile::Core30Mainnet, RANGE).unwrap();
        let said = mainnet.windows();
        assert_eq!(
            said,
            licash_api::ContractWindows {
                response: 144,
                contest: 144,
                assert: 144,
                challenge: 288,
                answer: 144,
            }
        );
        assert_eq!(said.exit_blocks(), 864);
    }

    /// A hub that may be down a while asks longer windows, one always up
    /// shorter ones: each quoted, said in its info and its bounds, the
    /// shortest contract as many blocks longer as they are longer than its
    /// network's, and no shorter for shorter ones.
    #[test]
    fn an_operators_windows_are_quoted_and_lengthen_the_shortest_contract_by_as_much() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        let profile = ChainProfile::Core30Mainnet;
        let timing = Timing::of(profile, RANGE).unwrap();
        // Self-hosted: three days to respond and to prove in, a week to
        // answer a challenge in.
        let slow = timing
            .with_windows(Windows {
                response: Some(432),
                assert: Some(432),
                answer: Some(1_008),
                challenge: None,
            })
            .unwrap();
        let quote = of_the_newest_graph(least(&slow, &keyset, &checkpoint));
        quote.check(profile).unwrap();
        let g = &quote.graph;
        assert_eq!(slow.bounds(&quote).response_window, 432);
        assert_eq!(
            (g.assert_window, g.answer_window, g.challenge_window),
            (432, 1_008, 288)
        );
        assert_eq!(slow.proof_blocks(), 432 - 6 - 3);
        // The response window's twice: before her request and after it.
        let longer = 2 * (432 - 144) + (432 - 144) + (1_008 - 144);
        assert_eq!(slow.range().min_blocks, 1_296 + longer);
        assert!(slow.allows(CAP, 1_296 + longer).is_ok());
        assert!(slow.allows(CAP, 1_296 + longer - 1).is_err());
        assert_eq!(
            slow.windows(),
            licash_api::ContractWindows {
                response: 432,
                contest: 144,
                assert: 432,
                challenge: 288,
                answer: 1_008,
            }
        );
        // A standby of its restored as often as one of the network's.
        assert_eq!(slow.least_response_window(), 144);
        // Its locks must outlive its response window.
        assert!(slow.covers_locks(431).is_err());
        assert!(slow.covers_locks(432).is_ok());
        // Always up: two hours to respond and answer in, eight to prove
        // in, a day for her to challenge in: two days and a half in all.
        let fast = timing
            .with_windows(Windows {
                response: Some(12),
                assert: Some(48),
                answer: Some(12),
                challenge: Some(144),
            })
            .unwrap();
        let quote = of_the_newest_graph(least(&fast, &keyset, &checkpoint));
        quote.check(profile).unwrap();
        assert_eq!(fast.range().min_blocks, 1_296);
        assert_eq!(fast.windows().exit_blocks(), 12 + 144 + 48 + 144 + 12);
        assert!(fast.covers_locks(12).is_ok());
        assert_eq!(fast.least_response_window(), 12);
        // More work asked lengthens its assertion window as ever.
        let deeper = fast.with_work_depth(6 + MAX_EXTRA_WORK).unwrap();
        assert_eq!(deeper.windows().assert, 48 + MAX_EXTRA_WORK);
        assert_eq!(deeper.proof_blocks(), fast.proof_blocks());
        assert_eq!(
            deeper.range().min_blocks,
            fast.range().min_blocks + MAX_EXTRA_WORK
        );
        // Chosen again, from the network's: not from those chosen before.
        let again = slow.with_windows(Windows::default()).unwrap();
        assert_eq!(again.range(), timing.range());
        assert_eq!(again.windows(), timing.windows());
    }

    /// Windows wallets would refuse are refused as the hub starts: below
    /// the network's floor, past a week, or an assertion window with no
    /// block to prove in. The longest they take, at the most work a hub
    /// asks, and the shortest, are quotes they take.
    #[test]
    fn windows_wallets_refuse_are_refused_as_the_hub_starts() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        for profile in ChainProfile::ALL {
            let timing = Timing::of(profile, RANGE).unwrap();
            let (floors, ceilings) = (Floors::of(profile), Ceilings::of(profile));
            let work = u16::try_from(floors.work_depth).unwrap();
            let extra = u16::try_from(MAX_EXTRA_WORK).unwrap();
            let longest_assert = ceilings.assert_window - extra;
            let w = Windows::default();
            for wrong in [
                Windows {
                    response: Some(0),
                    ..w
                },
                // Shorter than wallets ask it: no contract would have it.
                Windows {
                    response: Some(7),
                    ..w
                },
                Windows {
                    response: Some(1_009),
                    ..w
                },
                Windows {
                    answer: Some(1),
                    ..w
                },
                Windows {
                    answer: Some(1_009),
                    ..w
                },
                Windows {
                    challenge: Some(floors.challenge_window - 1),
                    ..w
                },
                Windows {
                    challenge: Some(1_009),
                    ..w
                },
                Windows {
                    assert: Some(work + 3),
                    ..w
                },
                Windows {
                    assert: Some(longest_assert + 1),
                    ..w
                },
            ] {
                assert!(timing.with_windows(wrong).is_err(), "{profile} {wrong:?}");
            }
            let quoted = |t: &Timing| {
                let quote = least(t, &keyset, &checkpoint);
                match profile {
                    ChainProfile::Core30Mainnet => of_the_newest_graph(quote),
                    _ => quote,
                }
            };
            let longest = Windows {
                response: Some(1_008),
                assert: Some(longest_assert),
                answer: Some(1_008),
                challenge: Some(1_008),
            };
            let at_most = timing.with_windows(longest).unwrap();
            let at_most = at_most
                .with_work_depth(floors.work_depth + MAX_EXTRA_WORK)
                .unwrap();
            let quote = quoted(&at_most);
            quote.check(profile).unwrap();
            assert_eq!(quote.graph.assert_window, ceilings.assert_window);
            // The response's: as short as wallets ask it, or regtest's 2.
            let shortest = Windows {
                response: Some(Network::of(profile).response_window.min(8)),
                assert: Some(work + 4),
                answer: Some(2),
                challenge: Some(floors.challenge_window),
            };
            let at_least = timing.with_windows(shortest).unwrap();
            quoted(&at_least).check(profile).unwrap();
            assert_eq!(at_least.proof_blocks(), 1);
            assert_eq!(at_least.range().min_blocks, timing.range().min_blocks);
            // The network's own, at the most work asked, within a week.
            let deepest = timing
                .with_work_depth(floors.work_depth + MAX_EXTRA_WORK)
                .unwrap();
            quoted(&deepest).check(profile).unwrap();
        }
        // Longer than the most blocks a contract lasts leaves: refused.
        let short = Range {
            max_blocks: 576,
            ..RANGE
        };
        let short = Timing::of(ChainProfile::Core30Signet, short).unwrap();
        let respond = |blocks| Windows {
            response: Some(blocks),
            ..Windows::default()
        };
        let error = short.with_windows(respond(13)).unwrap_err().to_string();
        assert!(error.contains("not 578 at least"), "{error}");
        assert!(short.with_windows(respond(8)).is_ok());
    }

    #[test]
    fn holders_choose_within_the_hubs_range_whatever_their_coin() {
        let timing = Timing::of(ChainProfile::Core30Signet, RANGE).unwrap();
        let range = timing.range();
        // Its largest cap the operator's.
        assert_eq!((range.min_cap, range.max_cap), (CAP, 100_000_000));
        assert_eq!((range.min_blocks, range.max_blocks), (576, 26_280));
        // No bound by her coin: announced as none, for wallets that read one.
        // Of the slim graph her reserve is none; of the one before it, as
        // regtest's mock quotes it when told to, 34 700 sat.
        assert_eq!(
            (range.per_coin, range.reserve, range.fee, range.ppm_year),
            (u32::MAX, 0, OPENING_FEE, 10_000)
        );
        let before = Timing::of(ChainProfile::Core30DefaultRegtest, RANGE)
            .unwrap()
            .with_before_slim()
            .range();
        assert_eq!(
            (before.per_coin, before.reserve, before.fee, before.ppm_year),
            (u32::MAX, 34_700, OPENING_FEE, 10_000)
        );
        assert!(timing.allows(CAP, 1_000).is_ok());
        assert!(timing.allows(67_108_863, 26_280).is_ok());
        assert!(timing.allows(100_000_000, 26_280).is_ok());
        assert!(timing.allows(1_048_575, 576).is_ok());
        assert!(timing.allows(15_000_000, 1_000).is_ok());
        assert!(timing.allows(1_048_575 + 512, 1_000).is_ok());
        for (cap, blocks) in [
            (CAP - 1, 1_000),
            (CAP + 1, 1_000),
            (1_048_576, 1_000),
            (1_048_575 + 511, 1_000),
            (100_000_001, 1_000),
            (134_217_727, 1_000),
            (CAP, 575),
            (CAP, 26_281),
        ] {
            assert!(timing.allows(cap, blocks).is_err(), "{cap} {blocks}");
        }

        // Out of bounds, refused as the hub starts.
        let wider = |r: Range| Timing::of(ChainProfile::Core30Signet, r).is_err();
        assert!(wider(Range {
            max_cap: MAX_CAP + 1,
            ..RANGE
        }));
        assert!(wider(Range {
            max_cap: CAP - 1,
            ..RANGE
        }));
        assert!(wider(Range {
            max_blocks: 575,
            ..RANGE
        }));
        assert!(wider(Range {
            min_cap: CAP - 1,
            ..RANGE
        }));
        assert!(wider(Range {
            min_cap: 100_000_001,
            ..RANGE
        }));
        // Its least cap the operator's too, taken up to a cap; contracts
        // below it refused.
        let narrower = Range {
            min_cap: 1_000_000,
            ..RANGE
        };
        let timing = Timing::of(ChainProfile::Core30Signet, narrower).unwrap();
        assert_eq!(timing.range().min_cap, 1_000_000);
        assert!(timing.allows(CAP, 1_000).is_err());
        assert!(timing.allows(1_048_575, 1_000).is_ok());
        // Not a cap: taken up to the next.
        let odd = Range {
            min_cap: 1_048_575 + 1,
            ..RANGE
        };
        let timing = Timing::of(ChainProfile::Core30Signet, odd).unwrap();
        assert_eq!(timing.range().min_cap, 1_048_575 + 512);
        // Its fewest blocks its network's, more work asked lengthening
        // them past its most refused.
        let short = Range {
            max_blocks: 576,
            ..RANGE
        };
        let timing = Timing::of(ChainProfile::Core30Signet, short).unwrap();
        let floor = Floors::of(ChainProfile::Core30Signet).work_depth;
        assert!(timing.with_work_depth(floor).is_ok());
        assert!(timing.with_work_depth(floor + 1).is_err());
    }

    /// A quote on Bitcoin's network as its hub will make it: of the graph
    /// the signets quote, where it has no program trusted yet
    /// ([`crate::trust`]) and so quotes none of its own.
    ///
    /// Her reserve there is afforded by the hub's twice it
    /// ([`RESERVE_ALICE`]): the quote's own, of a hub that locks more than
    /// [`RESERVE_HUB_MAINNET`], which no contract opens under there.
    fn of_the_newest_graph(mut quote: Quote) -> Quote {
        assert!(crate::trust(ChainProfile::Core30Mainnet).is_err());
        quote.graph.id = PI1_ALONE_FROM;
        quote.graph.reserve_hub = 2 * RESERVE_ALICE;
        quote
    }

    /// Bitcoin's network's terms: a day to respond in and a day to prove
    /// and assert in, two days for the holder to challenge in, 6 blocks
    /// deep, the hub's reserve 60,000 sat; a contract of nine days at
    /// least, its cap one the holder's reserve affords a forced close of at
    /// the network's floor. No contract opens there yet: no program is
    /// trusted on it.
    #[test]
    fn bitcoins_terms_give_the_hub_a_day_to_respond_and_a_day_to_prove() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        let profile = ChainProfile::Core30Mainnet;
        let timing = Timing::of(profile, RANGE).unwrap();
        let quote = of_the_newest_graph(least(&timing, &keyset, &checkpoint));
        quote.check(profile).unwrap();
        let (g, c) = (&quote.graph, &quote.chain);
        assert_eq!(timing.bounds(&quote).response_window, 144);
        assert_eq!((g.assert_window, g.challenge_window), (144, 288));
        // A day to answer a challenge in too, which comes when its
        // holder chooses.
        assert_eq!(g.answer_window, 144);
        assert_eq!((g.contest_window, g.to_self_delay), (144, 144));
        assert_eq!((c.funding_depth, c.work_depth), (6, 6));
        // (Her reserve, and the hub's of the quote the test makes: twice it.)
        assert_eq!((g.reserve_alice, g.reserve_hub), (34_700, 69_400));
        // 135 blocks to prove in, of the 144: 22 hours and a half.
        assert_eq!(timing.proof_blocks(), 135);
        let range = timing.range();
        assert_eq!(range.min_blocks, 1_296);
        assert_eq!(range.year_blocks, 52_560);
        assert!(timing.allows(CAP, 1_296).is_ok());
        assert!(timing.allows(CAP, 1_295).is_err());
        // The hub's reserve is the holder's purse twice over, and more: the
        // purse is all of the holder's reserve but its dust, as on signet.
        let purse = |reserve_hub| {
            use bitcoin::Amount;
            let sat = Amount::from_sat;
            licash_contract::graph::purse(sat(34_700), sat(reserve_hub), sat(330))
        };
        assert_eq!(purse(69_400), purse(100_000));
        // The widest graph the holder's reserve affords at 3 sat/vB, the
        // network's floor, is of 27 bits: the largest cap offered there.
        let widest = |cap| {
            let quote = timing.quote_for(keyset.clone(), checkpoint.clone(), cap, 2_016, 0);
            of_the_newest_graph(quote).check(profile)
        };
        assert_eq!(licash_api::payout_bits(MAX_CAP_MAINNET), 27);
        assert!(licash_api::is_cap(MAX_CAP_MAINNET));
        widest(MAX_CAP_MAINNET).unwrap();
        let error = widest(MAX_CAP_MAINNET + 1).unwrap_err().to_string();
        assert!(error.contains("reserve affords"), "{error}");
        let offering = |max_cap| Timing::of(profile, Range { max_cap, ..RANGE });
        assert!(offering(MAX_CAP_MAINNET).is_ok());
        let error = offering(MAX_CAP_MAINNET + 1).unwrap_err().to_string();
        assert!(error.contains("on bitcoin"), "{error}");
        // Signet's terms are as they were.
        let signet = Timing::of(ChainProfile::Core30Signet, RANGE).unwrap();
        let s = least(&signet, &keyset, &checkpoint);
        assert_eq!((s.graph.assert_window, s.graph.challenge_window), (48, 144));
        assert_eq!(s.graph.answer_window, 12);
        assert_eq!(
            (signet.bounds(&s).response_window, signet.proof_blocks()),
            (12, 39)
        );
        assert_eq!((s.graph.reserve_hub, s.chain.funding_depth), (100_000, 3));
    }

    /// Mutinynet's terms are those of Bitcoin's network in blocks but for
    /// its proof's window, which is counted in time: 2,880 of its blocks
    /// are the day that network's 144 are, and the shortest contract is as
    /// many blocks longer. Its interest counts a
    /// year of its own blocks. As deep as signet, and a cap of any size.
    #[test]
    fn mutinynets_terms_are_bitcoins_in_blocks_but_for_the_proofs_window_and_its_year() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset, parts.chain.checkpoint);
        let mainnet = Timing::of(ChainProfile::Core30Mainnet, RANGE).unwrap();
        let mutinynet = Timing::of(ChainProfile::Mutinynet, RANGE).unwrap();
        let (b, m) = (
            least(&mainnet, &keyset, &checkpoint),
            least(&mutinynet, &keyset, &checkpoint),
        );
        m.check(ChainProfile::Mutinynet).unwrap();
        let windows = |q: &Quote| {
            let g = &q.graph;
            let (challenge, answer) = (g.challenge_window, g.answer_window);
            (challenge, answer, g.to_self_delay, g.reserve_hub)
        };
        assert_eq!(windows(&m), windows(&b));
        assert_eq!(windows(&m), (288, 144, 144, 60_000));
        let responds = |t: &Timing, q: &Quote| t.bounds(q).response_window;
        assert_eq!(
            (responds(&mainnet, &b), responds(&mutinynet, &m)),
            (144, 144)
        );
        assert_eq!((b.graph.assert_window, m.graph.assert_window), (144, 2_880));
        assert_eq!((b.chain.funding_depth, m.chain.funding_depth), (6, 3));
        assert!(
            f64::from(mutinynet.proof_blocks()) * 30.0 >= f64::from(mainnet.proof_blocks()) * 600.0
        );
        let longer = 2_880 - 144;
        let (a, b) = (mainnet.range(), mutinynet.range());
        assert_eq!(b.min_blocks, a.min_blocks + longer);
        assert_eq!(b.min_blocks, 4_032);
        assert_eq!((a.year_blocks, b.year_blocks), (52_560, 1_051_200));
        for timing in [&mainnet, &mutinynet] {
            let range = timing.range();
            assert!(timing.allows(CAP, range.min_blocks).is_ok());
            assert!(timing.allows(CAP, range.min_blocks - 1).is_err());
        }
        // The same half year of interest, in 20 times the blocks.
        assert_eq!(
            a.fee(16_777_215, 26_280, 0),
            b.fee(16_777_215, 26_280 * 20, 0)
        );
        let offering = |r: Range| Timing::of(ChainProfile::Mutinynet, r);
        assert!(offering(Range {
            max_blocks: b.min_blocks - 1,
            ..RANGE
        })
        .is_err());
        assert!(offering(Range {
            max_cap: MAX_CAP,
            ..RANGE
        })
        .is_ok());
    }

    /// A contract's proof has the window of the terms it opened on, which
    /// its Base keeps: what the hub counts on for it, whatever its terms
    /// became since.
    #[test]
    fn a_contracts_proof_has_the_window_its_base_says() {
        let parts = Hub::peek(funded()).unwrap().base.parts().clone();
        let (keyset, checkpoint) = (parts.keyset.clone(), parts.chain.checkpoint.clone());
        for profile in ChainProfile::ALL {
            let timing = Timing::of(profile, RANGE).unwrap();
            let floor = Floors::of(profile).work_depth;
            for timing in [timing, timing.with_work_depth(floor + 10).unwrap()] {
                let quote = least(&timing, &keyset, &checkpoint);
                let base = licash::base::Base::new(licash::base::Parts {
                    graph: GraphTerms {
                        assert_window: quote.graph.assert_window,
                        // Its windows end before its close.
                        close_height: parts.graph.request_height + 10_000,
                        ..parts.graph.clone()
                    },
                    chain: ChainTerms {
                        work_depth: quote.chain.work_depth,
                        ..parts.chain.clone()
                    },
                    ..parts.clone()
                })
                .unwrap();
                assert_eq!(proof_blocks_of(&base), timing.proof_blocks(), "{profile}");
            }
        }
    }

    /// A lock window as long as the contracts' response window or longer
    /// is admitted, one shorter refused; the hub service's default (144)
    /// covers every network's.
    #[test]
    fn the_lock_window_must_cover_the_contracts_response_window() {
        let signet = Timing::of(ChainProfile::Core30Signet, RANGE).unwrap();
        assert!(signet.covers_locks(12).is_ok());
        assert!(signet.covers_locks(144).is_ok());
        let short = signet.covers_locks(11).unwrap_err();
        assert!(
            format!("{short}").contains("response window of 12"),
            "{short}"
        );
        // The hub service's default lock window, 144 blocks: the day a
        // hub has to respond in on Bitcoin's network, and no more.
        for profile in ChainProfile::ALL {
            let timing = Timing::of(profile, RANGE).unwrap();
            assert!(timing.covers_locks(144).is_ok(), "{profile}");
        }
        let mainnet = Timing::of(ChainProfile::Core30Mainnet, RANGE).unwrap();
        assert!(mainnet.covers_locks(143).is_err());
    }
}
