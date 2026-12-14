// What the wallet answers, as its Rust types serialize (licash-mobile's
// records and enums, and licash-desktop's State): snake_case fields,
// enums as snake_case strings, data enums tagged by `type`. Checked
// against JSON the Rust side writes (test/fixtures).

export type Network = "bitcoin" | "signet" | "mutinynet" | "regtest";

export type Kind =
  | "sent"
  | "received"
  | "moved"
  | "onchain"
  | "lightning"
  | "invoice"
  | "payout"
  | "contract"
  | "swap"
  | "refreshed"
  | "funded"
  | "closed"
  | "sent_onchain"
  | "bearer"
  | "sent_to_self"
  | "dust_donation";

export type Stage = "done" | "pending" | "failed";

export interface Scan {
  from: number;
  next: number;
  height: number;
  tweaks: boolean;
  found: number;
  found_value: number;
}

export interface Activity {
  id: string;
  kind: Kind;
  state: Stage;
  amount_msat: number;
  fee_msat: number;
  detail: string;
  at: number | null;
  memo: string | null;
  from: string | null;
  code: string | null;
  to?: string | null;
}

/** How automatic backups to a folder stand (Android's `AutoBackup`): where, when last written (ms) and why the last try failed. */
export interface FolderBackup {
  folder: string;
  at: number | null;
  problem: string | null;
}

/** Where the backups at one hub that keeps them stand (`hub_backup_status`); times in Unix seconds. */
export interface HubBackupStatus {
  hub: string;
  /** What the hub asks to keep an object, in sat. */
  price_sat: number;
  kept_for_days: number;
  last_written_at: number | null;
  kept_until: number | null;
  parts: number;
  last_audit_at: number | null;
  /** Whether the last check read the object back as written. */
  audit_ok: boolean | null;
  audit_reason: string | null;
  /** Why the hub was last passed over or refused a write, until one is kept. */
  last_reason: string | null;
}

/** What `restore_from_hubs` found and did: `made_at` (Unix seconds) is null where no hub kept a backup. */
export interface HubRestore {
  made_at: number | null;
  from: string | null;
  hubs: number;
  notes: number;
  balance_msat: number;
  /** The hubs of the backup not reached: looking again, once they answer, takes their notes. */
  unreachable: string[];
  problems: string[];
  /** Contracts taken from the backup's records, held at their close until the owner confirms this is the only copy in use, unless their recovery came too. */
  contracts: number;
  /** Recoveries of those contracts taken. */
  recoveries: number;
  /** Records refused, or whose body no hub gave. */
  contract_problems: string[];
}

/** One of the wallet's connections, as the Connections sheet lists it (after Android's). */
export interface Connection {
  kind: "bitcoin" | "hub" | "relays" | "tor";
  name: string;
  state: "ok" | "trying" | "down";
  /** In Android's words: "Reached", "Not answering", "None reached: …". */
  detail: string;
  /** How long it took to answer, if it did. */
  ms: number | null;
  /** The hub's URL (a hub's row only). */
  url: string | null;
}

/** Things worth `total` sat. */
export interface UpgradeCount {
  count: number;
  total: number;
}

/** What a wallet of a build before value notes holds, and so what giving its notes up keeps and gives up. */
export interface UpgradeSummary {
  network: string;
  /** Given up: its notes, by hub (`msat` as notes are counted). */
  notes: { hub: string; count: number; msat: number }[];
  /** Given up: contracts not ended. */
  contracts: UpgradeCount;
  /** Given up: what was under way. */
  payouts: number;
  deposits: number;
  owed_locks: number;
  /** Kept, sent again: transactions not in a block. */
  unconfirmed_spends: number;
  /** Kept: its coins on Bitcoin. */
  coins: UpgradeCount;
  /** Kept: its cold storage, if it has one. */
  cold: UpgradeCount | null;
  /** Giving its notes up gives up something worth something or under way: asked twice. */
  pending: boolean;
}

/** What the host or the web worker says of itself, pushed as it changes. */
export interface HostState {
  open: boolean;
  stored?: "none" | "locked" | "partial" | "open";
  network: Network | null;
  chain: string | null;
  tor: boolean;
  scan: Scan | null;
  incoming: Activity[];
  /** Where the vaults being protected stand on leaving (the desktop host only). */
  exits?: ContractExit[];
  /** Automatic backups to a folder the person chose (the desktop host only); none while off. */
  backup?: FolderBackup | null;
  /** Only what the person must act on: a connection not answering is in `connections`. */
  problem: string | null;
  /** The wallet did not open because it is of a build before value notes: what its owner may keep of it (`give_up_notes`). */
  upgrade?: UpgradeSummary | null;
  connections: Connection[];
  /** A refresh was asked and the round it asks for is not over. */
  checking: boolean;
  revision: number;
}

export interface Balance {
  notes_msat: number;
  notes_pending_msat: number;
  onchain: number;
  moving: number;
  kept: number;
  opening: number;
  covered_msat: number;
  reserved: number;
  fees: number;
  /** Of `onchain`, the coins contracts being opened will deposit: not sendable until funded. */
  opening_coins: number;
  /** On Bitcoin, coming back from contracts closed early: their fold is signed, no coin of it found yet. */
  returning: number;
}

export interface Rate {
  base_msat: number;
  ppm: number;
}

export interface Hub {
  url: string;
  fee_base_msat: number;
  fee_output_msat: number;
  silent: boolean;
  mailbox: boolean;
  lock_fee: Rate;
  refund_fee: Rate;
  /** The vaults the hub opens, as it offers them now; null if it opens none (crates/licash-api `Info::contracts`). */
  contracts: Contracts | null;
  /** Bitcoin Rune denomination for Runes-backed hubs; absent/null for standard BTC hubs. */
  rune?: RuneAsset | null;
}

/** Public Bitcoin Runes denomination advertised by a Runes-backed hub (any spec: divisibility 0..=38, exact u128 unit_subunits). */
export interface RuneAsset {
  id: string;
  spaced_rune: string;
  divisibility: number;
  symbol?: string | null;
  unit_subunits: string;
}

/**
 * The vaults a hub opens, as the wallet reads them (the core's `ContractTerms`,
 * whose every field the host sends): the least one by `cap`, `price` and `blocks`,
 * and the terms chosen within `range`, which a hub that fixes them does not say.
 */
export interface Contracts {
  /** The least of the notes at the hub one protects, in sat. */
  cap: number;
  /** What opening the least one costs, in sat, paid from a coin: its reserve and the hub's fee. */
  price: number;
  /** Blocks from opening the least one to its close. */
  blocks: number;
  mock: boolean;
  range: ContractRange | null;
  /** The most of a contract's cap the hub lends now, as it last said. */
  funds: number | null;
  /** Whether it refuses new contracts now. */
  full: boolean;
  /** The most blocks a recovery without the hub takes, its windows as it chose them; none for hubs before any did. */
  exit_blocks: number | null;
}

/** What the swap providers a hub's neighbours advertise do in one direction: how many, the most any moves and the cheapest fee for `HubWays.amount_msat`. */
export interface HubWay {
  providers: number;
  most_msat?: number;
  fee_msat?: number;
}

/** How money moves into and out of a hub, in all and by each rail. */
export interface HubWays {
  amount_msat: number;
  into: HubWay;
  out: HubWay;
  into_by: { licash: HubWay; onchain: HubWay; lightning: HubWay };
  out_by: { licash: HubWay; onchain: HubWay; lightning: HubWay };
}

export interface FoundHub {
  name: string | null;
  hub: Hub;
  ways?: HubWays | null;
}

export interface Code {
  text: string;
  qr: string;
  address: string | null;
  silent: string | null;
}

export type Scanned =
  | { type: "code"; amount_msat: number | null; notes: boolean; reference?: string; memo?: string }
  | { type: "visit"; amount_msat: number | null; reference?: string; memo?: string }
  | { type: "bitcoin"; address: string; amount: number | null }
  | { type: "payment" }
  | { type: "invoice"; amount_msat: number; description: string | null }
  | { type: "lnurl"; payee: string }
  | BearerScanned
  | BearerDropScanned;

/** What making a bearer note of an amount costs now (`quote_bearer`), and what taking it will cost its receiver. */
export interface BearerQuote {
  hub: string;
  /** Exactly what making charges, unless the wallet's notes or the hub's fees change first. */
  fee_msat: number;
  take_fee_msat: number;
}

/** A bearer note read: what taking it gives, at which hub, and whether this wallet made it. */
export interface BearerScanned {
  type: "bearer";
  id: string;
  amount_msat: number;
  hub: string;
  trusted: boolean;
  /** What taking it costs, if known. */
  fee_msat: number | null;
  made_here: boolean;
  /** Where a note of this wallet's stands. */
  state: BearerState | null;
  /** The note as read, to take. */
  text: string;
}

/** A small code read: a bearer note left encrypted on relays, not asked for yet (`scanned`). */
export interface BearerDropScanned {
  type: "bearer_drop";
  relays: string[];
  /** The code as read, to fetch the note with (`open_bearer_drop`). */
  text: string;
}

/** A bearer note's small code (`bearer_drop`): the note left encrypted on relays, and what is to be scanned or shared to fetch it. */
export interface BearerDropCode {
  text: string;
  /** The code to draw: one static frame. */
  qr: string;
  relays: string[];
  /** Seconds since the epoch: when the relays may forget it. */
  expires_at: number;
}

export type BearerState = "making" | "waiting" | "taking" | "taken_back" | "received" | "claimed" | "failed";

/** A bearer note this wallet made or took (`bearers`, `check_bearers`). */
export interface BearerItem {
  id: string;
  made: boolean;
  hub: string;
  amount_msat: number;
  state: BearerState;
  /** Only while it waits: it is money. */
  text: string | null;
  created_at: number;
  checked_at: number | null;
  settled_at: number | null;
  reason: string | null;
}

/** What `bearer_scan` made of the text of one scanned frame. */
export type ScanRead =
  | { type: "not_a_frame" }
  | { type: "progress"; percent: number }
  | { type: "complete"; text: string }
  | { type: "invalid"; reason: string };

export interface PayQuote {
  hub: string;
  amount_msat: number;
  fee_msat: number;
  swap_from: string | null;
  swapped_msat: number;
  swap_fee_msat: number;
  trusted: boolean;
  /** The code's reference: sent as the payment's note, whatever is typed. */
  reference?: string;
  /** What the code says the payment is for: shown, never sent. */
  memo?: string;
}

/** One way of paying a code: through each swap provider that could (`pay_offers`), none for a plain payment. */
export interface PayOffer {
  provider: string | null;
  provider_name: string | null;
  /** The wallet swapped through it before. */
  known: boolean;
  quote: PayQuote;
}

export interface Paid {
  id: string;
  amount_msat: number;
  hub: string;
  kept: boolean;
  delivered: boolean;
  handover: string | null;
  undelivered: string | null;
}

export interface ViaProvider {
  url: string;
  name: string | null;
  fee_msat: number;
  lock_fee_msat: number;
  refund_blocks: number;
}

export interface InvoiceQuote {
  hub: string;
  amount_msat: number;
  fee_msat: number;
  description: string | null;
  provider: ViaProvider;
}

export interface LightningInvoice {
  hash: string;
  hub: string;
  amount_msat: number;
  request: string | null;
  asks_msat: number | null;
  state: Stage;
  reason: string | null;
}

export interface LnurlPay {
  payee: string;
  min_msat: number;
  max_msat: number;
  description: string | null;
  callback: string;
  metadata: string;
}

export interface PayoutQuote {
  address: string;
  amount: number;
  fee_msat: number;
  provider_fee_msat: number;
  claim_fee: number;
  lock_fee_msat: number;
  /** The least the address gets, in sat, should fees spike before the claim confirms. */
  least_amount: number;
  hub: string;
  provider: string;
  provider_name: string | null;
  depth: number;
}

/** What a payout may be right now, in sat reaching its address: both ends paid out (`payout_range`). */
export interface PayoutRange {
  least: number;
  most: number;
}

/** A call refused or failed: the wallet's error, tagged by kind. */
export interface Failure {
  kind: string;
  message: string;
  [field: string]: unknown;
}

// ---- Everyday: contacts, holdings, stats, fees, notes ----

export interface Contact {
  name: string;
  code: string;
}

export interface Holding {
  hub: string;
  available_msat: number;
  pending_msat: number;
}

export interface Notes {
  hub: string;
  amount_msat: number;
  /** Whether the hub knows its amount: the wallet pays it to itself (refreshes it) next time. */
  known_to_hub: boolean;
}

export type Flow =
  | "received"
  | "sent"
  | "moved"
  | "refreshed"
  | "protection";

export type Way = "licash" | "lightning" | "bitcoin";

export interface StatEvent {
  id: string;
  flow: Flow;
  way: Way;
  state: Stage;
  at: number | null;
  took: number | null;
  amount_msat: number;
  fee_msat: number;
  hub_fee_msat: number | null;
  provider_fee_msat: number | null;
  network_fee_msat: number | null;
}

export interface Stats {
  events: StatEvent[];
}

export interface HubAmount {
  hub: string;
  amount_msat: number;
}

export interface BalancePoint {
  at: number;
  licash_msat: number;
  bitcoin_msat: number;
  hubs: HubAmount[];
}

export interface BalanceSample {
  at: number;
  balance: Balance;
}

export interface Fees {
  spend: Rate;
  lock: Rate;
  refund: Rate;
  output_msat: number;
}

export interface FeesRaised {
  hub: string;
  charged: Fees;
  agreed: Fees;
}

export interface ExtraCode {
  index: number;
  label: string;
  created_at: number;
  code: Code | null;
  received_msat: number;
  payments: number;
  fees_msat: number;
}

export interface DonationAddress {
  lnurl: string;
  address: string | null;
  provider: string;
  name: string | null;
  fee_base_msat: number;
  fee_ppm: number;
  min_msat: number;
  max_msat: number;
  stocked: boolean;
  reachable: boolean;
  name_fee_msat: number;
}

export interface MoveQuote {
  from: string;
  to: string;
  amount_msat: number;
  fee_msat: number;
  lock_fee_msat: number;
  margin: number;
  provider: string;
  provider_name: string | null;
}

export interface TorStatus {
  percent: number;
  ready: boolean;
  summary: string;
  blocked: string | null;
}

export interface FrozenHub {
  hub: string;
  pairing: string;
  frozen_at: number;
}

export interface HubExport {
  hub: string;
  export: string;
  notes: number;
  amount_msat: number;
  locks: number;
  locked_msat: number;
}

// ---- Vaults (contracts) ----

export type ContractState =
  | { type: "opening" }
  | { type: "confirming" }
  | { type: "protecting" }
  | { type: "ending" }
  | { type: "closed" }
  | { type: "failed"; reason: string };

export type OpeningStep =
  | { type: "terms" }
  /** `total` parts to garble and `done` of them: 0 of 0 where they are not counted (the native wallets, the browser's fallback, before the terms are known). Older cores say neither. */
  | { type: "preparing"; seconds: number; done?: number; total?: number }
  | { type: "choosing" }
  | { type: "uploading" }
  | { type: "signatures" }
  | { type: "signing" }
  | { type: "confirming"; confirmations: number };

export interface Transfer {
  bytes: number;
  seconds: number;
  expected: number;
  /** Whether the hub said how much: if not, `expected` is the core's guess, no knowledge. */
  expected_known: boolean;
}

export interface Contract {
  id: string;
  hub: string;
  state: ContractState;
  mock: boolean;
  cap: number;
  covers_msat: number;
  price: number;
  reserve: number | null;
  funded: number;
  funded_received: boolean;
  paid_from: number;
  protects_until: number;
  /** The last block a payment at its hub is as long as usual: renew by it; 0 unless it protects (Contract::renew_by). */
  renew_by: number;
  closes_at: number;
  funding: string | null;
  created_at: number;
  step: OpeningStep | null;
  transfer: Transfer | null;
  /** About how long setting it up takes still, in seconds, at least 1; 0 unless it is opening or confirming (Contract::seconds_left). */
  seconds_left?: number;
  /** How far setting it up is, in thousandths, by the same estimate (Contract::progress). */
  progress?: number;
  /** Its funding has waited on a block longer than a block takes: say "any minute", not a figure (Contract::overdue). */
  overdue?: boolean;
}

export interface ContractRange {
  min_cap: number;
  max_cap: number;
  min_blocks: number;
  max_blocks: number;
  per_coin: number;
  reserve: number;
  fee: number;
  ppm_year: number;
  ppm_year_funded: number;
  year_blocks: number;
}

/** What opening a contract costs besides its holder's reserve, itemized (the host's `contract_fee`). */
export interface ContractFee {
  opening: number;
  interest: number;
  interest_funded: number;
}

/** The contract a coin pays for whole: its cap and her part of it (the host's `contract_fit`). */
export interface ContractFit {
  cap: number;
  funded: number;
}

export interface DepositCoin {
  outpoint: string;
  value: number;
}

export interface ContractQuote {
  hub: string;
  price: number;
  cap: number;
  blocks: number;
  protects_for: number;
  mock: boolean;
  coin: number | null;
  download: number;
  range: ContractRange | null;
  after_assert: number;
  /** Blocks of a contract's length that are no use for payments: it is of use for `blocks` less these. */
  lost_blocks: number;
  coins: DepositCoin[];
  suggested_cap: number;
  suggested_blocks: number;
  dust: number;
  exit_blocks: number;
  /** Of `coins`, those a contract costs more than half of (Home's `costly`): none is recommended to open with. */
  costly: string[];
}

export type NoOffer =
  | { type: "no_coin" }
  | { type: "no_hub" }
  | { type: "busy"; hub: string; closing: boolean }
  | { type: "too_little" }
  | { type: "costly" }
  | { type: "no_fit" }
  | { type: "unanswered"; hub: string }
  | { type: "too_short" };

export type ContractOffer =
  | { type: "quoted"; quote: ContractQuote }
  | { type: "not_offered"; why: NoOffer };

export interface ContractInspection {
  address: string;
  locked: number;
  payout_pool: number;
  holder_reserve: number;
  hub_reserve: number;
  claim_limit: number;
  note_limit: number;
  keyset: string;
  graph_version: number;
  program: string;
  /** What a claim through a dispute is paid in, in sat: the payout's unit, its smallest output and its output beyond the binary ones. Absent from an older host. */
  payout_unit?: number;
  smallest_output?: number;
  extra_output?: number;
}

export interface PaidContractQuote {
  hub: string;
  blocks: number;
  least: number | null;
  value: number;
  price: number;
  cap: number;
  funded: number;
  payout: PayoutQuote;
}

export interface PaidContract {
  ticket: string;
  hub: string;
  value: number;
}

export type FeeCheck = "unchecked" | "enough" | "tight" | "insufficient";

export interface ForceCloseFees {
  minimum_rate: number | null;
  hour_rate: number | null;
  publication_rate: number;
  publication: FeeCheck;
  challenge_rate: number;
  challenge: FeeCheck;
  challenge_shortfall: number | null;
}

export type RecoveryStage =
  | "folding"
  | "claimed"
  | "requesting"
  | "requested"
  | "timing_out"
  | "sweeping"
  | "done"
  | "answered"
  | "lost"
  | "asserted"
  | "challenging"
  | "challenged"
  | "paid";

export interface Recovery {
  id: string;
  stage: RecoveryStage;
  irrevocable: boolean;
  claimed: number;
  notes: number;
  request: string | null;
  publication: string | null;
  timeout: string | null;
  sweep: string | null;
  next_at: number | null;
  error: string | null;
  response: string | null;
  deadline: number | null;
  proved: boolean;
  assertion: string | null;
  payout: string | null;
  corrected: number | null;
  received: number | null;
  fold: string | null;
  fee_capped: boolean;
  /** What a forced close just made says of its time, absent for one listed: the last block its request may confirm in, the blocks left to it, the last block of its planned margin, and whether the chain is past it. */
  request_deadline?: number | null;
  request_blocks_left?: number | null;
  safe_margin_ends?: number | null;
  past_safe_margin?: boolean;
  steps: RecoveryStep[];
  /** Her reserve in its contract, in sat: 0 where it holds none of hers (her own coins pay its fees), null where not known (`Contract.reserve`); absent of an older core, as not known. */
  reserve?: number | null;
}

export type RecoveryStepKind =
  | "claimed"
  | "request"
  | "publication"
  | "answer_window"
  | "answer"
  | "contest"
  | "proof"
  | "bad_proof"
  | "challenge"
  | "payback"
  | "payout"
  | "sweep"
  | "fold"
  | "lost";

export type StepMark = "done" | "now" | "next";

/** One step of a recovery's timeline, along the path it takes. */
export interface RecoveryStep {
  kind: RecoveryStepKind;
  mark: StepMark;
  txid: string | null;
  height: number | null;
  by: number | null;
  amount: number | null;
}

export interface DisputeTrial {
  dispute: boolean;
  overclaim: boolean;
  contest_anyway: boolean;
}

export interface ContractSafety {
  request_by: number | null;
  assert_height: number;
  response_window: number;
  exit_margin: number;
  timeout_slack: number;
  challenge_window: number;
  exit_blocks: number;
}

export interface ExitConsent {
  address: string;
  exit_margin: number;
  given_at: number;
}

export type ExitStep =
  | "waiting"
  | "covered"
  | "needs_consent"
  | "never_fitted"
  | "cashing_out"
  | "paying"
  | "folding"
  | "force_closing";

export interface ContractExit {
  id: string;
  hub: string;
  step: ExitStep;
  cash_at: number;
  force_at: number;
  uncovered: number;
  error: string | null;
  owed: number;
  /** Her reserve in its contract, in sat: 0 where it holds none of hers, null where not known (`Contract.reserve`); absent of an older core, as not known. */
  reserve?: number | null;
}

// ---- Cold storage ----

/** How withdrawals to cold storage vary, in sat and seconds: null bounds are open. `ceiling` is what may sit unprotected before waiting is skipped. */
export interface ColdPrivacySettings {
  min_delay_secs: number | null;
  max_delay_secs: number | null;
  min_amount: number | null;
  max_amount: number | null;
  ceiling: number;
}

/** The next withdrawal drawn: when (unix seconds) and how much, null for all but what is kept. */
export interface ColdPlanned {
  due_at: number;
  amount: number | null;
}

export interface ColdStorage {
  key: string;
  script: string;
  threshold: number;
  keep: number;
  max_fee_percent: number;
  birthday: number;
  scanned: number | null;
  balance: number;
  coins: number;
  next: string;
  pending: string | null;
  privacy: ColdPrivacySettings | null;
  plan: ColdPlanned | null;
}

// ---- Backups: files go in and out as base64, never as paths ----

export interface FolderFile {
  name: string;
  bytes: number | null;
}

/** A file of a backup, its bytes base64. */
export interface Staged {
  name: string;
  base64: string;
}

export interface BackupRun {
  folder: string;
  generation: number;
  write: string[];
  delete: string[];
}

export type BackupStep =
  | { type: "unchanged" }
  | { type: "busy" }
  | { type: "write"; run: BackupRun };

/** The newest backup `find_backup` found that restores whole. */
export interface BackupFound {
  generation: number;
  made_at: number;
  newer_unusable: number;
  writers: number;
}

export interface PreparedBackup {
  step: BackupStep;
  files: Staged[];
}

export interface StateBundle {
  name: string;
  base64: string;
}

// ---- Bridges (connected apps) ----

export type BudgetPeriod = "daily" | "weekly" | "monthly" | "yearly" | "never";

export interface TopUpRules {
  below_msat: number;
  up_to_msat: number;
  daily_msat: number;
  max_fee_msat: number | null;
}

export interface Bridge {
  url: string;
  name: string | null;
  hub: string;
  open: boolean;
  max_balance_msat: number | null;
  max_payment_msat: number | null;
  addresses: boolean;
  rules: TopUpRules | null;
  created_at: number;
}

export interface BridgeApp {
  key: string;
  name: string;
  pay: boolean;
  receive: boolean;
  max_payment_msat: number | null;
  budget_msat: number | null;
  period: BudgetPeriod | null;
  spent_msat: number;
  expires_at: number | null;
  revoked: boolean;
  created_at: number;
}

/** A balance too small to pay out at all, which can only be donated to the hub or the bridge's operator (the core's `dust`). */
export interface Dust {
  place: "hub" | "bridge";
  url: string;
  name: string;
  amount_msat: number;
}

export interface BridgeLine {
  incoming: boolean;
  state: Stage;
  amount_msat: number;
  fee_msat: number;
  app: string | null;
  description: string | null;
  created_at: number;
  settled_at: number | null;
  dust_donation: boolean;
}

export interface BridgeAccount {
  balance_msat: number;
  reserved_msat: number;
  apps: BridgeApp[];
  activity: BridgeLine[];
  lightning_address: string | null;
  zap_key: string | null;
  withdrawable_msat: number | null;
  dust_msat: number | null;
}

export interface AppTerms {
  name: string;
  pay: boolean;
  receive: boolean;
  max_payment_msat: number | null;
  budget_msat: number | null;
  period: BudgetPeriod;
  expires_at: number | null;
}

export interface ConnectedApp {
  uri: string;
  app: BridgeApp;
}

export interface BridgeTopUp {
  url: string;
  credits_msat: number;
  error: string | null;
}

export interface ImportedNotes {
  source: string;
  added: number;
  amount_msat: number;
  known: number;
  unknown: number;
  locks: number;
  locked_msat: number;
}

export interface ExportedNotes {
  imported: ImportedNotes;
  export: string;
}

export interface ImportSource {
  source: string;
  notes: number;
  amount_msat: number;
  claimed: number;
  dropped: number;
  locks: number;
  locked_msat: number;
}

// ---- Added by the Settings pages ----

/** What `find_hubs` answers: those answering, and how many others did not. */
export interface HubsFound {
  hubs: FoundHub[];
  silent: number;
  silent_onion: number;
}

// ---- One line of the history: its details and its notes ----

/** A transaction on Bitcoin, as far as the wallet looked. */
export interface Onchain {
  txid: string;
  fee: number | null;
  height: number | null;
  confirmations: number;
}

export type LockStep = "requested" | "locked" | "paid" | "refunded" | "abandoned";

/** How far a payout has come, step by step. */
export interface PayoutSteps {
  lock: LockStep | null;
  lock_expiry: number | null;
  timeout: number | null;
  claim_by: number | null;
  coin: string | null;
  coin_height: number | null;
  claim: string | null;
  claim_height: number | null;
  depth: number;
  tip: number;
}

/** More of one line of the history (`details`), tagged by `type`. */
export type Details =
  | { type: "notes"; hub: string }
  | {
      type: "moved";
      hub: string;
      hash: string;
      provider: string | null;
      pays: number | null;
      address: string | null;
      payment: Onchain | null;
      depth: number | null;
      fund_by: number | null;
      timeout: number | null;
      refund: string | null;
      /** What the refund paid the wallet, once seen. */
      came_back: number | null;
      /** While a failed move's payment waits to be taken back, the blocks left. */
      refund_blocks: number | null;
      /** Its hub or provider last did not answer, or refused to claim its coin. */
      waiting: boolean;
    }
  | {
      type: "lightning";
      hub: string;
      invoice: string;
      preimage: string | null;
      failure: string | null;
      provider: string;
      expiry: number | null;
      refund_blocks: number | null;
    }
  | { type: "invoice"; hub: string; invoice: string | null; asks_msat: number | null; failure: string | null }
  | {
      type: "swap";
      from: string;
      to: string;
      provider: string;
      lock: string | null;
      theirs: string | null;
      failure: string | null;
      provider_fee_msat: number;
      lock_fee_msat: number;
      expiry: number | null;
    }
  | {
      type: "payout";
      hub: string;
      provider: string;
      address: string;
      coin: string | null;
      claim: string | null;
      failure: string | null;
      progress: PayoutSteps;
      provider_fee_msat: number;
      /** In sat: the claim's confirmed fee when `settlement_known`, else its quote. */
      claim_fee: number;
      lock_fee_msat: number;
      /** In sat: what was quoted before the payout was made. Absent from older hosts. */
      quoted_amount?: number;
      /** In sat: the claim fee as quoted. Absent from older hosts. */
      quoted_claim_fee?: number;
      /** Whether the amount and fees are the confirmed ones, not the quote. Absent from older hosts: not known. */
      settlement_known?: boolean;
    }
  | { type: "contract"; hub: string; funding: string | null }
  /** `sent_by`: the transaction of the send that spent it, present only for a coin that was sent. */
  | { type: "coin"; tx: Onchain; vout: number; change: boolean; moving: string | null; sent_by?: string; contract?: boolean }
  /** A coin sent whole to the address `to`: its transaction. */
  | { type: "sent_onchain"; to: string; tx: Onchain };

export interface NoteLine {
  id: string;
  hub: string;
  amount_msat: number;
  made_by: string;
  made_by_itself: boolean;
  spent_by: string | null;
  /** Whether its hub knows its amount: it was issued in public. */
  known_to_hub: boolean;
  /** Spent by a copy of the wallet, as its hub showed: never here. */
  gone: boolean;
  /** When the wallet got it, in seconds since the Unix epoch. */
  added_at: number;
}

export interface NotesOf {
  spent: NoteLine[];
  made: NoteLine[];
  paid: { to: "payee" | "itself" | "hub" | "kept"; hub: string; amount_msat: number }[];
}

// ---- What the desktop host keeps (U9) ----

/** The bytes the desktop host keeps, by what keeps them (`storage`). */
export interface Storage {
  total: number;
  wallet: number;
  tor: number;
  logs: number;
}

/** A coin paid on Bitcoin that can be sent whole (`sendable_coins`, `SendableCoin`): `coin` is `txid:vout`, `value` in sat, `height` the block it is in. */
export interface SendableCoin {
  coin: string;
  value: number;
  height: number;
  /** The coin held back to pay a forced close's fees while a contract runs: still sendable, but warned about. */
  fee_coin: boolean;
}

/** What sending a coin whole to an address pays and costs (`coin_send_quote`): `pays` and `fee` in sat, `pays` + `fee` the coin's value. */
export interface CoinSendQuote {
  to: string;
  pays: number;
  fee: number;
  fee_rate: number;
}

/** What speeding up a pending send or a refund on its way costs (`speed_up_quote`), in sat: `amount` arrives after `fee`, the total fee once sped up, which `paid_fee` is now; `fee_rate` in sat/vB is what `speed_up` is asked at. */
export interface SpeedUpQuote {
  amount: number;
  fee: number;
  paid_fee: number;
  fee_rate: number;
}

/** A coin sent (`send_coin`): `sent` false while the network has not taken it, which the wallet's rounds keep trying. */
export interface CoinSent {
  txid: string;
  sent: boolean;
}
