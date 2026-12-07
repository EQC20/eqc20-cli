// EQC-20 V1.1 ACID SQLite State Store + Synchronized RAM Cache + UndoLog Persistence

import { AsyncLocalStorage } from "node:async_hooks";
import { DatabaseSync, type StatementSync } from "node:sqlite";
import type {
  MarketOrderRecord,
  MarketOrderStatus,
  StateSnapshot,
  StoredBlockHeader,
  TokenRecord,
  TxSettlementRecord,
  UndoEntry,
} from "./types.ts";

export interface MarketActivityItem {
  kind: "LIST" | "SALE" | "CANCEL";
  orderId: string;
  tick: string;
  amt: bigint;
  priceWei: bigint;
  seller: string;
  buyer?: string;
  blockNumber: bigint;
  transactionIndex: number;
  txHash: string;
  timestamp: number;
}

export interface BlockAtomicMutations {
  newTokens: TokenRecord[];
  updatedMinted: Array<{ tick: string; minted: bigint }>;
  updatedBalances: Array<{ tick: string; address: string; balance: bigint }>;
  upsertedOrders?: MarketOrderRecord[];
  undoEntries: UndoEntry[];
  settlements: TxSettlementRecord[];
}

interface RawSettlementRow {
  block_number: number | bigint;
  tx_index: number;
  log_index: number;
  tx_hash: string;
  from_addr: string | null;
  to_addr: string | null;
  op: "deploy" | "mint" | "transfer" | "list" | "unlist" | "buy" | null;
  tick: string | null;
  requested_amt: string | null;
  applied: number;
  stage: TxSettlementRecord["stage"];
  outcome: TxSettlementRecord["outcome"];
  credited_amt: string | null;
  clamped: number | null;
  order_id: string | null;
  price_wei: string | null;
}

function mapRawSettlementRow(r: RawSettlementRow): TxSettlementRecord {
  const logIdx = Number(r.log_index ?? -1);
  return {
    blockNumber: BigInt(r.block_number),
    transactionIndex: Number(r.tx_index),
    ...(logIdx >= 0 ? { logIndex: logIdx } : {}),
    txHash: r.tx_hash,
    from: r.from_addr ?? undefined,
    to: r.to_addr ?? undefined,
    op: r.op,
    tick: r.tick,
    requestedAmt: r.requested_amt ?? undefined,
    applied: r.applied === 1,
    stage: r.stage,
    outcome: r.outcome,
    creditedAmt: r.credited_amt ?? undefined,
    clamped: r.clamped === null ? undefined : r.clamped === 1,
    orderId: r.order_id ?? undefined,
    priceWei: r.price_wei ?? undefined,
  };
}

function sanitizeQueryLimit(raw: number | undefined, fallback: number, max = 10_000): number {
  if (raw === undefined || !Number.isFinite(raw)) return fallback;
  return Math.min(max, Math.max(0, Math.trunc(raw)));
}

/**
 * O(delta) copy-on-write undo overlay for uncommitted batches & reorgs.
 * Never copies unchanged historical blocks, balances, or settlement rows.
 */
interface CommittedOverlay {
  tip: StoredBlockHeader | null;
  earliestNumber: bigint | null;
  blockCount: number;
  totalSettlements: number;
  appliedSettlements: number;
  survivingMaxBlock: bigint | null;
  origBlocksByNumber: Map<bigint, StoredBlockHeader | null>;
  origBlocksByHash: Map<string, StoredBlockHeader | null>;
  origTokens: Map<string, TokenRecord | null>;
  origBalances: Map<string, Map<string, bigint | null>>;
  origBalanceTicks: Set<string>;
  origOrders: Map<string, MarketOrderRecord | null>;
  rolledBackSettlements: TxSettlementRecord[];
}

export class SqliteStateStore {
  readonly chainId: bigint;
  readonly undoRetentionBlocks: number;
  private readonly db: DatabaseSync;
  private readonly persistSettlements: boolean;

  // Sub-microsecond O(1) RAM caches kept strictly synchronized with SQLite ACID commits
  private readonly blocksByNumber = new Map<bigint, StoredBlockHeader>();
  private readonly blocksByHash = new Map<string, StoredBlockHeader>();
  private readonly tokens = new Map<string, TokenRecord>();
  private readonly balances = new Map<string, Map<string, bigint>>();
  private readonly sortedHoldersCache = new Map<string, Array<{ address: string; balance: bigint }>>();
  private readonly marketOrders = new Map<string, MarketOrderRecord>();
  private tip: StoredBlockHeader | null = null;
  private totalSettlementsCount = 0;
  private appliedSettlementsCount = 0;
  private closed = false;

  // Re-entrant write serialization + O(delta) MVCC snapshot isolation for concurrent readers
  private readonly batchContext = new AsyncLocalStorage<boolean>();
  private writeChain: Promise<void> = Promise.resolve();
  private multiStepBatchDepth = 0;
  private committedOverlay: CommittedOverlay | null = null;

  // Cached hot-path SQLite prepared statements (compiled once per connection)
  private readonly stmtInsertBlock: StatementSync;
  private readonly stmtInsertToken: StatementSync;
  private readonly stmtUpdateMinted: StatementSync;
  private readonly stmtUpsertBalance: StatementSync;
  private readonly stmtDeleteBalance: StatementSync;
  private readonly stmtInsertUndo: StatementSync;
  private readonly stmtPruneUndo: StatementSync;
  private readonly stmtInsertSettlement: StatementSync;
  private readonly stmtRecentBlocks: StatementSync;
  private readonly stmtUpsertMarketOrder: StatementSync;
  private readonly stmtDeleteMarketOrder: StatementSync;

  constructor(options: {
    dbPath?: string;
    chainId: bigint | number;
    persistSettlements?: boolean;
    undoRetentionBlocks?: number;
  }) {
    this.chainId = BigInt(options.chainId);
    this.persistSettlements = options.persistSettlements ?? true;
    this.undoRetentionBlocks =
      options.undoRetentionBlocks !== undefined
        ? Math.max(0, Math.trunc(options.undoRetentionBlocks))
        : 2000;
    this.db = new DatabaseSync(options.dbPath ?? ":memory:");

    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blocks (
        number INTEGER PRIMARY KEY,
        hash TEXT NOT NULL UNIQUE,
        parent_hash TEXT NOT NULL,
        timestamp INTEGER NOT NULL,
        tx_count INTEGER NOT NULL,
        applied_count INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tokens (
        tick TEXT PRIMARY KEY,
        max_supply TEXT NOT NULL,
        lim TEXT NOT NULL,
        minted TEXT NOT NULL,
        ppm INTEGER NOT NULL,
        drift INTEGER NOT NULL,
        delay INTEGER NOT NULL,
        deploy_tx_hash TEXT NOT NULL,
        deploy_block_hash TEXT NOT NULL,
        deploy_block_number INTEGER NOT NULL,
        start_block INTEGER NOT NULL,
        deployer TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS balances (
        tick TEXT NOT NULL,
        address TEXT NOT NULL,
        balance TEXT NOT NULL,
        PRIMARY KEY (tick, address)
      );

      CREATE TABLE IF NOT EXISTS undo_logs (
        block_number INTEGER NOT NULL,
        seq INTEGER NOT NULL,
        kind TEXT NOT NULL,
        tick TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        PRIMARY KEY (block_number, seq)
      );

      CREATE TABLE IF NOT EXISTS settlements (
        block_number INTEGER NOT NULL,
        tx_index INTEGER NOT NULL,
        log_index INTEGER NOT NULL DEFAULT -1,
        tx_hash TEXT NOT NULL,
        from_addr TEXT,
        to_addr TEXT,
        op TEXT,
        tick TEXT,
        requested_amt TEXT,
        applied INTEGER NOT NULL,
        stage TEXT NOT NULL,
        outcome TEXT NOT NULL,
        credited_amt TEXT,
        clamped INTEGER,
        order_id TEXT,
        price_wei TEXT,
        PRIMARY KEY (block_number, tx_index, log_index)
      );

      CREATE TABLE IF NOT EXISTS market_orders (
        id TEXT PRIMARY KEY,
        tick TEXT NOT NULL,
        seller TEXT NOT NULL,
        amt TEXT NOT NULL,
        price_wei TEXT NOT NULL,
        status TEXT NOT NULL,
        listed_block INTEGER NOT NULL,
        listed_tx_hash TEXT NOT NULL,
        listed_tx_index INTEGER NOT NULL,
        listed_timestamp INTEGER NOT NULL,
        buyer TEXT,
        closed_block INTEGER,
        closed_tx_hash TEXT,
        closed_tx_index INTEGER,
        closed_timestamp INTEGER
      );

      CREATE INDEX IF NOT EXISTS idx_market_orders_tick_status
        ON market_orders (tick, status);
      CREATE INDEX IF NOT EXISTS idx_market_orders_seller
        ON market_orders (seller, status);
    `);

    // Backwards-compatible migration for existing SQLite databases created before order_id/price_wei/log_index
    const settlementCols = new Set(
      (this.db.prepare("PRAGMA table_info(settlements)").all() as Array<{ name: string }>).map(
        (c) => c.name
      )
    );
    if (!settlementCols.has("order_id")) {
      this.db.exec("ALTER TABLE settlements ADD COLUMN order_id TEXT");
    }
    if (!settlementCols.has("price_wei")) {
      this.db.exec("ALTER TABLE settlements ADD COLUMN price_wei TEXT");
    }
    if (!settlementCols.has("log_index")) {
      this.db.exec(`
        BEGIN IMMEDIATE;
        DROP INDEX IF EXISTS idx_settlements_from;
        DROP INDEX IF EXISTS idx_settlements_to;
        DROP INDEX IF EXISTS idx_settlements_tick;
        ALTER TABLE settlements RENAME TO settlements_legacy_v1;
        CREATE TABLE settlements (
          block_number INTEGER NOT NULL,
          tx_index INTEGER NOT NULL,
          log_index INTEGER NOT NULL DEFAULT -1,
          tx_hash TEXT NOT NULL,
          from_addr TEXT,
          to_addr TEXT,
          op TEXT,
          tick TEXT,
          requested_amt TEXT,
          applied INTEGER NOT NULL,
          stage TEXT NOT NULL,
          outcome TEXT NOT NULL,
          credited_amt TEXT,
          clamped INTEGER,
          order_id TEXT,
          price_wei TEXT,
          PRIMARY KEY (block_number, tx_index, log_index)
        );
        INSERT INTO settlements (
          block_number, tx_index, log_index, tx_hash, from_addr, to_addr, op, tick,
          requested_amt, applied, stage, outcome, credited_amt, clamped, order_id, price_wei
        )
        SELECT
          block_number, tx_index, -1, tx_hash, from_addr, to_addr, op, tick,
          requested_amt, applied, stage, outcome, credited_amt, clamped, order_id, price_wei
        FROM settlements_legacy_v1;
        DROP TABLE settlements_legacy_v1;
        COMMIT;
      `);
    }
    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_settlements_from
        ON settlements (from_addr, block_number DESC, tx_index DESC, log_index DESC);
      CREATE INDEX IF NOT EXISTS idx_settlements_to
        ON settlements (to_addr, block_number DESC, tx_index DESC, log_index DESC);
      CREATE INDEX IF NOT EXISTS idx_settlements_tick
        ON settlements (tick, block_number DESC, tx_index DESC, log_index DESC);
    `);

    this.stmtInsertBlock = this.db.prepare(
      `INSERT INTO blocks (number, hash, parent_hash, timestamp, tx_count, applied_count)
       VALUES (?, ?, ?, ?, ?, ?)`
    );
    this.stmtInsertToken = this.db.prepare(
      `INSERT INTO tokens (
         tick, max_supply, lim, minted, ppm, drift, delay,
         deploy_tx_hash, deploy_block_hash, deploy_block_number, start_block, deployer
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    this.stmtUpdateMinted = this.db.prepare(
      `UPDATE tokens SET minted = ? WHERE tick = ?`
    );
    this.stmtUpsertBalance = this.db.prepare(
      `INSERT INTO balances (tick, address, balance)
       VALUES (?, ?, ?)
       ON CONFLICT(tick, address) DO UPDATE SET balance = excluded.balance`
    );
    this.stmtDeleteBalance = this.db.prepare(
      `DELETE FROM balances WHERE tick = ? AND address = ?`
    );
    this.stmtInsertUndo = this.db.prepare(
      `INSERT INTO undo_logs (block_number, seq, kind, tick, payload_json)
       VALUES (?, ?, ?, ?, ?)`
    );
    this.stmtPruneUndo = this.db.prepare(
      `DELETE FROM undo_logs WHERE block_number <= ?`
    );
    this.stmtInsertSettlement = this.db.prepare(
      `INSERT INTO settlements (
         block_number, tx_index, log_index, tx_hash, from_addr, to_addr, op, tick, requested_amt, applied, stage, outcome, credited_amt, clamped, order_id, price_wei
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    this.stmtRecentBlocks = this.db.prepare(
      "SELECT number, hash, parent_hash, timestamp, tx_count, applied_count FROM blocks ORDER BY number DESC LIMIT ?"
    );
    this.stmtUpsertMarketOrder = this.db.prepare(
      `INSERT INTO market_orders (
         id, tick, seller, amt, price_wei, status,
         listed_block, listed_tx_hash, listed_tx_index, listed_timestamp,
         buyer, closed_block, closed_tx_hash, closed_tx_index, closed_timestamp
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         status = excluded.status,
         buyer = excluded.buyer,
         closed_block = excluded.closed_block,
         closed_tx_hash = excluded.closed_tx_hash,
         closed_tx_index = excluded.closed_tx_index,
         closed_timestamp = excluded.closed_timestamp`
    );
    this.stmtDeleteMarketOrder = this.db.prepare("DELETE FROM market_orders WHERE id = ?");

    this.verifyOrInitializeMeta();
    this.hydrateCacheFromSqlite();
  }

  private verifyOrInitializeMeta(): void {
    const row = this.db
      .prepare("SELECT value FROM meta WHERE key = 'chain_id'")
      .get() as { value: string } | undefined;

    if (!row) {
      this.db
        .prepare("INSERT INTO meta (key, value) VALUES ('chain_id', ?)")
        .run(this.chainId.toString());
    } else if (BigInt(row.value) !== this.chainId) {
      this.db.close();
      throw new Error(
        `Database chainId mismatch: persisted=${row.value}, requested=${this.chainId.toString()}`
      );
    }
  }

  private hydrateCacheFromSqlite(): void {
    this.blocksByNumber.clear();
    this.blocksByHash.clear();
    this.tokens.clear();
    this.balances.clear();
    this.sortedHoldersCache.clear();
    this.marketOrders.clear();
    this.tip = null;

    const blockRows = this.db
      .prepare(
        "SELECT number, hash, parent_hash, timestamp, tx_count, applied_count FROM blocks ORDER BY number ASC"
      )
      .all() as Array<{
      number: number | bigint;
      hash: string;
      parent_hash: string;
      timestamp: number;
      tx_count: number;
      applied_count: number;
    }>;

    for (const r of blockRows) {
      const hdr: StoredBlockHeader = {
        number: BigInt(r.number),
        hash: r.hash,
        parentHash: r.parent_hash,
        timestamp: Number(r.timestamp),
        txCount: Number(r.tx_count),
        appliedCount: Number(r.applied_count),
      };
      this.blocksByNumber.set(hdr.number, hdr);
      this.blocksByHash.set(hdr.hash, hdr);
      this.tip = hdr;
    }

    const tokenRows = this.db
      .prepare(
        `SELECT tick, max_supply, lim, minted, ppm, drift, delay,
                deploy_tx_hash, deploy_block_hash, deploy_block_number, start_block, deployer
         FROM tokens`
      )
      .all() as Array<{
      tick: string;
      max_supply: string;
      lim: string;
      minted: string;
      ppm: number;
      drift: number;
      delay: number;
      deploy_tx_hash: string;
      deploy_block_hash: string;
      deploy_block_number: number | bigint;
      start_block: number | bigint;
      deployer: string;
    }>;

    for (const t of tokenRows) {
      this.tokens.set(t.tick, {
        tick: t.tick,
        max: BigInt(t.max_supply),
        lim: BigInt(t.lim),
        minted: BigInt(t.minted),
        ppm: Number(t.ppm),
        drift: Number(t.drift),
        delay: Number(t.delay),
        deployTxHash: t.deploy_tx_hash,
        deployBlockHash: t.deploy_block_hash,
        deployBlockNumber: BigInt(t.deploy_block_number),
        startBlock: BigInt(t.start_block),
        deployer: t.deployer,
      });
    }

    const balRows = this.db
      .prepare("SELECT tick, address, balance FROM balances")
      .all() as Array<{ tick: string; address: string; balance: string }>;

    for (const b of balRows) {
      const amt = BigInt(b.balance);
      if (amt > 0n) {
        this.setCachedBalance(b.tick, b.address, amt);
      }
    }

    const totals = this.db
      .prepare("SELECT COUNT(*) AS total, COALESCE(SUM(applied), 0) AS applied FROM settlements")
      .get() as { total: number; applied: number };
    this.totalSettlementsCount = Number(totals.total);
    this.appliedSettlementsCount = Number(totals.applied);

    const orderRows = this.db
      .prepare(
        `SELECT id, tick, seller, amt, price_wei, status,
                listed_block, listed_tx_hash, listed_tx_index, listed_timestamp,
                buyer, closed_block, closed_tx_hash, closed_tx_index, closed_timestamp
         FROM market_orders`
      )
      .all() as Array<{
      id: string;
      tick: string;
      seller: string;
      amt: string;
      price_wei: string;
      status: MarketOrderStatus;
      listed_block: number | bigint;
      listed_tx_hash: string;
      listed_tx_index: number;
      listed_timestamp: number;
      buyer: string | null;
      closed_block: number | bigint | null;
      closed_tx_hash: string | null;
      closed_tx_index: number | null;
      closed_timestamp: number | null;
    }>;

    for (const o of orderRows) {
      this.marketOrders.set(o.id, {
        id: o.id,
        tick: o.tick,
        seller: o.seller,
        amt: BigInt(o.amt),
        priceWei: BigInt(o.price_wei),
        status: o.status,
        listedBlock: BigInt(o.listed_block),
        listedTxHash: o.listed_tx_hash,
        listedTxIndex: Number(o.listed_tx_index),
        listedTimestamp: Number(o.listed_timestamp),
        buyer: o.buyer ?? undefined,
        closedBlock: o.closed_block !== null ? BigInt(o.closed_block) : undefined,
        closedTxHash: o.closed_tx_hash ?? undefined,
        closedTxIndex: o.closed_tx_index !== null ? Number(o.closed_tx_index) : undefined,
        closedTimestamp: o.closed_timestamp !== null ? Number(o.closed_timestamp) : undefined,
      });
    }
  }

  private setCachedBalance(tick: string, address: string, balance: bigint): void {
    this.sortedHoldersCache.delete(tick);
    let map = this.balances.get(tick);
    if (balance === 0n) {
      if (map) {
        map.delete(address);
        if (map.size === 0) this.balances.delete(tick);
      }
      return;
    }
    if (!map) {
      map = new Map<string, bigint>();
      this.balances.set(tick, map);
    }
    map.set(address, balance);
  }

  private useCommittedSnapshot(): boolean {
    return this.committedOverlay !== null && this.batchContext.getStore() !== true;
  }

  private ensureCommittedSnapshot(): void {
    if (this.batchContext.getStore() !== true || this.committedOverlay !== null) {
      return;
    }
    const earliest =
      this.tip && this.blocksByNumber.size > 0
        ? this.tip.number - BigInt(this.blocksByNumber.size - 1)
        : null;

    this.committedOverlay = {
      tip: this.tip ? { ...this.tip } : null,
      earliestNumber: earliest,
      blockCount: this.blocksByNumber.size,
      totalSettlements: this.totalSettlementsCount,
      appliedSettlements: this.appliedSettlementsCount,
      survivingMaxBlock: this.tip ? this.tip.number : null,
      origBlocksByNumber: new Map(),
      origBlocksByHash: new Map(),
      origTokens: new Map(),
      origBalances: new Map(),
      origBalanceTicks: new Set(this.balances.keys()),
      origOrders: new Map(),
      rolledBackSettlements: [],
    };
  }

  private recordOrigBlockNumber(num: bigint): void {
    const ov = this.committedOverlay;
    if (!ov || ov.origBlocksByNumber.has(num)) return;
    const cur = this.blocksByNumber.get(num);
    ov.origBlocksByNumber.set(num, cur ? { ...cur } : null);
  }

  private recordOrigBlockHash(hash: string): void {
    const ov = this.committedOverlay;
    if (!ov) return;
    const h = hash.toLowerCase();
    if (ov.origBlocksByHash.has(h)) return;
    const cur = this.blocksByHash.get(h);
    ov.origBlocksByHash.set(h, cur ? { ...cur } : null);
  }

  private recordOrigToken(tick: string): void {
    const ov = this.committedOverlay;
    if (!ov || ov.origTokens.has(tick)) return;
    const cur = this.tokens.get(tick);
    ov.origTokens.set(tick, cur ? { ...cur } : null);
  }

  private recordOrigBalance(tick: string, address: string): void {
    const ov = this.committedOverlay;
    if (!ov) return;
    const addr = address.toLowerCase();
    let tickMap = ov.origBalances.get(tick);
    if (!tickMap) {
      tickMap = new Map();
      ov.origBalances.set(tick, tickMap);
    }
    if (tickMap.has(addr)) return;
    const cur = this.balances.get(tick)?.get(addr);
    tickMap.set(addr, cur !== undefined ? cur : null);
  }

  private recordOrigOrder(id: string): void {
    const ov = this.committedOverlay;
    if (!ov || ov.origOrders.has(id)) return;
    const cur = this.marketOrders.get(id);
    ov.origOrders.set(id, cur ? { ...cur } : null);
  }

  getMarketOrder(id: string): MarketOrderRecord | undefined {
    const key = id.toLowerCase();
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      if (ov.origOrders.has(key)) {
        const orig = ov.origOrders.get(key);
        return orig ? { ...orig } : undefined;
      }
    }
    const cur = this.marketOrders.get(key);
    return cur ? { ...cur } : undefined;
  }

  private getEffectiveOrdersList(): MarketOrderRecord[] {
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      const ids = new Set<string>([...this.marketOrders.keys(), ...ov.origOrders.keys()]);
      const out: MarketOrderRecord[] = [];
      for (const id of ids) {
        const ord = this.getMarketOrder(id);
        if (ord) out.push(ord);
      }
      return out;
    }
    return Array.from(this.marketOrders.values()).map((o) => ({ ...o }));
  }

  getLockedBalance(tick: string, address: string): bigint {
    const t = tick.toUpperCase();
    const addr = address.toLowerCase();
    let locked = 0n;
    for (const ord of this.getEffectiveOrdersList()) {
      if (ord.tick === t && ord.status === "OPEN" && ord.seller === addr) {
        locked += ord.amt;
      }
    }
    return locked;
  }

  getMarketStats(tick: string, nowUnixSec?: number): {
    activeListings: number;
    totalListedAmt: bigint;
    floorOrderPriceWei: bigint | null;
    floorLotPriceWei: bigint | null;
    totalTrades: number;
    totalVolumeWei: bigint;
    volume24hWei: bigint;
    trades24h: number;
  } {
    const t = tick.toUpperCase();
    const orders = this.getEffectiveOrdersList();
    const tipHdr = this.getTip();
    const refNow = nowUnixSec ?? Math.max(tipHdr?.timestamp ?? 0, Math.floor(Date.now() / 1000));
    const cutoff24h = refNow - 86_400;
    const cutoffBlock24h = tipHdr && tipHdr.number > 7200n ? tipHdr.number - 7200n : 0n;

    let activeListings = 0;
    let totalListedAmt = 0n;
    let floorOrder: MarketOrderRecord | null = null;
    let totalTrades = 0;
    let totalVolumeWei = 0n;
    let volume24hWei = 0n;
    let trades24h = 0;

    for (const o of orders) {
      if (o.tick !== t) continue;
      if (o.status === "OPEN") {
        activeListings++;
        totalListedAmt += o.amt;
        if (!floorOrder) {
          floorOrder = o;
        } else {
          const lhs = o.priceWei * floorOrder.amt;
          const rhs = floorOrder.priceWei * o.amt;
          if (
            lhs < rhs ||
            (lhs === rhs &&
              (o.priceWei < floorOrder.priceWei ||
                (o.priceWei === floorOrder.priceWei && o.listedBlock < floorOrder.listedBlock)))
          ) {
            floorOrder = o;
          }
        }
      } else if (o.status === "FILLED") {
        totalTrades++;
        totalVolumeWei += o.priceWei;
        const ts = o.closedTimestamp ?? 0;
        const inLast24h =
          ts > 0 ? ts >= cutoff24h : (o.closedBlock ?? 0n) >= cutoffBlock24h;
        if (inLast24h) {
          trades24h++;
          volume24hWei += o.priceWei;
        }
      }
    }

    return {
      activeListings,
      totalListedAmt,
      floorOrderPriceWei: floorOrder ? floorOrder.priceWei : null,
      floorLotPriceWei: floorOrder ? (floorOrder.priceWei * 1000n) / floorOrder.amt : null,
      totalTrades,
      totalVolumeWei,
      volume24hWei,
      trades24h,
    };
  }

  queryMarketOrders(opts?: {
    tick?: string;
    status?: MarketOrderStatus | "ALL";
    seller?: string;
    buyer?: string;
    sort?: "price_asc" | "price_desc" | "recent" | "amt_desc";
    offset?: number;
    limit?: number;
  }): { total: number; offset: number; limit: number; orders: MarketOrderRecord[] } {
    const filterTick = opts?.tick ? opts.tick.toUpperCase() : null;
    const filterStatus = opts?.status ?? "OPEN";
    const filterSeller = opts?.seller ? opts.seller.toLowerCase() : null;
    const filterBuyer = opts?.buyer ? opts.buyer.toLowerCase() : null;
    const sortMode = opts?.sort ?? (filterStatus === "OPEN" ? "price_asc" : "recent");
    const offset = Number.isFinite(opts?.offset) ? Math.max(0, Math.trunc(opts!.offset!)) : 0;
    const limit = sanitizeQueryLimit(opts?.limit, 60, 10_000);

    const matched = this.getEffectiveOrdersList().filter((o) => {
      if (filterTick && o.tick !== filterTick) return false;
      if (filterStatus !== "ALL" && o.status !== filterStatus) return false;
      if (filterSeller && o.seller !== filterSeller) return false;
      if (filterBuyer && o.buyer !== filterBuyer) return false;
      return true;
    });

    matched.sort((a, b) => {
      if (sortMode === "price_asc" || sortMode === "price_desc") {
        const lhs = a.priceWei * b.amt;
        const rhs = b.priceWei * a.amt;
        if (lhs !== rhs) {
          const cmp = lhs < rhs ? -1 : 1;
          return sortMode === "price_asc" ? cmp : -cmp;
        }
        if (a.priceWei !== b.priceWei) {
          const cmp = a.priceWei < b.priceWei ? -1 : 1;
          return sortMode === "price_asc" ? cmp : -cmp;
        }
      } else if (sortMode === "amt_desc") {
        if (a.amt !== b.amt) return a.amt > b.amt ? -1 : 1;
      }
      const blkA = a.closedBlock ?? a.listedBlock;
      const blkB = b.closedBlock ?? b.listedBlock;
      if (blkA !== blkB) return blkA > blkB ? -1 : 1;
      const idxA = a.closedTxIndex ?? a.listedTxIndex;
      const idxB = b.closedTxIndex ?? b.listedTxIndex;
      return idxB - idxA;
    });

    return {
      total: matched.length,
      offset,
      limit,
      orders: limit > 0 ? matched.slice(offset, offset + limit) : [],
    };
  }

  queryMarketActivity(opts?: {
    tick?: string;
    address?: string;
    kind?: "LIST" | "SALE" | "CANCEL";
    offset?: number;
    limit?: number;
  }): { total: number; offset: number; limit: number; activity: MarketActivityItem[] } {
    const filterTick = opts?.tick ? opts.tick.toUpperCase() : null;
    const filterAddr = opts?.address ? opts.address.toLowerCase() : null;
    const filterKind = opts?.kind ?? null;
    const offset =
      opts?.offset !== undefined && Number.isFinite(opts.offset)
        ? Math.max(0, Math.trunc(opts.offset))
        : 0;
    const limit = sanitizeQueryLimit(opts?.limit, 25, 200);

    const events: MarketActivityItem[] = [];
    for (const o of this.getEffectiveOrdersList()) {
      if (filterTick && o.tick !== filterTick) continue;
      if ((!filterKind || filterKind === "LIST") && (!filterAddr || o.seller === filterAddr)) {
        events.push({
          kind: "LIST",
          orderId: o.id,
          tick: o.tick,
          amt: o.amt,
          priceWei: o.priceWei,
          seller: o.seller,
          blockNumber: o.listedBlock,
          transactionIndex: o.listedTxIndex,
          txHash: o.listedTxHash,
          timestamp: o.listedTimestamp,
        });
      }
      if (
        (!filterKind || filterKind === "SALE") &&
        o.status === "FILLED" &&
        o.closedBlock !== undefined &&
        (!filterAddr || o.seller === filterAddr || o.buyer === filterAddr)
      ) {
        events.push({
          kind: "SALE",
          orderId: o.id,
          tick: o.tick,
          amt: o.amt,
          priceWei: o.priceWei,
          seller: o.seller,
          buyer: o.buyer,
          blockNumber: o.closedBlock,
          transactionIndex: o.closedTxIndex ?? 0,
          txHash: o.closedTxHash ?? o.listedTxHash,
          timestamp: o.closedTimestamp ?? 0,
        });
      } else if (
        (!filterKind || filterKind === "CANCEL") &&
        o.status === "CANCELLED" &&
        o.closedBlock !== undefined &&
        (!filterAddr || o.seller === filterAddr)
      ) {
        events.push({
          kind: "CANCEL",
          orderId: o.id,
          tick: o.tick,
          amt: o.amt,
          priceWei: o.priceWei,
          seller: o.seller,
          blockNumber: o.closedBlock,
          transactionIndex: o.closedTxIndex ?? 0,
          txHash: o.closedTxHash ?? o.listedTxHash,
          timestamp: o.closedTimestamp ?? 0,
        });
      }
    }

    events.sort((a, b) => {
      if (a.blockNumber !== b.blockNumber) return a.blockNumber > b.blockNumber ? -1 : 1;
      if (a.transactionIndex !== b.transactionIndex) return b.transactionIndex - a.transactionIndex;
      return a.kind === "SALE" ? -1 : 1;
    });

    return {
      total: events.length,
      offset,
      limit,
      activity: limit > 0 ? events.slice(offset, offset + limit) : [],
    };
  }

  getRecentMarketActivity(opts?: {
    tick?: string;
    address?: string;
    kind?: "LIST" | "SALE" | "CANCEL";
    limit?: number;
  }): MarketActivityItem[] {
    return this.queryMarketActivity({
      tick: opts?.tick,
      address: opts?.address,
      kind: opts?.kind,
      offset: 0,
      limit: opts?.limit ?? 50,
    }).activity;
  }

  getTip(): StoredBlockHeader | null {
    const t = this.useCommittedSnapshot() ? this.committedOverlay!.tip : this.tip;
    return t ? { ...t } : null;
  }

  getEarliestBlock(): StoredBlockHeader | null {
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      if (!ov.tip || ov.earliestNumber === null) return null;
      return this.getBlockByNumber(ov.earliestNumber) ?? null;
    }
    if (!this.tip || this.blocksByNumber.size === 0) return null;
    const contiguousMin = this.tip.number - BigInt(this.blocksByNumber.size - 1);
    const direct = this.blocksByNumber.get(contiguousMin);
    if (direct) return { ...direct };
    let minHdr: StoredBlockHeader | null = null;
    for (const hdr of this.blocksByNumber.values()) {
      if (!minHdr || hdr.number < minHdr.number) {
        minHdr = hdr;
      }
    }
    return minHdr ? { ...minHdr } : null;
  }

  getBlockByNumber(blockNumber: bigint): StoredBlockHeader | undefined {
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      if (ov.origBlocksByNumber.has(blockNumber)) {
        const orig = ov.origBlocksByNumber.get(blockNumber);
        return orig ? { ...orig } : undefined;
      }
    }
    const b = this.blocksByNumber.get(blockNumber);
    return b ? { ...b } : undefined;
  }

  getBlockByHash(blockHash: string): StoredBlockHeader | undefined {
    const h = blockHash.toLowerCase();
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      if (ov.origBlocksByHash.has(h)) {
        const orig = ov.origBlocksByHash.get(h);
        return orig ? { ...orig } : undefined;
      }
    }
    const b = this.blocksByHash.get(h);
    return b ? { ...b } : undefined;
  }

  getToken(tick: string): TokenRecord | undefined {
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      if (ov.origTokens.has(tick)) {
        const orig = ov.origTokens.get(tick);
        return orig ? { ...orig } : undefined;
      }
    }
    const t = this.tokens.get(tick);
    return t ? { ...t } : undefined;
  }

  getAllTokens(): TokenRecord[] {
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      const allTicks = new Set<string>([...this.tokens.keys(), ...ov.origTokens.keys()]);
      const out: TokenRecord[] = [];
      for (const tick of allTicks) {
        const tok = this.getToken(tick);
        if (tok) out.push(tok);
      }
      return out.sort((a, b) => a.tick.localeCompare(b.tick));
    }
    return Array.from(this.tokens.values())
      .map((t) => ({ ...t }))
      .sort((a, b) => a.tick.localeCompare(b.tick));
  }

  getBalance(tick: string, address: string): bigint {
    const addr = address.toLowerCase();
    if (this.useCommittedSnapshot()) {
      const tickDiff = this.committedOverlay!.origBalances.get(tick);
      if (tickDiff && tickDiff.has(addr)) {
        return tickDiff.get(addr) ?? 0n;
      }
    }
    return this.balances.get(tick)?.get(addr) ?? 0n;
  }

  getTokenHolderCount(tick: string): number {
    return this.getSortedHoldersInternal(tick).length;
  }

  private getSortedUnlockedBalances(tick: string): Array<{ address: string; balance: bigint }> {
    const t = tick.toUpperCase();
    if (this.useCommittedSnapshot()) {
      const liveMap = this.balances.get(t);
      const diffMap = this.committedOverlay!.origBalances.get(t);
      if (!liveMap && !diffMap) return [];
      const merged = new Map<string, bigint>();
      if (liveMap) {
        for (const [addr, bal] of liveMap.entries()) {
          if (bal > 0n) merged.set(addr, bal);
        }
      }
      if (diffMap) {
        for (const [addr, origBal] of diffMap.entries()) {
          if (origBal === null || origBal === 0n) {
            merged.delete(addr);
          } else {
            merged.set(addr, origBal);
          }
        }
      }
      return Array.from(merged.entries())
        .map(([address, balance]) => ({ address, balance }))
        .sort((a, b) => (b.balance > a.balance ? 1 : b.balance < a.balance ? -1 : a.address.localeCompare(b.address)));
    }
    const map = this.balances.get(t);
    if (!map) return [];
    return Array.from(map.entries())
      .map(([address, balance]) => ({ address, balance }))
      .sort((a, b) => (b.balance > a.balance ? 1 : b.balance < a.balance ? -1 : a.address.localeCompare(b.address)));
  }

  /**
   * Computes sorted token holders including both unlocked balances and seller tokens locked in OPEN market orders,
   * so listing 100% of a wallet's tokens never hides the owner from `holderCount` or the Holders Leaderboard.
   */
  private getSortedHoldersInternal(tick: string): Array<{ address: string; balance: bigint }> {
    const t = tick.toUpperCase();
    if (this.useCommittedSnapshot()) {
      const liveMap = this.balances.get(t);
      const diffMap = this.committedOverlay!.origBalances.get(t);
      const merged = new Map<string, bigint>();
      if (liveMap) {
        for (const [addr, bal] of liveMap.entries()) {
          if (bal > 0n) merged.set(addr, bal);
        }
      }
      if (diffMap) {
        for (const [addr, origBal] of diffMap.entries()) {
          if (origBal === null || origBal === 0n) {
            merged.delete(addr);
          } else {
            merged.set(addr, origBal);
          }
        }
      }
      for (const ord of this.getEffectiveOrdersList()) {
        if (ord.tick === t && ord.status === "OPEN") {
          merged.set(ord.seller, (merged.get(ord.seller) ?? 0n) + ord.amt);
        }
      }
      return Array.from(merged.entries())
        .map(([address, balance]) => ({ address, balance }))
        .sort((a, b) => (b.balance > a.balance ? 1 : b.balance < a.balance ? -1 : a.address.localeCompare(b.address)));
    }
    const cached = this.sortedHoldersCache.get(t);
    if (cached) return cached;
    const merged = new Map<string, bigint>();
    const map = this.balances.get(t);
    if (map) {
      for (const [addr, bal] of map.entries()) {
        if (bal > 0n) merged.set(addr, bal);
      }
    }
    for (const ord of this.marketOrders.values()) {
      if (ord.tick === t && ord.status === "OPEN") {
        merged.set(ord.seller, (merged.get(ord.seller) ?? 0n) + ord.amt);
      }
    }
    if (merged.size === 0) return [];
    const sorted = Array.from(merged.entries())
      .map(([address, balance]) => ({ address, balance }))
      .sort((a, b) => (b.balance > a.balance ? 1 : b.balance < a.balance ? -1 : a.address.localeCompare(b.address)));
    this.sortedHoldersCache.set(t, sorted);
    return sorted;
  }

  getTokenHolders(tick: string): Array<{ address: string; balance: bigint }> {
    return this.getSortedHoldersInternal(tick).map((h) => ({ ...h }));
  }

  getTokenHoldersPage(
    tick: string,
    rawOffset = 0,
    rawLimit = 50
  ): { total: number; offset: number; limit: number; holders: Array<{ address: string; balance: bigint }> } {
    const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.trunc(rawOffset)) : 0;
    const limit = sanitizeQueryLimit(rawLimit, 50, 200);
    const all = this.getSortedHoldersInternal(tick);
    const slice = limit > 0 ? all.slice(offset, offset + limit).map((h) => ({ ...h })) : [];
    return {
      total: all.length,
      offset,
      limit,
      holders: slice,
    };
  }

  getAddressBalances(address: string): Array<{ tick: string; balance: bigint }> {
    const addr = address.toLowerCase();
    const out: Array<{ tick: string; balance: bigint }> = [];
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      const ticks = new Set<string>([...this.balances.keys(), ...ov.origBalanceTicks]);
      for (const tick of ticks) {
        const bal = this.getBalance(tick, addr);
        if (bal > 0n) out.push({ tick, balance: bal });
      }
      return out.sort((a, b) => a.tick.localeCompare(b.tick));
    }
    for (const [tick, map] of this.balances.entries()) {
      const bal = map.get(addr);
      if (bal !== undefined && bal > 0n) {
        out.push({ tick, balance: bal });
      }
    }
    return out.sort((a, b) => a.tick.localeCompare(b.tick));
  }

  getRecentBlocks(rawLimit = 25): StoredBlockHeader[] {
    const limit = sanitizeQueryLimit(rawLimit, 25);
    if (limit === 0) return [];
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      if (!ov.tip || ov.earliestNumber === null) return [];
      const out: StoredBlockHeader[] = [];
      for (let n = ov.tip.number; n >= ov.earliestNumber && out.length < limit; n--) {
        const hdr = this.getBlockByNumber(n);
        if (hdr) out.push(hdr);
      }
      return out;
    }
    const rows = this.stmtRecentBlocks.all(limit) as Array<{
      number: number | bigint;
      hash: string;
      parent_hash: string;
      timestamp: number;
      tx_count: number;
      applied_count: number;
    }>;

    return rows.map((r) => ({
      number: BigInt(r.number),
      hash: r.hash,
      parentHash: r.parent_hash,
      timestamp: Number(r.timestamp),
      txCount: Number(r.tx_count),
      appliedCount: Number(r.applied_count),
    }));
  }

  private querySqliteSettlements(opts: {
    limit: number;
    maxBlock?: number;
    tick?: string | null;
    address?: string | null;
    appliedOnly?: boolean;
  }): RawSettlementRow[] {
    const cols = `block_number, tx_index, log_index, tx_hash, from_addr, to_addr, op, tick,
                  requested_amt, applied, stage, outcome, credited_amt, clamped, order_id, price_wei`;

    // Dual-index UNION fast path for address queries: bounds each index scan to `limit` rows!
    if (opts.address) {
      const buildBranch = (col: "from_addr" | "to_addr") => {
        const c: string[] = [`${col} = ?`];
        const p: Array<string | number> = [opts.address!];
        if (opts.maxBlock !== undefined) {
          c.push("block_number <= ?");
          p.push(opts.maxBlock);
        }
        if (opts.tick) {
          c.push("tick = ?");
          p.push(opts.tick);
        }
        if (opts.appliedOnly) {
          c.push("applied = 1");
        }
        p.push(opts.limit);
        return {
          sql: `SELECT * FROM (SELECT ${cols} FROM settlements WHERE ${c.join(" AND ")} ORDER BY block_number DESC, tx_index DESC, log_index DESC LIMIT ?)`,
          params: p,
        };
      };
      const bFrom = buildBranch("from_addr");
      const bTo = buildBranch("to_addr");
      const unionSql = `
        SELECT ${cols} FROM (
          ${bFrom.sql}
          UNION
          ${bTo.sql}
        )
        ORDER BY block_number DESC, tx_index DESC, log_index DESC
        LIMIT ?
      `;
      return this.db
        .prepare(unionSql)
        .all(...bFrom.params, ...bTo.params, opts.limit) as unknown as RawSettlementRow[];
    }

    const clauses: string[] = [];
    const params: Array<string | number> = [];
    if (opts.maxBlock !== undefined) {
      clauses.push("block_number <= ?");
      params.push(opts.maxBlock);
    }
    if (opts.tick) {
      clauses.push("tick = ?");
      params.push(opts.tick);
    }
    if (opts.appliedOnly) {
      clauses.push("applied = 1");
    }
    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    params.push(opts.limit);
    return this.db
      .prepare(
        `SELECT ${cols} FROM settlements ${whereSql} ORDER BY block_number DESC, tx_index DESC, log_index DESC LIMIT ?`
      )
      .all(...params) as unknown as RawSettlementRow[];
  }

  getRecentSettlements(opts?: {
    limit?: number;
    tick?: string;
    address?: string;
    appliedOnly?: boolean;
  }): TxSettlementRecord[] {
    const limit = sanitizeQueryLimit(opts?.limit, 50);
    if (limit === 0) return [];
    const filterTick = opts?.tick ? opts.tick.toUpperCase() : null;
    const filterAddr = opts?.address ? opts.address.toLowerCase() : null;

    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      const out: TxSettlementRecord[] = [];

      // 1. Scan only the few rows belonging to blocks rolled back in this uncommitted batch
      for (const s of ov.rolledBackSettlements) {
        if (filterTick && s.tick !== filterTick) continue;
        if (filterAddr && s.from !== filterAddr && s.to !== filterAddr) continue;
        if (opts?.appliedOnly && !s.applied) continue;
        out.push({ ...s });
        if (out.length >= limit) return out;
      }

      // 2. Query surviving untouched historical blocks directly via SQLite B-tree indexes
      if (ov.survivingMaxBlock === null) return out;
      const rows = this.querySqliteSettlements({
        limit: limit - out.length,
        maxBlock: Number(ov.survivingMaxBlock),
        tick: filterTick,
        address: filterAddr,
        appliedOnly: opts?.appliedOnly,
      });
      for (const r of rows) {
        out.push(mapRawSettlementRow(r));
      }
      return out;
    }

    const rows = this.querySqliteSettlements({
      limit,
      tick: filterTick,
      address: filterAddr,
      appliedOnly: opts?.appliedOnly,
    });
    return rows.map(mapRawSettlementRow);
  }

  getSummaryStats(): {
    blockCount: number;
    tokenCount: number;
    totalSettlements: number;
    appliedSettlements: number;
    rejectedSettlements: number;
  } {
    if (this.useCommittedSnapshot()) {
      const ov = this.committedOverlay!;
      return {
        blockCount: ov.blockCount,
        tokenCount: this.getAllTokens().length,
        totalSettlements: ov.totalSettlements,
        appliedSettlements: ov.appliedSettlements,
        rejectedSettlements: ov.totalSettlements - ov.appliedSettlements,
      };
    }
    return {
      blockCount: this.blocksByNumber.size,
      tokenCount: this.tokens.size,
      totalSettlements: this.totalSettlementsCount,
      appliedSettlements: this.appliedSettlementsCount,
      rejectedSettlements: this.totalSettlementsCount - this.appliedSettlementsCount,
    };
  }

  private nextSavepointId = 1;

  async waitForIdle(): Promise<void> {
    await this.writeChain.catch(() => {});
  }

  /**
   * Executes a synchronous or asynchronous multi-block operation inside a serialized SQLite SAVEPOINT.
   * Independent concurrent callers queue in FIFO order so SAVEPOINTs never cross-rollback each other,
   * while nested calls inside the same async context execute re-entrantly.
   */
  async runAtomicBatch<T>(
    fn: () => Promise<T>,
    opts?: { multiStep?: boolean }
  ): Promise<T> {
    const runWithSavepoint = async (): Promise<T> => {
      if (opts?.multiStep) this.multiStepBatchDepth++;
      const sp = `sp_batch_${this.nextSavepointId++}`;
      this.db.exec(`SAVEPOINT ${sp}`);
      try {
        const out = await fn();
        this.db.exec(`RELEASE SAVEPOINT ${sp}`);
        return out;
      } catch (err) {
        this.db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
        this.db.exec(`RELEASE SAVEPOINT ${sp}`);
        this.hydrateCacheFromSqlite();
        throw err;
      } finally {
        if (opts?.multiStep) this.multiStepBatchDepth--;
      }
    };

    if (this.batchContext.getStore() === true) {
      return runWithSavepoint();
    }

    const prev = this.writeChain;
    let releaseLock!: () => void;
    this.writeChain = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });

    await prev.catch(() => {});
    try {
      return await this.batchContext.run(true, async () => {
        try {
          return await runWithSavepoint();
        } finally {
          this.committedOverlay = null;
        }
      });
    } finally {
      releaseLock();
    }
  }

  /**
   * Atomically persists a validated block, its state mutations, and its UndoLog entries.
   */
  commitBlock(header: StoredBlockHeader, mutations: BlockAtomicMutations): void {
    if (this.multiStepBatchDepth > 0 || this.committedOverlay !== null) {
      this.ensureCommittedSnapshot();
    }
    const {
      stmtInsertBlock: insertBlock,
      stmtInsertToken: insertToken,
      stmtUpdateMinted: updateMinted,
      stmtUpsertBalance: upsertBalance,
      stmtDeleteBalance: deleteBalance,
      stmtInsertUndo: insertUndo,
      stmtInsertSettlement: insertSettlement,
    } = this;

    const blockNumSql = Number(header.number);

    const sp = `sp_commit_${this.nextSavepointId++}`;
    this.db.exec(`SAVEPOINT ${sp}`);
    try {
      insertBlock.run(
        blockNumSql,
        header.hash,
        header.parentHash,
        header.timestamp,
        header.txCount,
        header.appliedCount
      );

      for (const tok of mutations.newTokens) {
        insertToken.run(
          tok.tick,
          tok.max.toString(),
          tok.lim.toString(),
          tok.minted.toString(),
          tok.ppm,
          tok.drift,
          tok.delay,
          tok.deployTxHash,
          tok.deployBlockHash,
          Number(tok.deployBlockNumber),
          Number(tok.startBlock),
          tok.deployer
        );
      }

      for (const m of mutations.updatedMinted) {
        updateMinted.run(m.minted.toString(), m.tick);
      }

      for (const b of mutations.updatedBalances) {
        if (b.balance === 0n) {
          deleteBalance.run(b.tick, b.address);
        } else {
          upsertBalance.run(b.tick, b.address, b.balance.toString());
        }
      }

      if (mutations.upsertedOrders) {
        for (const ord of mutations.upsertedOrders) {
          this.stmtUpsertMarketOrder.run(
            ord.id,
            ord.tick,
            ord.seller,
            ord.amt.toString(),
            ord.priceWei.toString(),
            ord.status,
            Number(ord.listedBlock),
            ord.listedTxHash,
            ord.listedTxIndex,
            ord.listedTimestamp,
            ord.buyer ?? null,
            ord.closedBlock !== undefined ? Number(ord.closedBlock) : null,
            ord.closedTxHash ?? null,
            ord.closedTxIndex ?? null,
            ord.closedTimestamp ?? null
          );
        }
      }

      for (let seq = 0; seq < mutations.undoEntries.length; seq++) {
        const u = mutations.undoEntries[seq]!;
        insertUndo.run(blockNumSql, seq, u.kind, u.tick, JSON.stringify(u));
      }

      if (this.undoRetentionBlocks > 0) {
        const pruneCutoff = blockNumSql - this.undoRetentionBlocks;
        if (pruneCutoff >= 0) {
          this.stmtPruneUndo.run(pruneCutoff);
        }
      }

      if (this.persistSettlements) {
        for (const s of mutations.settlements) {
          insertSettlement.run(
            blockNumSql,
            s.transactionIndex,
            s.logIndex ?? -1,
            s.txHash,
            s.from ?? null,
            s.to ?? null,
            s.op,
            s.tick,
            s.requestedAmt ?? null,
            s.applied ? 1 : 0,
            s.stage,
            s.outcome,
            s.creditedAmt ?? null,
            s.clamped === undefined ? null : s.clamped ? 1 : 0,
            s.orderId ?? null,
            s.priceWei ?? null
          );
        }
      }

      this.db.exec(`RELEASE SAVEPOINT ${sp}`);
    } catch (err) {
      this.db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
      this.db.exec(`RELEASE SAVEPOINT ${sp}`);
      throw err;
    }

    // Record O(delta) copy-on-write pre-images before mutating RAM caches
    const storedHdr: StoredBlockHeader = { ...header };
    this.recordOrigBlockNumber(storedHdr.number);
    this.recordOrigBlockHash(storedHdr.hash);
    for (const tok of mutations.newTokens) {
      this.recordOrigToken(tok.tick);
    }
    for (const m of mutations.updatedMinted) {
      this.recordOrigToken(m.tick);
    }
    for (const b of mutations.updatedBalances) {
      this.recordOrigBalance(b.tick, b.address);
    }
    if (mutations.upsertedOrders) {
      for (const ord of mutations.upsertedOrders) {
        this.recordOrigOrder(ord.id);
      }
    }

    this.blocksByNumber.set(storedHdr.number, storedHdr);
    this.blocksByHash.set(storedHdr.hash, storedHdr);
    this.tip = storedHdr;

    for (const tok of mutations.newTokens) {
      this.tokens.set(tok.tick, { ...tok });
    }
    for (const m of mutations.updatedMinted) {
      const existing = this.tokens.get(m.tick);
      if (existing) {
        existing.minted = m.minted;
      }
    }
    for (const b of mutations.updatedBalances) {
      this.setCachedBalance(b.tick, b.address, b.balance);
    }
    if (mutations.upsertedOrders) {
      for (const ord of mutations.upsertedOrders) {
        this.marketOrders.set(ord.id, { ...ord });
        this.sortedHoldersCache.delete(ord.tick);
      }
    }
    if (this.persistSettlements) {
      this.totalSettlementsCount += mutations.settlements.length;
      for (const s of mutations.settlements) {
        if (s.applied) this.appliedSettlementsCount++;
      }
    }
  }

  /**
   * Atomically rolls back the current highest block using persisted UndoLog entries
   * in strict reverse execution order (Section 2.5.3).
   */
  rollbackTipBlock(): { rolledBack: StoredBlockHeader; undoneOps: number } {
    if (!this.tip) {
      throw new Error("Cannot rollback: state store has no indexed blocks");
    }
    this.ensureCommittedSnapshot();
    const target = this.tip;
    const blockNumSql = Number(target.number);

    const undoRows = this.db
      .prepare(
        "SELECT seq, payload_json FROM undo_logs WHERE block_number = ? ORDER BY seq DESC"
      )
      .all(blockNumSql) as Array<{ seq: number; payload_json: string }>;

    const undoEntries: UndoEntry[] = undoRows.map(
      (r) => JSON.parse(r.payload_json) as UndoEntry
    );

    if (undoEntries.length !== target.appliedCount) {
      throw new Error(
        `Cannot rollback finalized block #${target.number}: UndoLog pruned or incomplete (expected ${target.appliedCount} entries, found ${undoEntries.length})`
      );
    }

    // Stage inverse state transitions in temporary working copies first to check invariants
    const workingTokens = new Map<string, TokenRecord>();
    for (const [k, v] of this.tokens.entries()) {
      workingTokens.set(k, { ...v });
    }
    const touchedBalances = new Map<string, Map<string, bigint>>();

    const getBal = (tick: string, addr: string): bigint => {
      const touched = touchedBalances.get(tick)?.get(addr);
      if (touched !== undefined) return touched;
      return this.getBalance(tick, addr);
    };
    const setBal = (tick: string, addr: string, val: bigint): void => {
      if (val < 0n) {
        throw new Error(`UndoLog integrity violation: negative balance for ${tick}:${addr}`);
      }
      let tMap = touchedBalances.get(tick);
      if (!tMap) {
        tMap = new Map<string, bigint>();
        touchedBalances.set(tick, tMap);
      }
      tMap.set(addr, val);
    };

    const deletedTicks = new Set<string>();
    const updatedTicks = new Set<string>();
    const workingOrders = new Map<string, MarketOrderRecord>();
    const upsertedOrderIds = new Set<string>();
    const deletedOrderIds = new Set<string>();

    const getOrd = (id: string): MarketOrderRecord | undefined => {
      if (deletedOrderIds.has(id)) return undefined;
      const local = workingOrders.get(id);
      if (local) return local;
      const cur = this.marketOrders.get(id);
      if (!cur) return undefined;
      const copy = { ...cur };
      workingOrders.set(id, copy);
      return copy;
    };

    for (const entry of undoEntries) {
      if (entry.kind === "transfer") {
        if (entry.from !== entry.to) {
          const amt = BigInt(entry.amt);
          const toBal = getBal(entry.tick, entry.to);
          if (toBal < amt) {
            throw new Error(
              `UndoLog integrity error: recipient ${entry.to} balance ${toBal} < ${amt}`
            );
          }
          setBal(entry.tick, entry.to, toBal - amt);
          setBal(entry.tick, entry.from, getBal(entry.tick, entry.from) + amt);
        }
      } else if (entry.kind === "mint") {
        const credited = BigInt(entry.credited);
        const tok = workingTokens.get(entry.tick);
        if (!tok || tok.minted < credited) {
          throw new Error(`UndoLog integrity error on mint rollback for ${entry.tick}`);
        }
        tok.minted -= credited;
        updatedTicks.add(entry.tick);

        const minerBal = getBal(entry.tick, entry.miner);
        if (minerBal < credited) {
          throw new Error(
            `UndoLog integrity error: miner ${entry.miner} balance ${minerBal} < ${credited}`
          );
        }
        setBal(entry.tick, entry.miner, minerBal - credited);
      } else if (entry.kind === "deploy") {
        const tok = workingTokens.get(entry.tick);
        if (!tok || tok.minted !== 0n) {
          throw new Error(
            `UndoLog integrity error: cannot unregister ${entry.tick} with non-zero minted=${tok?.minted}`
          );
        }
        workingTokens.delete(entry.tick);
        updatedTicks.delete(entry.tick);
        deletedTicks.add(entry.tick);
      } else if (entry.kind === "list") {
        const ord = getOrd(entry.id);
        const amt = BigInt(entry.amt);
        if (!ord || ord.status !== "OPEN") {
          throw new Error(`UndoLog integrity error on list rollback for order ${entry.id}`);
        }
        setBal(entry.tick, entry.seller, getBal(entry.tick, entry.seller) + amt);
        workingOrders.delete(entry.id);
        upsertedOrderIds.delete(entry.id);
        deletedOrderIds.add(entry.id);
      } else if (entry.kind === "unlist") {
        const ord = getOrd(entry.id);
        const amt = BigInt(entry.amt);
        if (!ord || ord.status !== "CANCELLED") {
          throw new Error(`UndoLog integrity error on unlist rollback for order ${entry.id}`);
        }
        const sellerBal = getBal(entry.tick, entry.seller);
        if (sellerBal < amt) {
          throw new Error(`UndoLog integrity error: seller ${entry.seller} balance ${sellerBal} < ${amt}`);
        }
        setBal(entry.tick, entry.seller, sellerBal - amt);
        ord.status = "OPEN";
        ord.closedBlock = undefined;
        ord.closedTxHash = undefined;
        ord.closedTxIndex = undefined;
        ord.closedTimestamp = undefined;
        upsertedOrderIds.add(entry.id);
      } else if (entry.kind === "buy") {
        const ord = getOrd(entry.id);
        const amt = BigInt(entry.amt);
        if (!ord || ord.status !== "FILLED") {
          throw new Error(`UndoLog integrity error on buy rollback for order ${entry.id}`);
        }
        const buyerBal = getBal(entry.tick, entry.buyer);
        if (buyerBal < amt) {
          throw new Error(`UndoLog integrity error: buyer ${entry.buyer} balance ${buyerBal} < ${amt}`);
        }
        setBal(entry.tick, entry.buyer, buyerBal - amt);
        ord.status = "OPEN";
        ord.buyer = undefined;
        ord.closedBlock = undefined;
        ord.closedTxHash = undefined;
        ord.closedTxIndex = undefined;
        ord.closedTimestamp = undefined;
        upsertedOrderIds.add(entry.id);
      }
    }

    const deleteTokenSql = this.db.prepare("DELETE FROM tokens WHERE tick = ?");
    const deleteAllTickBalancesSql = this.db.prepare("DELETE FROM balances WHERE tick = ?");
    const updateMintedSql = this.db.prepare("UPDATE tokens SET minted = ? WHERE tick = ?");
    const upsertBalSql = this.db.prepare(
      `INSERT INTO balances (tick, address, balance)
       VALUES (?, ?, ?)
       ON CONFLICT(tick, address) DO UPDATE SET balance = excluded.balance`
    );
    const deleteBalSql = this.db.prepare(
      "DELETE FROM balances WHERE tick = ? AND address = ?"
    );

    const sp = `sp_rollback_${this.nextSavepointId++}`;
    this.db.exec(`SAVEPOINT ${sp}`);
    try {
      for (const tick of deletedTicks) {
        deleteAllTickBalancesSql.run(tick);
        deleteTokenSql.run(tick);
      }
      for (const tick of updatedTicks) {
        const tok = workingTokens.get(tick)!;
        updateMintedSql.run(tok.minted.toString(), tick);
      }
      for (const [tick, addrMap] of touchedBalances.entries()) {
        if (deletedTicks.has(tick)) continue;
        for (const [addr, bal] of addrMap.entries()) {
          if (bal === 0n) {
            deleteBalSql.run(tick, addr);
          } else {
            upsertBalSql.run(tick, addr, bal.toString());
          }
        }
      }
      for (const id of deletedOrderIds) {
        this.stmtDeleteMarketOrder.run(id);
      }
      for (const id of upsertedOrderIds) {
        const ord = workingOrders.get(id)!;
        this.stmtUpsertMarketOrder.run(
          ord.id,
          ord.tick,
          ord.seller,
          ord.amt.toString(),
          ord.priceWei.toString(),
          ord.status,
          Number(ord.listedBlock),
          ord.listedTxHash,
          ord.listedTxIndex,
          ord.listedTimestamp,
          ord.buyer ?? null,
          ord.closedBlock !== undefined ? Number(ord.closedBlock) : null,
          ord.closedTxHash ?? null,
          ord.closedTxIndex ?? null,
          ord.closedTimestamp ?? null
        );
      }

      const oldSettlementRows = this.persistSettlements
        ? (this.db
            .prepare(
              `SELECT block_number, tx_index, log_index, tx_hash, from_addr, to_addr, op, tick,
                      requested_amt, applied, stage, outcome, credited_amt, clamped, order_id, price_wei
               FROM settlements
               WHERE block_number = ?
               ORDER BY tx_index DESC, log_index DESC`
            )
            .all(blockNumSql) as unknown as RawSettlementRow[])
        : [];

      this.db.prepare("DELETE FROM undo_logs WHERE block_number = ?").run(blockNumSql);
      this.db.prepare("DELETE FROM settlements WHERE block_number = ?").run(blockNumSql);
      this.db.prepare("DELETE FROM blocks WHERE number = ?").run(blockNumSql);

      this.db.exec(`RELEASE SAVEPOINT ${sp}`);

      // Record O(delta) copy-on-write pre-images before mutating RAM caches
      const ov = this.committedOverlay;
      if (ov && ov.survivingMaxBlock !== null && target.number === ov.survivingMaxBlock) {
        for (const r of oldSettlementRows) {
          ov.rolledBackSettlements.push(mapRawSettlementRow(r));
        }
        ov.survivingMaxBlock =
          ov.earliestNumber !== null && target.number > ov.earliestNumber
            ? target.number - 1n
            : null;
      }

      if (this.persistSettlements) {
        this.totalSettlementsCount -= oldSettlementRows.length;
        for (const r of oldSettlementRows) {
          if (r.applied === 1) this.appliedSettlementsCount--;
        }
      }
    } catch (err) {
      this.db.exec(`ROLLBACK TO SAVEPOINT ${sp}`);
      this.db.exec(`RELEASE SAVEPOINT ${sp}`);
      throw err;
    }

    // Record pre-images of modified RAM entries before applying inverse updates
    this.recordOrigBlockNumber(target.number);
    this.recordOrigBlockHash(target.hash);
    for (const tick of deletedTicks) {
      this.recordOrigToken(tick);
      const existingBalMap = this.balances.get(tick);
      if (existingBalMap) {
        for (const addr of existingBalMap.keys()) {
          this.recordOrigBalance(tick, addr);
        }
      }
    }
    for (const tick of updatedTicks) {
      this.recordOrigToken(tick);
    }
    for (const [tick, addrMap] of touchedBalances.entries()) {
      if (deletedTicks.has(tick)) continue;
      for (const addr of addrMap.keys()) {
        this.recordOrigBalance(tick, addr);
      }
    }
    for (const id of deletedOrderIds) {
      this.recordOrigOrder(id);
    }
    for (const id of upsertedOrderIds) {
      this.recordOrigOrder(id);
    }

    // Commit inverse updates to synchronized RAM cache
    for (const tick of deletedTicks) {
      this.tokens.delete(tick);
      this.balances.delete(tick);
      this.sortedHoldersCache.delete(tick);
    }
    for (const tick of updatedTicks) {
      this.tokens.set(tick, workingTokens.get(tick)!);
    }
    for (const [tick, addrMap] of touchedBalances.entries()) {
      if (deletedTicks.has(tick)) continue;
      for (const [addr, bal] of addrMap.entries()) {
        this.setCachedBalance(tick, addr, bal);
      }
    }
    for (const id of deletedOrderIds) {
      const prevOrd = this.marketOrders.get(id);
      if (prevOrd) this.sortedHoldersCache.delete(prevOrd.tick);
      this.marketOrders.delete(id);
    }
    for (const id of upsertedOrderIds) {
      const ord = workingOrders.get(id)!;
      this.marketOrders.set(id, { ...ord });
      this.sortedHoldersCache.delete(ord.tick);
    }

    this.blocksByNumber.delete(target.number);
    this.blocksByHash.delete(target.hash);
    const prevTip = this.blocksByNumber.get(target.number - 1n) ?? null;
    this.tip = prevTip;

    return { rolledBack: target, undoneOps: undoEntries.length };
  }

  /**
   * Produces a deterministic, canonical JSON-serializable snapshot of all protocol state.
   */
  exportSnapshot(): StateSnapshot {
    const tokens = this.getAllTokens().map((t) => ({
      tick: t.tick,
      max: t.max.toString(),
      lim: t.lim.toString(),
      minted: t.minted.toString(),
      ppm: t.ppm,
      drift: t.drift,
      delay: t.delay,
      deployTxHash: t.deployTxHash,
      deployBlockHash: t.deployBlockHash,
      deployBlockNumber: t.deployBlockNumber.toString(),
      startBlock: t.startBlock.toString(),
      deployer: t.deployer,
    }));

    const candidateTicks = this.useCommittedSnapshot()
      ? new Set<string>([...this.balances.keys(), ...this.committedOverlay!.origBalanceTicks])
      : new Set<string>(this.balances.keys());
    const balancesOut: Record<string, Record<string, string>> = {};
    const sortedTicks = Array.from(candidateTicks).sort();
    for (const tick of sortedTicks) {
      const holders = this.getSortedUnlockedBalances(tick);
      if (holders.length > 0) {
        const inner: Record<string, string> = {};
        for (const h of holders) {
          inner[h.address] = h.balance.toString();
        }
        balancesOut[tick] = inner;
      }
    }

    const activeTip = this.getTip();
    return {
      chainId: this.chainId.toString(),
      tip: activeTip
        ? {
            number: activeTip.number.toString(),
            hash: activeTip.hash,
            parentHash: activeTip.parentHash,
          }
        : null,
      tokens,
      balances: balancesOut,
    };
  }

  /**
   * Diagnostic integrity check asserting 100% equivalence between RAM cache and SQLite tables.
   */
  verifyCacheConsistency(): void {
    const dbTokens = this.db
      .prepare("SELECT tick, minted FROM tokens ORDER BY tick ASC")
      .all() as Array<{ tick: string; minted: string }>;
    if (dbTokens.length !== this.tokens.size) {
      throw new Error(`Cache token count mismatch: sql=${dbTokens.length}, ram=${this.tokens.size}`);
    }
    for (const row of dbTokens) {
      const cached = this.tokens.get(row.tick);
      if (!cached || cached.minted.toString() !== row.minted) {
        throw new Error(`Cache token mismatch on ${row.tick}`);
      }
    }

    const dbBals = this.db
      .prepare("SELECT tick, address, balance FROM balances")
      .all() as Array<{ tick: string; address: string; balance: string }>;
    let ramBalCount = 0;
    for (const map of this.balances.values()) ramBalCount += map.size;
    if (dbBals.length !== ramBalCount) {
      throw new Error(`Cache balance count mismatch: sql=${dbBals.length}, ram=${ramBalCount}`);
    }
    for (const b of dbBals) {
      if (this.getBalance(b.tick, b.address).toString() !== b.balance) {
        throw new Error(`Cache balance mismatch for ${b.tick}:${b.address}`);
      }
    }

    const dbOrders = this.db
      .prepare("SELECT id, status FROM market_orders")
      .all() as Array<{ id: string; status: MarketOrderStatus }>;
    if (dbOrders.length !== this.marketOrders.size) {
      throw new Error(`Cache market_orders count mismatch: sql=${dbOrders.length}, ram=${this.marketOrders.size}`);
    }
    for (const o of dbOrders) {
      const cached = this.marketOrders.get(o.id);
      if (!cached || cached.status !== o.status) {
        throw new Error(`Cache market_orders mismatch on ${o.id}`);
      }
    }
  }

  getUndoLogCount(): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS cnt FROM undo_logs")
      .get() as { cnt: number | bigint };
    return Number(row.cnt);
  }

  getMeta(key: string): string | undefined {
    const row = this.db
      .prepare("SELECT value FROM meta WHERE key = ?")
      .get(key) as { value: string } | undefined;
    return row?.value;
  }

  setMeta(key: string, value: string): void {
    this.db
      .prepare(
        `INSERT INTO meta (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`
      )
      .run(key, value);
  }

  /**
   * Verifies that every block above `targetTipNumber` with `applied_count > 0` still retains its complete UndoLog,
   * allowing a lossless in-place rollback without encountering pruned history.
   */
  canRollbackToHeight(targetTipNumber: bigint): boolean {
    const targetSql = targetTipNumber < 0n ? -1 : Number(targetTipNumber);
    const missingRow = this.db
      .prepare(
        `SELECT b.number
         FROM blocks b
         LEFT JOIN (
           SELECT block_number, COUNT(*) AS cnt
           FROM undo_logs
           WHERE block_number > ?
           GROUP BY block_number
         ) u ON u.block_number = b.number
         WHERE b.number > ?
           AND b.applied_count != COALESCE(u.cnt, 0)
         LIMIT 1`
      )
      .get(targetSql, targetSql) as { number: number | bigint } | undefined;
    return missingRow === undefined;
  }

  /**
   * Atomically rolls back indexed blocks down to `targetTipNumber` (inclusive) via UndoLog.
   * Pass `targetTipNumber < earliest.number` (e.g. `-1n`) to roll back all blocks to empty state.
   */
  async rollbackToHeight(targetTipNumber: bigint): Promise<number> {
    return this.runAtomicBatch(
      async () => {
        let rolledBackCount = 0;
        while (true) {
          const tipNow = this.getTip();
          if (!tipNow || tipNow.number <= targetTipNumber) break;
          this.rollbackTipBlock();
          rolledBackCount++;
        }
        return rolledBackCount;
      },
      { multiStep: true }
    );
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.db.close();
  }
}
