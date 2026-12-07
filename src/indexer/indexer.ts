// EQC-20 V1.1 5-Stage Short-Circuit Parallel Indexer & Automatic Reorg Engine (Section 2.5)

import { availableParallelism } from "node:os";
import {
  EQC20_MARKET_ACTIVATION_HEIGHT,
  EQC20_MARKET_ADDRESS,
  EQC20_MARKET_TOPIC_ORDER_CANCELLED,
  EQC20_MARKET_TOPIC_ORDER_FILLED,
  MAX_U64,
  SINGLE_MINT_PER_ADDR_PER_BLOCK_HEIGHT,
  ZERO_ADDRESS,
  type ParseSuccess,
} from "../protocol/constants.ts";
import {
  formatUint32Qnonce,
  hasCandidateEnvelope,
  normalizeAddress20,
  normalizeHash32,
  parseCanonicalCalldata,
  parseCompositeQnonce,
} from "../protocol/parser.ts";
import { computeEffectivePpm } from "../protocol/quantum.ts";
import { deriveSeed } from "../protocol/seed.ts";
import { QuantumWorkerPool } from "../worker/pool.ts";
import type { VerifyBatchItemOutput, VerifyBatchTaskItem } from "../worker/quantum-worker.ts";
import { SqliteStateStore } from "./storage.ts";
import type {
  BlockCommitResult,
  ChainBlock,
  ChainReceiptLog,
  ChainTransaction,
  MarketOrderRecord,
  PipelineMetrics,
  SettlementOutcomeCode,
  StateSnapshot,
  StoredBlockHeader,
  TokenRecord,
  TxSettlementRecord,
  UndoEntry,
} from "./types.ts";

export interface Eqc20IndexerOptions {
  chainId: bigint | number;
  dbPath?: string;
  threads?: number;
  pool?: QuantumWorkerPool;
  persistSettlements?: boolean;
  undoRetentionBlocks?: number;
  singleMintPerBlockFrom?: bigint | number;
  marketAddress?: string;
  marketActivationHeight?: bigint | number;
}

const HEX_DATA_PREFIX = "646174613a2c";

/**
 * Determines whether a transaction settlement belongs in SQLite `settlements` history.
 * Persists all valid or rejected EQC-20 protocol candidates while dropping unrelated L1 ETH/DeFi/ERC-20 noise.
 */
function isEqc20SettlementRelevant(
  txInput: string | Uint8Array,
  settlement: TxSettlementRecord
): boolean {
  if (settlement.tick !== null || settlement.applied) {
    return true;
  }
  let raw: Buffer;
  if (typeof txInput === "string") {
    const clean = txInput.startsWith("0x") ? txInput.slice(2) : txInput;
    if ((clean.length & 1) !== 0 || clean.length < 14 || clean.length > 1024) {
      return false;
    }
    if (clean.slice(0, 12).toLowerCase() !== HEX_DATA_PREFIX) {
      return false;
    }
    try {
      raw = Buffer.from(clean, "hex");
    } catch {
      return false;
    }
  } else {
    if (txInput.length < 7 || txInput.length > 512) {
      return false;
    }
    if (
      txInput[0] !== 0x64 ||
      txInput[1] !== 0x61 ||
      txInput[2] !== 0x74 ||
      txInput[3] !== 0x61 ||
      txInput[4] !== 0x3a ||
      txInput[5] !== 0x2c
    ) {
      return false;
    }
    raw = Buffer.isBuffer(txInput) ? txInput : Buffer.from(txInput);
  }
  const body = raw.subarray(6).toString("latin1").toLowerCase();
  return (
    body.includes("eqc-20") ||
    body.includes('"qnonce"') ||
    (body.includes("\\") && body.includes("c-20"))
  );
}

const ZERO_PAD_16_HEX = "00000000000000000000000000000000";
const ZERO_PAD_12_HEX = "000000000000000000000000";

interface VerifiedMarketCloseEvent {
  kind: "buy" | "unlist";
  id: string;
  seller: string;
  buyer?: string;
  priceWei?: bigint;
  logIndex: number;
}

function parseBytes16Topic(topic: string | undefined): string | null {
  if (typeof topic !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(topic)) return null;
  const lower = topic.slice(2).toLowerCase();
  if (lower.slice(32) !== ZERO_PAD_16_HEX) return null;
  return lower.slice(0, 32);
}

function parseAddressTopic(topic: string | undefined): string | null {
  if (typeof topic !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(topic)) return null;
  const lower = topic.slice(2).toLowerCase();
  if (lower.slice(0, 24) !== ZERO_PAD_12_HEX) return null;
  return "0x" + lower.slice(24);
}

/**
 * Extracts verified `OrderFilled` and `OrderCancelled` events emitted by `Eqc20Market`
 * from a non-reverted transaction's receipt logs (supports EIP-7702 / ERC-4337 smart accounts
 * while strictly keeping `list` restricted to top-level EOA calldata).
 */
function extractVerifiedMarketCloseEvents(
  logs: ChainReceiptLog[] | undefined,
  marketAddress: string
): VerifiedMarketCloseEvent[] {
  if (!Array.isArray(logs) || logs.length === 0) return [];
  const ordered = [...logs].sort((a, b) => (a.logIndex ?? 0) - (b.logIndex ?? 0));
  const out: VerifiedMarketCloseEvent[] = [];

  for (const lg of ordered) {
    if (!lg || typeof lg.address !== "string" || !Array.isArray(lg.topics) || lg.topics.length < 3) {
      continue;
    }
    let logAddr: string;
    try {
      logAddr = normalizeAddress20(lg.address);
    } catch {
      continue;
    }
    if (logAddr !== marketAddress) continue;

    const topic0 = String(lg.topics[0] ?? "").toLowerCase();
    if (topic0 === EQC20_MARKET_TOPIC_ORDER_FILLED) {
      if (lg.topics.length !== 4) continue;
      const id = parseBytes16Topic(lg.topics[1]);
      const seller = parseAddressTopic(lg.topics[2]);
      const buyer = parseAddressTopic(lg.topics[3]);
      if (!id || !seller || !buyer) continue;
      if (typeof lg.data !== "string" || !/^0x[0-9a-fA-F]{128}$/.test(lg.data)) continue;
      const priceWei = BigInt("0x" + lg.data.slice(2, 66));
      out.push({ kind: "buy", id, seller, buyer, priceWei, logIndex: lg.logIndex ?? out.length });
    } else if (topic0 === EQC20_MARKET_TOPIC_ORDER_CANCELLED) {
      if (lg.topics.length !== 3) continue;
      const id = parseBytes16Topic(lg.topics[1]);
      const seller = parseAddressTopic(lg.topics[2]);
      if (!id || !seller) continue;
      out.push({ kind: "unlist", id, seller, logIndex: lg.logIndex ?? out.length });
    }
  }

  return out;
}

interface Stage2PassedItem {
  tx: ChainTransaction;
  normHash: string;
  normFrom: string;
  normTo: string;
  valBig: bigint;
  txNonce: bigint;
  parsed: ParseSuccess | null;
  marketCloseLogs: VerifiedMarketCloseEvent[];
}

export class Eqc20Indexer {
  readonly store: SqliteStateStore;
  readonly marketAddress: string;
  readonly marketActivationHeight: bigint;
  private readonly pool: QuantumWorkerPool;
  private readonly ownsPool: boolean;
  private readonly singleMintPerBlockFrom: bigint;

  constructor(options: Eqc20IndexerOptions) {
    this.store = new SqliteStateStore({
      dbPath: options.dbPath,
      chainId: options.chainId,
      persistSettlements: options.persistSettlements,
      undoRetentionBlocks: options.undoRetentionBlocks,
    });
    this.ownsPool = !options.pool;
    const defaultThreads = Math.min(availableParallelism(), 8);
    this.pool = options.pool ?? new QuantumWorkerPool(options.threads ?? defaultThreads);
    this.singleMintPerBlockFrom =
      options.singleMintPerBlockFrom !== undefined
        ? BigInt(options.singleMintPerBlockFrom)
        : SINGLE_MINT_PER_ADDR_PER_BLOCK_HEIGHT;
    this.marketAddress = options.marketAddress
      ? normalizeAddress20(options.marketAddress)
      : EQC20_MARKET_ADDRESS;
    this.marketActivationHeight =
      options.marketActivationHeight !== undefined
        ? BigInt(options.marketActivationHeight)
        : BigInt(options.chainId) === 1n
          ? EQC20_MARKET_ACTIVATION_HEIGHT
          : 0n;
  }

  getTip(): StoredBlockHeader | null {
    return this.store.getTip();
  }

  getToken(tick: string): TokenRecord | undefined {
    return this.store.getToken(tick);
  }

  getAllTokens(): TokenRecord[] {
    return this.store.getAllTokens();
  }

  getBalance(tick: string, address: string): bigint {
    return this.store.getBalance(tick, normalizeAddress20(address));
  }

  exportSnapshot(): StateSnapshot {
    return this.store.exportSnapshot();
  }

  /**
   * Synchronizes a single confirmed block or a competing canonical fork segment.
   * Automatically detects parentHash divergence, rolls back via UndoLog to the common ancestor,
   * and replays the new canonical chain segment in deterministic block order.
   */
  async syncBlocks(blocks: ChainBlock[]): Promise<BlockCommitResult[]> {
    return this.store.runAtomicBatch(
      async () => {
        const results: BlockCommitResult[] = [];
        for (const block of blocks) {
          results.push(await this.ingestConfirmedBlockInner(block));
        }
        return results;
      },
      { multiStep: blocks.length > 1 }
    );
  }

  /**
   * Ingests a single confirmed canonical block (Mempool transactions are strictly forbidden).
   */
  async ingestConfirmedBlock(block: ChainBlock): Promise<BlockCommitResult> {
    return this.store.runAtomicBatch(() => this.ingestConfirmedBlockInner(block));
  }

  private validateAndSortTransactions(block: ChainBlock, blockNum: bigint): ChainTransaction[] {
    const sortedTxs = [...block.transactions].sort(
      (a, b) => a.transactionIndex - b.transactionIndex
    );
    const seenTxIndices = new Set<number>();
    const seenTxHashes = new Set<string>();
    for (const tx of sortedTxs) {
      if (!Number.isInteger(tx.transactionIndex) || tx.transactionIndex < 0) {
        throw new Error(`Invalid transactionIndex: ${tx.transactionIndex}`);
      }
      if (seenTxIndices.has(tx.transactionIndex)) {
        throw new Error(
          `Duplicate transactionIndex ${tx.transactionIndex} in block #${blockNum}`
        );
      }
      seenTxIndices.add(tx.transactionIndex);

      const lowerHash = tx.hash.toLowerCase();
      if (seenTxHashes.has(lowerHash)) {
        throw new Error(`Duplicate tx.hash ${tx.hash} in block #${blockNum}`);
      }
      seenTxHashes.add(lowerHash);
    }
    return sortedTxs;
  }

  private async ingestConfirmedBlockInner(block: ChainBlock): Promise<BlockCommitResult> {
    const blockNum = BigInt(block.number);
    if (blockNum < 0n || blockNum > MAX_U64) {
      throw new Error(`Invalid block number: ${block.number}`);
    }
    const blockHash = normalizeHash32(block.hash);
    const parentHash = normalizeHash32(block.parentHash);
    if (blockHash === parentHash) {
      throw new Error(`Invalid block ${blockNum}: hash equals parentHash`);
    }

    // Pre-validate new block transaction structure BEFORE touching any rollback state
    const sortedTxs = this.validateAndSortTransactions(block, blockNum);

    const reorgRolledBackBlocks: Array<{ number: bigint; hash: string; undoneOps: number }> = [];
    const currentTip = this.store.getTip();

    if (currentTip) {
      // Idempotent duplicate check across the ENTIRE canonical chain (not just tip!)
      const existingCanonical = this.store.getBlockByHash(blockHash);
      if (existingCanonical) {
        if (existingCanonical.number !== blockNum) {
          throw new Error(
            `Block hash ${blockHash} already indexed at height #${existingCanonical.number}, got #${blockNum}`
          );
        }
        return {
          blockNumber: blockNum,
          blockHash,
          reorgRolledBackBlocks: [],
          metrics: {
            totalTransactions: sortedTxs.length,
            stage1Rejected: 0,
            stage2Rejected: 0,
            stage3Rejected: 0,
            stage4EvaluatedMints: 0,
            stage4RejectedMints: 0,
            stage5Rejected: 0,
            appliedDeploys: 0,
            appliedMints: 0,
            appliedTransfers: 0,
            appliedLists: 0,
            appliedUnlists: 0,
            appliedBuys: 0,
          },
          settlements: [],
        };
      }

      if (blockNum === currentTip.number + 1n && parentHash === currentTip.hash) {
        // Standard contiguous canonical head extension
      } else {
        // Check if parentHash is a known ancestor in our local chain -> Automatic Reorg!
        const ancestor = this.store.getBlockByHash(parentHash);
        const earliest = this.store.getEarliestBlock();
        if (ancestor) {
          if (ancestor.number + 1n !== blockNum) {
            throw new Error(
              `Invalid block height #${blockNum}: parent ${parentHash} is at height #${ancestor.number}`
            );
          }

          // Roll back local tip block-by-block down to common ancestor using UndoLog
          while (true) {
            const tipNow = this.store.getTip();
            if (!tipNow || tipNow.hash === ancestor.hash) break;
            const { rolledBack, undoneOps } = this.store.rollbackTipBlock();
            reorgRolledBackBlocks.push({
              number: rolledBack.number,
              hash: rolledBack.hash,
              undoneOps,
            });
          }
        } else if (earliest && blockNum === earliest.number) {
          // Root / start-block reorg: replacement block is at our earliest indexed height,
          // whose parent predates our startBlock and is not stored locally.
          // Roll back all indexed blocks via UndoLog to empty state, then apply #blockNum.
          while (this.store.getTip()) {
            const { rolledBack, undoneOps } = this.store.rollbackTipBlock();
            reorgRolledBackBlocks.push({
              number: rolledBack.number,
              hash: rolledBack.hash,
              undoneOps,
            });
          }
        } else {
          throw new Error(
            `Disjoint block #${blockNum} (${blockHash}): parentHash ${parentHash} not found in indexed chain (tip #${currentTip.number} ${currentTip.hash})`
          );
        }
      }
    }

    return this.applyConnectedBlock(sortedTxs, block, blockNum, blockHash, parentHash, reorgRolledBackBlocks);
  }

  private async applyConnectedBlock(
    sortedTxs: ChainTransaction[],
    block: ChainBlock,
    blockNum: bigint,
    blockHash: string,
    parentHash: string,
    reorgRolledBackBlocks: Array<{ number: bigint; hash: string; undoneOps: number }>
  ): Promise<BlockCommitResult> {
    const metrics: PipelineMetrics = {
      totalTransactions: sortedTxs.length,
      stage1Rejected: 0,
      stage2Rejected: 0,
      stage3Rejected: 0,
      stage4EvaluatedMints: 0,
      stage4RejectedMints: 0,
      stage5Rejected: 0,
      appliedDeploys: 0,
      appliedMints: 0,
      appliedTransfers: 0,
      appliedLists: 0,
      appliedUnlists: 0,
      appliedBuys: 0,
    };

    const settlementsByIndex = new Map<number, TxSettlementRecord>();
    const stage2Survivors: Stage2PassedItem[] = [];

    // =========================================================================
    // STAGE 1 & STAGE 2: Cheap Admission, Envelope, Lexical & Canonical Regex
    // =========================================================================
    for (const tx of sortedTxs) {
      let normTxHash = tx.hash;
      try {
        normTxHash = normalizeHash32(tx.hash);
      } catch {
        metrics.stage1Rejected++;
        settlementsByIndex.set(tx.transactionIndex, {
          blockNumber: blockNum,
          transactionIndex: tx.transactionIndex,
          txHash: tx.hash,
          op: null,
          tick: null,
          applied: false,
          stage: "STAGE1_ADMISSION",
          outcome: "REJECT_INVALID_TX_FIELDS",
        });
        continue;
      }

      if (tx.isTopLevel === false) {
        metrics.stage1Rejected++;
        settlementsByIndex.set(tx.transactionIndex, {
          blockNumber: blockNum,
          transactionIndex: tx.transactionIndex,
          txHash: normTxHash,
          op: null,
          tick: null,
          applied: false,
          stage: "STAGE1_ADMISSION",
          outcome: "REJECT_INTERNAL_TX",
        });
        continue;
      }

      const txType = tx.type ?? 2;
      if (!Number.isInteger(txType) || txType < 0 || txType > 4) {
        metrics.stage1Rejected++;
        settlementsByIndex.set(tx.transactionIndex, {
          blockNumber: blockNum,
          transactionIndex: tx.transactionIndex,
          txHash: normTxHash,
          op: null,
          tick: null,
          applied: false,
          stage: "STAGE1_ADMISSION",
          outcome: "REJECT_UNSUPPORTED_TX_TYPE",
        });
        continue;
      }

      if (tx.receiptStatus !== 1) {
        metrics.stage1Rejected++;
        settlementsByIndex.set(tx.transactionIndex, {
          blockNumber: blockNum,
          transactionIndex: tx.transactionIndex,
          txHash: normTxHash,
          op: null,
          tick: null,
          applied: false,
          stage: "STAGE1_ADMISSION",
          outcome: "REJECT_REVERTED",
        });
        continue;
      }

      let valBig: bigint;
      let nonceBig: bigint;
      let normFrom: string;
      try {
        valBig = BigInt(tx.value);
        nonceBig = BigInt(tx.nonce);
        normFrom = normalizeAddress20(tx.from);
      } catch {
        metrics.stage1Rejected++;
        settlementsByIndex.set(tx.transactionIndex, {
          blockNumber: blockNum,
          transactionIndex: tx.transactionIndex,
          txHash: normTxHash,
          op: null,
          tick: null,
          applied: false,
          stage: "STAGE1_ADMISSION",
          outcome: "REJECT_INVALID_TX_FIELDS",
        });
        continue;
      }

      if (valBig < 0n || nonceBig < 0n || nonceBig > MAX_U64) {
        metrics.stage1Rejected++;
        settlementsByIndex.set(tx.transactionIndex, {
          blockNumber: blockNum,
          transactionIndex: tx.transactionIndex,
          txHash: normTxHash,
          op: null,
          tick: null,
          applied: false,
          stage: "STAGE1_ADMISSION",
          outcome: "REJECT_INVALID_TX_FIELDS",
        });
        continue;
      }

      const marketActive = blockNum >= this.marketActivationHeight;
      const verifiedMarketCloseLogs = marketActive
        ? extractVerifiedMarketCloseEvents(tx.logs, this.marketAddress)
        : [];
      let preNormTo: string | null = null;
      if (tx.to !== null && tx.to !== undefined) {
        try {
          preNormTo = normalizeAddress20(tx.to);
        } catch {
          preNormTo = null;
        }
      }

      const admitViaMarketLogsOrReject = (
        stage: "STAGE1_ADMISSION" | "STAGE2_LEXICAL",
        outcome: SettlementOutcomeCode,
        op: TxSettlementRecord["op"] = null,
        tick: string | null = null
      ): void => {
        if (verifiedMarketCloseLogs.length > 0) {
          stage2Survivors.push({
            tx,
            normHash: normTxHash,
            normFrom,
            normTo: preNormTo ?? "",
            valBig,
            txNonce: nonceBig,
            parsed: null,
            marketCloseLogs: verifiedMarketCloseLogs,
          });
          return;
        }
        if (stage === "STAGE1_ADMISSION") {
          metrics.stage1Rejected++;
        } else {
          metrics.stage2Rejected++;
        }
        settlementsByIndex.set(tx.transactionIndex, {
          blockNumber: blockNum,
          transactionIndex: tx.transactionIndex,
          txHash: normTxHash,
          op,
          tick,
          applied: false,
          stage,
          outcome,
        });
      };

      const mayCarryMarketBuyValue =
        marketActive &&
        preNormTo !== null &&
        preNormTo === this.marketAddress &&
        hasCandidateEnvelope(tx.input);

      if (valBig !== 0n && !mayCarryMarketBuyValue) {
        admitViaMarketLogsOrReject("STAGE1_ADMISSION", "REJECT_NONZERO_VALUE");
        continue;
      }

      if (tx.to === null || tx.to === undefined) {
        admitViaMarketLogsOrReject("STAGE1_ADMISSION", "REJECT_CONTRACT_CREATION");
        continue;
      }

      if (preNormTo === null) {
        admitViaMarketLogsOrReject("STAGE1_ADMISSION", "REJECT_INVALID_TX_FIELDS");
        continue;
      }
      const normTo = preNormTo;

      if (!hasCandidateEnvelope(tx.input)) {
        admitViaMarketLogsOrReject("STAGE1_ADMISSION", "REJECT_NON_CANDIDATE_ENVELOPE");
        continue;
      }

      // Stage 2: Strict Canonical ASCII JSON + Op-specific tx.to invariants
      const parsed = parseCanonicalCalldata(tx.input);
      if (!parsed.ok) {
        admitViaMarketLogsOrReject("STAGE2_LEXICAL", `REJECT_PARSE_${parsed.code}`);
        continue;
      }

      if (parsed.op !== "buy" && valBig !== 0n) {
        admitViaMarketLogsOrReject(
          "STAGE1_ADMISSION",
          "REJECT_NONZERO_VALUE",
          parsed.op,
          "tick" in parsed ? parsed.tick : null
        );
        continue;
      }

      if (parsed.op === "list" || parsed.op === "unlist" || parsed.op === "buy") {
        if (!marketActive) {
          admitViaMarketLogsOrReject(
            "STAGE2_LEXICAL",
            "REJECT_MARKET_NOT_ACTIVE",
            parsed.op,
            parsed.op === "list" ? parsed.tick : null
          );
          continue;
        }
        if (normTo !== this.marketAddress) {
          admitViaMarketLogsOrReject(
            "STAGE2_LEXICAL",
            "REJECT_MARKET_TO_REQUIRED",
            parsed.op,
            parsed.op === "list" ? parsed.tick : null
          );
          continue;
        }
      }

      if ((parsed.op === "deploy" || parsed.op === "mint") && normTo !== normFrom) {
        admitViaMarketLogsOrReject("STAGE2_LEXICAL", "REJECT_SELF_TO_REQUIRED", parsed.op, parsed.tick);
        continue;
      }

      if (parsed.op === "transfer") {
        if (normTo === ZERO_ADDRESS) {
          admitViaMarketLogsOrReject("STAGE2_LEXICAL", "REJECT_ZERO_ADDRESS_TRANSFER", "transfer", parsed.tick);
          continue;
        }
        if (marketActive && normTo === this.marketAddress) {
          admitViaMarketLogsOrReject("STAGE2_LEXICAL", "REJECT_MARKET_TO_REQUIRED", "transfer", parsed.tick);
          continue;
        }
      }

      stage2Survivors.push({
        tx,
        normHash: normTxHash,
        normFrom,
        normTo,
        valBig,
        txNonce: nonceBig,
        parsed,
        marketCloseLogs: verifiedMarketCloseLogs,
      });
    }

    // =========================================================================
    // STAGE 3: RAM Pre-Filter for Candidate Mints (Supply, Lim, Delay & Drift)
    // Note: Because delay >= 5, tokens deployed in THIS block cannot be minted
    // in THIS block (anchor <= blockNum - 1 < blockNum + 5), so frozen token
    // metadata from prior blocks is 100% sufficient for parallel Mint evaluation.
    // =========================================================================
    const parallelTasks: VerifyBatchTaskItem[] = [];
    const stage3PassedSet = new Set<number>();

    for (const item of stage2Survivors) {
      if (!item.parsed || item.parsed.op !== "mint") continue;
      const txIdx = item.tx.transactionIndex;
      const tok = this.store.getToken(item.parsed.tick);

      if (!tok) {
        metrics.stage3Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: item.parsed.tick,
          applied: false,
          stage: "STAGE3_STATE_WINDOW",
          outcome: "REJECT_TICK_NOT_FOUND",
        });
        continue;
      }

      if (tok.minted >= tok.max) {
        metrics.stage3Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: item.parsed.tick,
          applied: false,
          stage: "STAGE3_STATE_WINDOW",
          outcome: "REJECT_SUPPLY_EXHAUSTED",
        });
        continue;
      }

      const amtBig = BigInt(item.parsed.amt);
      if (amtBig > tok.lim) {
        metrics.stage3Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: item.parsed.tick,
          applied: false,
          stage: "STAGE3_STATE_WINDOW",
          outcome: "REJECT_AMT_EXCEEDS_LIM",
        });
        continue;
      }

      const anchorBig = BigInt(item.parsed.anchor);
      if (anchorBig < tok.startBlock) {
        metrics.stage3Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: item.parsed.tick,
          applied: false,
          stage: "STAGE3_STATE_WINDOW",
          outcome: "REJECT_BEFORE_START_BLOCK",
        });
        continue;
      }

      const driftAge = blockNum - anchorBig;
      if (driftAge < 1n || driftAge > BigInt(tok.drift)) {
        metrics.stage3Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: item.parsed.tick,
          applied: false,
          stage: "STAGE3_STATE_WINDOW",
          outcome: "REJECT_ANCHOR_DRIFT_WINDOW",
        });
        continue;
      }

      const anchorHdr = this.store.getBlockByNumber(anchorBig);
      if (!anchorHdr) {
        metrics.stage3Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: item.parsed.tick,
          applied: false,
          stage: "STAGE3_STATE_WINDOW",
          outcome: "REJECT_UNKNOWN_ANCHOR_BLOCK",
        });
        continue;
      }

      const subNonces = parseCompositeQnonce(item.parsed.qnonce);
      if (!subNonces) {
        metrics.stage2Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: item.parsed.tick,
          applied: false,
          stage: "STAGE2_LEXICAL",
          outcome: "REJECT_PARSE_ERR_RANGE",
        });
        continue;
      }

      const effectivePpm = computeEffectivePpm(tok.ppm, tok.minted, tok.max);
      const seeds = subNonces.map((subU32) =>
        deriveSeed({
          chainId: this.store.chainId,
          deployTxHash: tok.deployTxHash,
          deployBlockHash: tok.deployBlockHash,
          minerAddress: item.normFrom,
          anchorBlockHash: anchorHdr.hash,
          txNonce: item.txNonce,
          qnonce: formatUint32Qnonce(subU32),
        })
      );

      stage3PassedSet.add(txIdx);
      parallelTasks.push({
        id: txIdx,
        seeds,
        ppm: effectivePpm,
      });
    }

    // =========================================================================
    // STAGE 4: Stateless Multi-Core Worker Pool Parallel Quantum Evaluation
    // When single-mint-per-address-per-block is active (blockNum >= singleMintPerBlockFrom),
    // evaluate each sender's earliest Stage-3-passing candidate in parallel first, and only
    // evaluate fallback candidates from the same sender if their earlier candidate failed Stage 4!
    // =========================================================================
    const enforceSingleMintPerAddr = blockNum >= this.singleMintPerBlockFrom;
    const quantumResultsByTxIdx = new Map<number, VerifyBatchItemOutput>();

    if (!enforceSingleMintPerAddr) {
      metrics.stage4EvaluatedMints = parallelTasks.length;
      if (parallelTasks.length > 0) {
        const batchOutputs = await this.pool.verifyBatch(parallelTasks);
        for (const out of batchOutputs) {
          quantumResultsByTxIdx.set(out.id, out);
        }
      }
    } else if (parallelTasks.length > 0) {
      const taskByTxIdx = new Map<number, VerifyBatchTaskItem>();
      for (const t of parallelTasks) taskByTxIdx.set(t.id, t);

      const queuesBySenderTick = new Map<string, VerifyBatchTaskItem[]>();
      for (const item of stage2Survivors) {
        if (!item.parsed || item.parsed.op !== "mint") continue;
        const task = taskByTxIdx.get(item.tx.transactionIndex);
        if (!task) continue;
        const key = `${item.parsed.tick}:${item.normFrom}`;
        const q = queuesBySenderTick.get(key);
        if (q) q.push(task);
        else queuesBySenderTick.set(key, [task]);
      }

      let pendingSenders = Array.from(queuesBySenderTick.values()).map((tasks) => ({
        tasks,
        cursor: 0,
      }));

      while (pendingSenders.length > 0) {
        const wave = pendingSenders.map((s) => s.tasks[s.cursor]!);
        metrics.stage4EvaluatedMints += wave.length;
        const outputs = await this.pool.verifyBatch(wave);
        const outById = new Map<number, VerifyBatchItemOutput>();
        for (const out of outputs) {
          quantumResultsByTxIdx.set(out.id, out);
          outById.set(out.id, out);
        }
        const nextPending: typeof pendingSenders = [];
        for (const s of pendingSenders) {
          const curTask = s.tasks[s.cursor]!;
          const curOut = outById.get(curTask.id)!;
          // Only evaluate a subsequent tx from the same sender if this one failed Stage 4
          if (!curOut.passed && s.cursor + 1 < s.tasks.length) {
            s.cursor += 1;
            nextPending.push(s);
          }
        }
        pendingSenders = nextPending;
      }
    }

    // =========================================================================
    // STAGE 5: Deterministic Serial State Commit by transactionIndex Ascending
    // =========================================================================
    const workingTokens = new Map<string, TokenRecord>();
    const newTokens: TokenRecord[] = [];
    const updatedMintedTicks = new Set<string>();
    const workingBalances = new Map<string, Map<string, bigint>>();
    const workingOrders = new Map<string, MarketOrderRecord>();
    const upsertedOrdersMap = new Map<string, MarketOrderRecord>();
    const undoEntries: UndoEntry[] = [];
    const mintedSendersInBlock = new Set<string>();

    const getWorkingOrder = (id: string): MarketOrderRecord | undefined => {
      const local = workingOrders.get(id);
      if (local) return local;
      const persisted = this.store.getMarketOrder(id);
      if (persisted) {
        const clone = { ...persisted };
        workingOrders.set(id, clone);
        return clone;
      }
      return undefined;
    };

    const getWorkingToken = (tick: string): TokenRecord | undefined => {
      const local = workingTokens.get(tick);
      if (local) return local;
      const persisted = this.store.getToken(tick);
      if (persisted) {
        workingTokens.set(tick, persisted);
        return persisted;
      }
      return undefined;
    };

    const getWorkingBalance = (tick: string, addr: string): bigint => {
      const local = workingBalances.get(tick)?.get(addr);
      if (local !== undefined) return local;
      return this.store.getBalance(tick, addr);
    };

    const setWorkingBalance = (tick: string, addr: string, val: bigint): void => {
      let tMap = workingBalances.get(tick);
      if (!tMap) {
        tMap = new Map<string, bigint>();
        workingBalances.set(tick, tMap);
      }
      tMap.set(addr, val);
    };

    const extraLogSettlementsByIndex = new Map<number, TxSettlementRecord[]>();
    const appendExtraLogSettlement = (txIdx: number, rec: TxSettlementRecord): void => {
      const list = extraLogSettlementsByIndex.get(txIdx);
      if (list) list.push(rec);
      else extraLogSettlementsByIndex.set(txIdx, [rec]);
    };

    const applyMarketCloseLogsForItem = (
      item: Stage2PassedItem,
      skipOrderId: string | null = null
    ): void => {
      if (item.marketCloseLogs.length === 0) return;
      const txIdx = item.tx.transactionIndex;
      let appliedLogOps = 0;

      for (let evPos = 0; evPos < item.marketCloseLogs.length; evPos++) {
        const ev = item.marketCloseLogs[evPos]!;
        if (skipOrderId !== null && ev.id === skipOrderId) {
          continue;
        }
        const resolvedLogIdx =
          typeof ev.logIndex === "number" && ev.logIndex >= 0 ? ev.logIndex : evPos;

        if (ev.kind === "unlist") {
          const ord = getWorkingOrder(ev.id);
          if (!ord || ord.status !== "OPEN" || ord.seller !== ev.seller) {
            continue;
          }
          ord.status = "CANCELLED";
          ord.closedBlock = blockNum;
          ord.closedTxHash = item.normHash;
          ord.closedTxIndex = txIdx;
          ord.closedTimestamp = block.timestamp ?? 0;
          upsertedOrdersMap.set(ord.id, ord);

          setWorkingBalance(ord.tick, ord.seller, getWorkingBalance(ord.tick, ord.seller) + ord.amt);
          undoEntries.push({
            kind: "unlist",
            tick: ord.tick,
            id: ord.id,
            seller: ord.seller,
            amt: ord.amt.toString(),
          });
          metrics.appliedUnlists++;
          appliedLogOps++;

          const logRec: TxSettlementRecord = {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            logIndex: resolvedLogIdx,
            txHash: item.normHash,
            from: ord.seller,
            to: this.marketAddress,
            op: "unlist",
            tick: ord.tick,
            requestedAmt: ord.amt.toString(),
            orderId: ord.id,
            priceWei: ord.priceWei.toString(),
            applied: true,
            stage: "STAGE5_COMMIT",
            outcome: "APPLIED_UNLIST",
          };
          if (!item.parsed && appliedLogOps === 1) {
            settlementsByIndex.set(txIdx, logRec);
          } else {
            appendExtraLogSettlement(txIdx, logRec);
          }
        } else if (ev.kind === "buy") {
          const ord = getWorkingOrder(ev.id);
          if (
            !ord ||
            ord.status !== "OPEN" ||
            ord.seller !== ev.seller ||
            !ev.buyer ||
            ev.buyer === ord.seller ||
            ev.priceWei !== ord.priceWei
          ) {
            continue;
          }
          ord.status = "FILLED";
          ord.buyer = ev.buyer;
          ord.closedBlock = blockNum;
          ord.closedTxHash = item.normHash;
          ord.closedTxIndex = txIdx;
          ord.closedTimestamp = block.timestamp ?? 0;
          upsertedOrdersMap.set(ord.id, ord);

          setWorkingBalance(ord.tick, ev.buyer, getWorkingBalance(ord.tick, ev.buyer) + ord.amt);
          undoEntries.push({
            kind: "buy",
            tick: ord.tick,
            id: ord.id,
            buyer: ev.buyer,
            amt: ord.amt.toString(),
          });
          metrics.appliedBuys++;
          appliedLogOps++;

          const logRec: TxSettlementRecord = {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            logIndex: resolvedLogIdx,
            txHash: item.normHash,
            from: ev.buyer,
            to: ord.seller,
            op: "buy",
            tick: ord.tick,
            requestedAmt: ord.amt.toString(),
            creditedAmt: ord.amt.toString(),
            orderId: ord.id,
            priceWei: ord.priceWei.toString(),
            applied: true,
            stage: "STAGE5_COMMIT",
            outcome: "APPLIED_BUY",
          };
          if (!item.parsed && appliedLogOps === 1) {
            settlementsByIndex.set(txIdx, logRec);
          } else {
            appendExtraLogSettlement(txIdx, logRec);
          }
        }
      }

      if (!item.parsed && appliedLogOps === 0) {
        const firstEv = item.marketCloseLogs[0]!;
        const existing = getWorkingOrder(firstEv.id);
        const outcome: SettlementOutcomeCode = !existing
          ? "REJECT_ORDER_NOT_FOUND"
          : existing.status !== "OPEN"
            ? "REJECT_ORDER_NOT_OPEN"
            : firstEv.kind === "unlist"
              ? "REJECT_NOT_ORDER_SELLER"
              : firstEv.buyer === existing.seller
                ? "REJECT_SELF_BUY"
                : "REJECT_PRICE_MISMATCH";
        metrics.stage5Rejected++;
        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          from: firstEv.kind === "buy" ? firstEv.buyer : firstEv.seller,
          to: this.marketAddress,
          op: firstEv.kind,
          tick: existing?.tick ?? null,
          orderId: firstEv.id,
          applied: false,
          stage: "STAGE5_COMMIT",
          outcome,
        });
      }
    };

    const processTopLevelParsedItem = (item: Stage2PassedItem): string | null => {
      const txIdx = item.tx.transactionIndex;
      const p = item.parsed;
      if (!p) return null;

      if (p.op === "deploy") {
        if (getWorkingToken(p.tick)) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "deploy",
            tick: p.tick,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_TICK_EXISTS",
          });
          return null;
        }

        const tok: TokenRecord = {
          tick: p.tick,
          max: BigInt(p.max),
          lim: BigInt(p.lim),
          minted: 0n,
          ppm: p.ppm,
          drift: p.drift,
          delay: p.delay,
          deployTxHash: item.normHash,
          deployBlockHash: blockHash,
          deployBlockNumber: blockNum,
          startBlock: blockNum + BigInt(p.delay),
          deployer: item.normFrom,
        };
        workingTokens.set(p.tick, tok);
        newTokens.push(tok);
        undoEntries.push({ kind: "deploy", tick: p.tick });
        metrics.appliedDeploys++;

        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "deploy",
          tick: p.tick,
          applied: true,
          stage: "STAGE5_COMMIT",
          outcome: "APPLIED_DEPLOY",
        });
        return null;
      }

      if (p.op === "mint") {
        // Already rejected at Stage 3?
        if (!stage3PassedSet.has(txIdx)) return null;

        const senderTickKey = `${p.tick}:${item.normFrom}`;
        if (enforceSingleMintPerAddr && mintedSendersInBlock.has(senderTickKey)) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "mint",
            tick: p.tick,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_ONE_MINT_PER_BLOCK",
          });
          return null;
        }

        const tok = getWorkingToken(p.tick)!;
        const qRes = quantumResultsByTxIdx.get(txIdx);
        if (!qRes) {
          // Only reachable if an earlier Stage-4-passing tx from the same (tick, sender) hit supply exhaustion in this block
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "mint",
            tick: p.tick,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_SUPPLY_EXHAUSTED",
          });
          return null;
        }

        if (!qRes.passed) {
          metrics.stage4RejectedMints++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "mint",
            tick: p.tick,
            applied: false,
            stage: "STAGE4_QUANTUM",
            outcome: "REJECT_QUANTUM_SCORE",
            bestDetector: qRes.bestDetector,
            bestX: qRes.bestX,
            bestY: qRes.bestY,
          });
          return null;
        }

        if (tok.minted >= tok.max) {
          // Exhausted earlier in THIS block!
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "mint",
            tick: p.tick,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_SUPPLY_EXHAUSTED",
            bestDetector: qRes.bestDetector,
            bestX: qRes.bestX,
            bestY: qRes.bestY,
          });
          return null;
        }

        const amtBig = BigInt(p.amt);
        const remaining = tok.max - tok.minted;
        const credited = amtBig <= remaining ? amtBig : remaining;
        const clamped = credited < amtBig;

        tok.minted += credited;
        updatedMintedTicks.add(p.tick);
        if (enforceSingleMintPerAddr) {
          mintedSendersInBlock.add(senderTickKey);
        }

        const prevBal = getWorkingBalance(p.tick, item.normFrom);
        setWorkingBalance(p.tick, item.normFrom, prevBal + credited);

        undoEntries.push({
          kind: "mint",
          tick: p.tick,
          miner: item.normFrom,
          credited: credited.toString(),
        });
        metrics.appliedMints++;

        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "mint",
          tick: p.tick,
          applied: true,
          stage: "STAGE5_COMMIT",
          outcome: "APPLIED_MINT",
          creditedAmt: credited.toString(),
          clamped,
          bestDetector: qRes.bestDetector,
          bestX: qRes.bestX,
          bestY: qRes.bestY,
        });
        return null;
      }

      if (p.op === "transfer") {
        if (!getWorkingToken(p.tick)) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "transfer",
            tick: p.tick,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_TICK_NOT_FOUND",
          });
          return null;
        }

        const amtBig = BigInt(p.amt);
        const senderBal = getWorkingBalance(p.tick, item.normFrom);
        if (senderBal < amtBig) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "transfer",
            tick: p.tick,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_INSUFFICIENT_BALANCE",
          });
          return null;
        }

        if (item.normFrom !== item.normTo) {
          setWorkingBalance(p.tick, item.normFrom, senderBal - amtBig);
          const recipientBal = getWorkingBalance(p.tick, item.normTo);
          setWorkingBalance(p.tick, item.normTo, recipientBal + amtBig);
        }

        undoEntries.push({
          kind: "transfer",
          tick: p.tick,
          from: item.normFrom,
          to: item.normTo,
          amt: amtBig.toString(),
        });
        metrics.appliedTransfers++;

        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "transfer",
          tick: p.tick,
          applied: true,
          stage: "STAGE5_COMMIT",
          outcome: "APPLIED_TRANSFER",
        });
        return null;
      }

      if (p.op === "list") {
        if (!getWorkingToken(p.tick)) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "list",
            tick: p.tick,
            orderId: p.id,
            priceWei: p.price,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_TICK_NOT_FOUND",
          });
          return null;
        }
        if (getWorkingOrder(p.id)) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "list",
            tick: p.tick,
            orderId: p.id,
            priceWei: p.price,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_ORDER_EXISTS",
          });
          return null;
        }

        const amtBig = BigInt(p.amt);
        const priceBig = BigInt(p.price);
        const sellerBal = getWorkingBalance(p.tick, item.normFrom);
        if (sellerBal < amtBig) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "list",
            tick: p.tick,
            orderId: p.id,
            priceWei: p.price,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_INSUFFICIENT_BALANCE",
          });
          return null;
        }

        setWorkingBalance(p.tick, item.normFrom, sellerBal - amtBig);
        const ord: MarketOrderRecord = {
          id: p.id,
          tick: p.tick,
          seller: item.normFrom,
          amt: amtBig,
          priceWei: priceBig,
          status: "OPEN",
          listedBlock: blockNum,
          listedTxHash: item.normHash,
          listedTxIndex: txIdx,
          listedTimestamp: block.timestamp ?? 0,
        };
        workingOrders.set(p.id, ord);
        upsertedOrdersMap.set(p.id, ord);
        undoEntries.push({
          kind: "list",
          tick: p.tick,
          id: p.id,
          seller: item.normFrom,
          amt: amtBig.toString(),
        });
        metrics.appliedLists++;

        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "list",
          tick: p.tick,
          requestedAmt: p.amt,
          creditedAmt: p.price,
          orderId: p.id,
          priceWei: p.price,
          applied: true,
          stage: "STAGE5_COMMIT",
          outcome: "APPLIED_LIST",
        });
        return null;
      }

      if (p.op === "unlist") {
        const ord = getWorkingOrder(p.id);
        if (!ord) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "unlist",
            tick: null,
            orderId: p.id,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_ORDER_NOT_FOUND",
          });
          return p.id;
        }
        if (ord.status !== "OPEN") {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "unlist",
            tick: ord.tick,
            orderId: p.id,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_ORDER_NOT_OPEN",
          });
          return p.id;
        }
        if (ord.seller !== item.normFrom) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "unlist",
            tick: ord.tick,
            orderId: p.id,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_NOT_ORDER_SELLER",
          });
          return p.id;
        }

        ord.status = "CANCELLED";
        ord.closedBlock = blockNum;
        ord.closedTxHash = item.normHash;
        ord.closedTxIndex = txIdx;
        ord.closedTimestamp = block.timestamp ?? 0;
        upsertedOrdersMap.set(ord.id, ord);

        setWorkingBalance(ord.tick, ord.seller, getWorkingBalance(ord.tick, ord.seller) + ord.amt);
        undoEntries.push({
          kind: "unlist",
          tick: ord.tick,
          id: ord.id,
          seller: ord.seller,
          amt: ord.amt.toString(),
        });
        metrics.appliedUnlists++;

        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          op: "unlist",
          tick: ord.tick,
          requestedAmt: ord.amt.toString(),
          orderId: ord.id,
          priceWei: ord.priceWei.toString(),
          applied: true,
          stage: "STAGE5_COMMIT",
          outcome: "APPLIED_UNLIST",
        });
        return p.id;
      }

      if (p.op === "buy") {
        const ord = getWorkingOrder(p.id);
        if (!ord) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "buy",
            tick: null,
            orderId: p.id,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_ORDER_NOT_FOUND",
          });
          return p.id;
        }
        if (ord.status !== "OPEN") {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "buy",
            tick: ord.tick,
            orderId: p.id,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_ORDER_NOT_OPEN",
          });
          return p.id;
        }
        if (ord.seller === item.normFrom) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "buy",
            tick: ord.tick,
            orderId: p.id,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_SELF_BUY",
          });
          return p.id;
        }
        if (item.valBig !== ord.priceWei) {
          metrics.stage5Rejected++;
          settlementsByIndex.set(txIdx, {
            blockNumber: blockNum,
            transactionIndex: txIdx,
            txHash: item.normHash,
            op: "buy",
            tick: ord.tick,
            orderId: p.id,
            applied: false,
            stage: "STAGE5_COMMIT",
            outcome: "REJECT_PRICE_MISMATCH",
          });
          return p.id;
        }

        ord.status = "FILLED";
        ord.buyer = item.normFrom;
        ord.closedBlock = blockNum;
        ord.closedTxHash = item.normHash;
        ord.closedTxIndex = txIdx;
        ord.closedTimestamp = block.timestamp ?? 0;
        upsertedOrdersMap.set(ord.id, ord);

        setWorkingBalance(ord.tick, item.normFrom, getWorkingBalance(ord.tick, item.normFrom) + ord.amt);
        undoEntries.push({
          kind: "buy",
          tick: ord.tick,
          id: ord.id,
          buyer: item.normFrom,
          amt: ord.amt.toString(),
        });
        metrics.appliedBuys++;

        settlementsByIndex.set(txIdx, {
          blockNumber: blockNum,
          transactionIndex: txIdx,
          txHash: item.normHash,
          from: item.normFrom,
          to: ord.seller,
          op: "buy",
          tick: ord.tick,
          requestedAmt: ord.amt.toString(),
          creditedAmt: ord.amt.toString(),
          orderId: ord.id,
          priceWei: ord.priceWei.toString(),
          applied: true,
          stage: "STAGE5_COMMIT",
          outcome: "APPLIED_BUY",
        });
        return p.id;
      }

      return null;
    };

    for (const item of stage2Survivors) {
      const handledCloseOrderId = item.parsed ? processTopLevelParsedItem(item) : null;
      applyMarketCloseLogsForItem(item, handledCloseOrderId);
    }

    const updatedMinted = Array.from(updatedMintedTicks).map((tick) => ({
      tick,
      minted: workingTokens.get(tick)!.minted,
    }));

    const updatedBalances: Array<{ tick: string; address: string; balance: bigint }> = [];
    for (const [tick, addrMap] of workingBalances.entries()) {
      for (const [address, balance] of addrMap.entries()) {
        updatedBalances.push({ tick, address, balance });
      }
    }

    const survivorByIndex = new Map<number, Stage2PassedItem>();
    for (const s of stage2Survivors) {
      survivorByIndex.set(s.tx.transactionIndex, s);
    }

    const settlements = sortedTxs.map((tx) => {
      const rec = settlementsByIndex.get(tx.transactionIndex)!;
      const surv = survivorByIndex.get(tx.transactionIndex);
      let fromAddr = rec.from;
      let toAddr = rec.to;
      if (!fromAddr) {
        try {
          fromAddr = normalizeAddress20(tx.from);
        } catch {
          fromAddr = tx.from;
        }
      }
      if (toAddr === undefined) {
        if (tx.to === null) {
          toAddr = null;
        } else {
          try {
            toAddr = normalizeAddress20(tx.to);
          } catch {
            toAddr = tx.to;
          }
        }
      }
      let requestedAmt = rec.requestedAmt;
      let orderId = rec.orderId;
      let priceWei = rec.priceWei;
      if (surv?.parsed) {
        if (!requestedAmt) {
          if (
            surv.parsed.op === "mint" ||
            surv.parsed.op === "transfer" ||
            surv.parsed.op === "list"
          ) {
            requestedAmt = surv.parsed.amt;
          } else if (surv.parsed.op === "deploy") {
            requestedAmt = surv.parsed.max;
          }
        }
        if (
          !orderId &&
          (surv.parsed.op === "list" || surv.parsed.op === "unlist" || surv.parsed.op === "buy")
        ) {
          orderId = surv.parsed.id;
        }
        if (!priceWei) {
          if (surv.parsed.op === "list") {
            priceWei = surv.parsed.price;
          } else if (surv.parsed.op === "buy" && surv.valBig > 0n) {
            priceWei = surv.valBig.toString();
          }
        }
      }
      return {
        ...rec,
        from: fromAddr,
        to: toAddr,
        requestedAmt,
        ...(orderId !== undefined ? { orderId } : {}),
        ...(priceWei !== undefined ? { priceWei } : {}),
      };
    });
    const appliedCount =
      metrics.appliedDeploys +
      metrics.appliedMints +
      metrics.appliedTransfers +
      metrics.appliedLists +
      metrics.appliedUnlists +
      metrics.appliedBuys;

    const header: StoredBlockHeader = {
      number: blockNum,
      hash: blockHash,
      parentHash,
      timestamp: block.timestamp ?? 0,
      txCount: sortedTxs.length,
      appliedCount,
    };

    const persistedSettlements: TxSettlementRecord[] = [];
    for (let i = 0; i < sortedTxs.length; i++) {
      const tx = sortedTxs[i]!;
      const s = settlements[i]!;
      if (isEqc20SettlementRelevant(tx.input, s)) {
        persistedSettlements.push(s);
      }
      const extras = extraLogSettlementsByIndex.get(tx.transactionIndex);
      if (extras) {
        for (const ex of extras) {
          persistedSettlements.push(ex);
        }
      }
    }

    this.store.commitBlock(header, {
      newTokens,
      updatedMinted,
      updatedBalances,
      upsertedOrders: Array.from(upsertedOrdersMap.values()),
      undoEntries,
      settlements: persistedSettlements,
    });

    return {
      blockNumber: blockNum,
      blockHash,
      reorgRolledBackBlocks,
      metrics,
      settlements,
    };
  }

  async close(): Promise<void> {
    await this.store.waitForIdle();
    if (this.ownsPool) {
      await this.pool.close();
    }
    this.store.close();
  }
}
