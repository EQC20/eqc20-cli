// EQC-20 V1.1 Chain, State Machine, UndoLog & Settlement Telemetry Types (Section 2.5)

export interface ChainReceiptLog {
  address: string;
  topics: string[];
  data: string;
  logIndex?: number;
}

export interface ChainTransaction {
  hash: string;
  transactionIndex: number;
  type?: number; // 0x0 .. 0x4 (Legacy, EIP-2930, EIP-1559, EIP-4844, EIP-7702)
  from: string;
  to: string | null;
  value: bigint | number | string;
  nonce: bigint | number | string;
  input: string | Uint8Array;
  receiptStatus: number; // 1 = success, 0 = revert
  isTopLevel?: boolean; // false = internal call trace (ignored per Section 2.5.1)
  logs?: ChainReceiptLog[]; // Verified L1 receipt logs for Eqc20Market settlement events
}

export interface ChainBlock {
  number: bigint | number;
  hash: string;
  parentHash: string;
  timestamp?: number;
  transactions: ChainTransaction[];
}

export interface StoredBlockHeader {
  number: bigint;
  hash: string;
  parentHash: string;
  timestamp: number;
  txCount: number;
  appliedCount: number;
}

export interface TokenRecord {
  tick: string;
  max: bigint;
  lim: bigint;
  minted: bigint;
  ppm: number;
  drift: number;
  delay: number;
  deployTxHash: string;
  deployBlockHash: string;
  deployBlockNumber: bigint;
  startBlock: bigint;
  deployer: string;
}

export type MarketOrderStatus = "OPEN" | "FILLED" | "CANCELLED";

export interface MarketOrderRecord {
  id: string;
  tick: string;
  seller: string;
  amt: bigint;
  priceWei: bigint;
  status: MarketOrderStatus;
  listedBlock: bigint;
  listedTxHash: string;
  listedTxIndex: number;
  listedTimestamp: number;
  buyer?: string;
  closedBlock?: bigint;
  closedTxHash?: string;
  closedTxIndex?: number;
  closedTimestamp?: number;
}

export type UndoEntry =
  | {
      kind: "deploy";
      tick: string;
    }
  | {
      kind: "mint";
      tick: string;
      miner: string;
      credited: string;
    }
  | {
      kind: "transfer";
      tick: string;
      from: string;
      to: string;
      amt: string;
    }
  | {
      kind: "list";
      tick: string;
      id: string;
      seller: string;
      amt: string;
    }
  | {
      kind: "unlist";
      tick: string;
      id: string;
      seller: string;
      amt: string;
    }
  | {
      kind: "buy";
      tick: string;
      id: string;
      buyer: string;
      amt: string;
    };

export type PipelineStageName =
  | "STAGE1_ADMISSION"
  | "STAGE2_LEXICAL"
  | "STAGE3_STATE_WINDOW"
  | "STAGE4_QUANTUM"
  | "STAGE5_COMMIT";

export type SettlementOutcomeCode =
  | "APPLIED_DEPLOY"
  | "APPLIED_MINT"
  | "APPLIED_TRANSFER"
  | "APPLIED_LIST"
  | "APPLIED_UNLIST"
  | "APPLIED_BUY"
  | "REJECT_INTERNAL_TX"
  | "REJECT_UNSUPPORTED_TX_TYPE"
  | "REJECT_REVERTED"
  | "REJECT_NONZERO_VALUE"
  | "REJECT_CONTRACT_CREATION"
  | "REJECT_INVALID_TX_FIELDS"
  | "REJECT_NON_CANDIDATE_ENVELOPE"
  | "REJECT_PARSE_ERR_HEX"
  | "REJECT_PARSE_ERR_LENGTH"
  | "REJECT_PARSE_ERR_PREFIX"
  | "REJECT_PARSE_ERR_BYTE_RANGE"
  | "REJECT_PARSE_ERR_FORBIDDEN_ESCAPE"
  | "REJECT_PARSE_ERR_RANGE"
  | "REJECT_PARSE_ERR_SCHEMA"
  | "REJECT_SELF_TO_REQUIRED"
  | "REJECT_ZERO_ADDRESS_TRANSFER"
  | "REJECT_MARKET_NOT_ACTIVE"
  | "REJECT_MARKET_TO_REQUIRED"
  | "REJECT_TICK_EXISTS"
  | "REJECT_TICK_NOT_FOUND"
  | "REJECT_SUPPLY_EXHAUSTED"
  | "REJECT_AMT_EXCEEDS_LIM"
  | "REJECT_BEFORE_START_BLOCK"
  | "REJECT_ANCHOR_DRIFT_WINDOW"
  | "REJECT_UNKNOWN_ANCHOR_BLOCK"
  | "REJECT_QUANTUM_SCORE"
  | "REJECT_ONE_MINT_PER_BLOCK"
  | "REJECT_INSUFFICIENT_BALANCE"
  | "REJECT_ORDER_EXISTS"
  | "REJECT_ORDER_NOT_FOUND"
  | "REJECT_ORDER_NOT_OPEN"
  | "REJECT_NOT_ORDER_SELLER"
  | "REJECT_SELF_BUY"
  | "REJECT_PRICE_MISMATCH";

export interface TxSettlementRecord {
  blockNumber: bigint;
  transactionIndex: number;
  logIndex?: number;
  txHash: string;
  from?: string;
  to?: string | null;
  op: "deploy" | "mint" | "transfer" | "list" | "unlist" | "buy" | null;
  tick: string | null;
  requestedAmt?: string;
  applied: boolean;
  stage: PipelineStageName;
  outcome: SettlementOutcomeCode;
  creditedAmt?: string;
  clamped?: boolean;
  orderId?: string;
  priceWei?: string;
  bestDetector?: number;
  bestX?: string;
  bestY?: string;
}

export interface PipelineMetrics {
  totalTransactions: number;
  stage1Rejected: number;
  stage2Rejected: number;
  stage3Rejected: number;
  stage4EvaluatedMints: number;
  stage4RejectedMints: number;
  stage5Rejected: number;
  appliedDeploys: number;
  appliedMints: number;
  appliedTransfers: number;
  appliedLists: number;
  appliedUnlists: number;
  appliedBuys: number;
}

export interface BlockCommitResult {
  blockNumber: bigint;
  blockHash: string;
  reorgRolledBackBlocks: Array<{ number: bigint; hash: string; undoneOps: number }>;
  metrics: PipelineMetrics;
  settlements: TxSettlementRecord[];
}

export interface StateSnapshot {
  chainId: string;
  tip: { number: string; hash: string; parentHash: string } | null;
  tokens: Array<{
    tick: string;
    max: string;
    lim: string;
    minted: string;
    ppm: number;
    drift: number;
    delay: number;
    deployTxHash: string;
    deployBlockHash: string;
    deployBlockNumber: string;
    startBlock: string;
    deployer: string;
  }>;
  balances: Record<string, Record<string, string>>;
}
