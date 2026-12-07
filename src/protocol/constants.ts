// EQC-20 V1.2 Formal Protocol Constants & Types

export const PROTOCOL_ID = "eqc-20" as const;
export const PROTOCOL_VERSION = "eqc-20:v1.2" as const;

export const DOMAIN_TAG_BYTES: Buffer = Buffer.from("eqc-20:v1.2\x00", "ascii"); // 12 bytes
export const DATA_PREFIX_BYTES: Buffer = Buffer.from("data:,", "ascii"); // 6 bytes (0x646174613a2c)

export const SUBPROOF_COUNT = 4;
export const QNONCE_HEX_LEN = SUBPROOF_COUNT * 8; // 32 lowercase hex chars (4 strictly ascending uint32s)
export const CURVE_MAX_BONUS_BPS = 4_600; // +46% ppm ceiling at 100% minted (~4x difficulty span)
export const DEFAULT_GENESIS_PPM = 39_000; // ~30s initial 16-thread mint -> ~120s at tail (56,940 ppm)
export const SINGLE_MINT_PER_ADDR_PER_BLOCK_HEIGHT = 26_579_170n; // Forward-only Mainnet activation height: max 1 applied mint per address per block

// EQC-20 L1 Atomic Marketplace Settlement Guard (Ethereum Mainnet Block #26,579,308)
export const EQC20_MARKET_ADDRESS = "0xc735fdbd0b0452318f3f2ad30cecb02cafb5cbd1" as const;
export const EQC20_MARKET_CHECKSUM = "0xC735FDbd0B0452318F3f2AD30CEcB02CAFB5CBD1" as const;
export const EQC20_MARKET_ACTIVATION_HEIGHT = 26_579_308n;
export const EQC20_MARKET_FEE_BPS = 100; // 1.00% protocol fee (99.00% direct to seller)
export const EQC20_MARKET_MIN_PRICE_WEI = 100n;
export const EQC20_MARKET_MAX_PRICE_WEI: bigint = (1n << 88n) - 1n; // ~309,485,009 ETH (uint88 packed slot)
export const ORDER_ID_HEX_LEN = 32; // 16-byte (128-bit) lowercase hex order identifier
export const EQC20_MARKET_TOPIC_ORDER_CANCELLED =
  "0x9abe98d7d9ddbcf3e397c0a0cd1441d88cbb48aec1ceddc494e9239419394e50" as const;
export const EQC20_MARKET_TOPIC_ORDER_FILLED =
  "0x46c72cadf4cc21d26ad2c5d997836b8f02e2904ed08f5ebd8e460c34bcb6e52c" as const;

export const MIN_CALLDATA_BYTES = 7;
export const MAX_CALLDATA_BYTES = 192;
export const SEED_PREIMAGE_BYTES = 148;
export const SEED_HASH_BYTES = 32;

export const QUBITS = 14;
export const DIM = 1 << QUBITS; // 16,384
export const STAGES = 3;
export const INTERNAL_H = STAGES * QUBITS; // 42
export const TOTAL_H = QUBITS + INTERNAL_H; // 56
export const DETECTOR_COUNT = 32;

export const DENOM: bigint = 1n << BigInt(TOTAL_H); // 2^56 = 72,057,594,037,927,936n
export const SCALE = 1_000_000n;
export const GALOIS_MAX_ABS_COMPONENT = 1 << (TOTAL_H / 2); // 2^28 = 268,435,456

export const MAX_U128: bigint = (1n << 128n) - 1n;
export const MAX_U64: bigint = (1n << 64n) - 1n;
export const MAX_U32 = 0xffff_ffff;

export const MIN_PPM = 1;
export const MAX_PPM = 999_999;
export const MIN_DRIFT = 1;
export const MAX_DRIFT = 64;
export const MIN_DELAY = 5;
export const MAX_DELAY = 64;

export const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000" as const;

// EIP-7623 Ethereum Mainnet Gas Constants
export const TX_BASE_GAS = 21_000;
export const CALLDATA_ZERO_TOKEN = 1;
export const CALLDATA_NONZERO_TOKEN = 4;
export const STANDARD_TOKEN_GAS = 4; // 16 gas per non-zero byte, 4 gas per zero byte
export const EIP7623_FLOOR_TOKEN_GAS = 10; // 40 gas per non-zero byte, 10 gas per zero byte

export type ParserErrorCode =
  | "ERR_HEX"
  | "ERR_LENGTH"
  | "ERR_PREFIX"
  | "ERR_BYTE_RANGE"
  | "ERR_FORBIDDEN_ESCAPE"
  | "ERR_RANGE"
  | "ERR_SCHEMA";

export interface DeployPayload {
  ok: true;
  op: "deploy";
  tick: string;
  max: string;
  lim: string;
  ppm: number;
  drift: number;
  delay: number;
}

export interface MintPayload {
  ok: true;
  op: "mint";
  tick: string;
  amt: string;
  anchor: string;
  qnonce: string;
}

export interface TransferPayload {
  ok: true;
  op: "transfer";
  tick: string;
  amt: string;
}

export interface ListPayload {
  ok: true;
  op: "list";
  id: string;
  tick: string;
  amt: string;
  price: string;
}

export interface UnlistPayload {
  ok: true;
  op: "unlist";
  id: string;
}

export interface BuyPayload {
  ok: true;
  op: "buy";
  id: string;
}

export interface ParseFailure {
  ok: false;
  code: ParserErrorCode;
}

export type ParseSuccess =
  | DeployPayload
  | MintPayload
  | TransferPayload
  | ListPayload
  | UnlistPayload
  | BuyPayload;
export type ParseResult = ParseSuccess | ParseFailure;

export interface SeedContextBase {
  chainId: bigint | number | string;
  deployTxHash: string;
  deployBlockHash: string;
  minerAddress: string;
  anchorBlockHash: string;
  txNonce: bigint | number | string;
}

export interface SeedContext extends SeedContextBase {
  qnonce: string;
}

export interface StageGateSchedule {
  phases: number[];
  cnots: Array<[number, number]>;
}

export interface QuantumEvaluationResult {
  passed: boolean;
  detectors: number[];
  bestDetector: number;
  bestAmplitude: [number, number, number, number];
  bestX: string;
  bestY: string;
  stageSchedule: StageGateSchedule[];
}

export interface QuantumScoreSummary {
  passed: boolean;
  bestDetector: number;
  bestAmplitude: [number, number, number, number];
  bestX: bigint;
  bestY: bigint;
}

export interface GasEstimate {
  byteLength: number;
  zeroBytes: number;
  nonZeroBytes: number;
  tokens: number;
  standardExecutionGas: number;
  eip7623FloorGas: number;
  settledGas: number;
}
