// EQC-20 V1.1 Strict Canonical ASCII JSON Parser, Encoder & EIP-7623 Gas Estimator

import {
  CALLDATA_NONZERO_TOKEN,
  CALLDATA_ZERO_TOKEN,
  DATA_PREFIX_BYTES,
  EIP7623_FLOOR_TOKEN_GAS,
  EQC20_MARKET_MAX_PRICE_WEI,
  EQC20_MARKET_MIN_PRICE_WEI,
  MAX_CALLDATA_BYTES,
  MAX_DELAY,
  MAX_DRIFT,
  MAX_PPM,
  MAX_U128,
  MAX_U64,
  MIN_CALLDATA_BYTES,
  MIN_DELAY,
  MIN_DRIFT,
  MIN_PPM,
  STANDARD_TOKEN_GAS,
  SUBPROOF_COUNT,
  TX_BASE_GAS,
  type GasEstimate,
  type ParseResult,
} from "./constants.ts";

const HEX_RE = /^[0-9a-fA-F]*$/;
const ADDRESS_HEX_RE = /^0x[0-9a-fA-F]{40}$/;
const HASH32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
const TICK_RE = /^[A-Z0-9]{4,8}$/;
const QNONCE_SUB_RE = /^[0-9a-f]{8}$/;
const QNONCE_COMPOSITE_RE = /^[0-9a-f]{32}$/;

const DEPLOY_RE =
  /^\{"p":"eqc-20","op":"deploy","tick":"([A-Z0-9]{4,8})","max":"([1-9][0-9]{0,38})","lim":"([1-9][0-9]{0,38})","ppm":([1-9][0-9]{0,5}),"drift":([1-9][0-9]{0,2}),"delay":([1-9][0-9]{0,2})\}$/;

const MINT_RE =
  /^\{"p":"eqc-20","op":"mint","tick":"([A-Z0-9]{4,8})","amt":"([1-9][0-9]{0,38})","anchor":(0|[1-9][0-9]{0,19}),"qnonce":"([0-9a-f]{32})"\}$/;

/**
 * Parses a canonical 32-hex-char composite qnonce into 4 strictly ascending uint32 values
 * (0 <= n0 < n1 < n2 < n3 <= 0xffffffff). Returns null if malformed, unsorted, or containing duplicates.
 */
export function parseCompositeQnonce(qnonce: string): [number, number, number, number] | null {
  if (!QNONCE_COMPOSITE_RE.test(qnonce)) {
    return null;
  }
  const n0 = parseInt(qnonce.slice(0, 8), 16) >>> 0;
  const n1 = parseInt(qnonce.slice(8, 16), 16) >>> 0;
  const n2 = parseInt(qnonce.slice(16, 24), 16) >>> 0;
  const n3 = parseInt(qnonce.slice(24, 32), 16) >>> 0;
  if (!(n0 < n1 && n1 < n2 && n2 < n3)) {
    return null;
  }
  return [n0, n1, n2, n3];
}

/**
 * Formats 4 strictly ascending uint32 sub-nonces into the canonical 32-hex-char composite qnonce.
 */
export function formatCompositeQnonce(subNonces: readonly number[]): string {
  if (subNonces.length !== SUBPROOF_COUNT) {
    throw new Error(`Composite qnonce requires exactly ${SUBPROOF_COUNT} sub-nonces, got ${subNonces.length}`);
  }
  const u0 = subNonces[0]! >>> 0;
  const u1 = subNonces[1]! >>> 0;
  const u2 = subNonces[2]! >>> 0;
  const u3 = subNonces[3]! >>> 0;
  if (!(u0 < u1 && u1 < u2 && u2 < u3)) {
    throw new Error(`Composite qnonce sub-nonces must be strictly ascending: [${u0}, ${u1}, ${u2}, ${u3}]`);
  }
  return (
    formatUint32Qnonce(u0) +
    formatUint32Qnonce(u1) +
    formatUint32Qnonce(u2) +
    formatUint32Qnonce(u3)
  );
}

/**
 * Splits a valid 32-hex composite qnonce into its 4 8-hex sub-nonce strings.
 */
export function splitCompositeQnonceHex(qnonce: string): [string, string, string, string] {
  if (!parseCompositeQnonce(qnonce)) {
    throw new Error(`Invalid canonical 32-hex composite qnonce: ${qnonce}`);
  }
  return [
    qnonce.slice(0, 8),
    qnonce.slice(8, 16),
    qnonce.slice(16, 24),
    qnonce.slice(24, 32),
  ];
}

const TRANSFER_RE =
  /^\{"p":"eqc-20","op":"transfer","tick":"([A-Z0-9]{4,8})","amt":"([1-9][0-9]{0,38})"\}$/;

const ORDER_ID_RE = /^[0-9a-f]{32}$/;

const LIST_RE =
  /^\{"p":"eqc-20","op":"list","id":"([0-9a-f]{32})","tick":"([A-Z0-9]{4,8})","amt":"([1-9][0-9]{0,38})","price":"([1-9][0-9]{0,26})"\}$/;

const UNLIST_RE =
  /^\{"p":"eqc-20","op":"unlist","id":"([0-9a-f]{32})"\}$/;

const BUY_RE =
  /^\{"p":"eqc-20","op":"buy","id":"([0-9a-f]{32})"\}$/;

/**
 * Stage 1 ultra-fast envelope check on raw bytes or hex string before full parsing.
 */
export function hasCandidateEnvelope(input: string | Uint8Array): boolean {
  if (typeof input === "string") {
    const clean = input.startsWith("0x") ? input.slice(2) : input;
    const byteLen = clean.length >>> 1;
    if ((clean.length & 1) !== 0 || byteLen < MIN_CALLDATA_BYTES || byteLen > MAX_CALLDATA_BYTES) {
      return false;
    }
    return clean.slice(0, 12).toLowerCase() === "646174613a2c";
  }
  if (input.length < MIN_CALLDATA_BYTES || input.length > MAX_CALLDATA_BYTES) {
    return false;
  }
  for (let i = 0; i < 6; i++) {
    if (input[i] !== DATA_PREFIX_BYTES[i]) return false;
  }
  return true;
}

/**
 * Strict Canonical ASCII JSON Parser (Section 2.1, EQC-04 & Appendix D J01-J09).
 */
export function parseCanonicalCalldata(input: string | Uint8Array): ParseResult {
  let raw: Buffer;
  if (typeof input === "string") {
    const cleanHex = input.startsWith("0x") ? input.slice(2) : input;
    if (cleanHex.length % 2 !== 0 || !HEX_RE.test(cleanHex)) {
      return { ok: false, code: "ERR_HEX" };
    }
    raw = Buffer.from(cleanHex, "hex");
  } else {
    raw = Buffer.isBuffer(input) ? input : Buffer.from(input);
  }

  if (raw.length < MIN_CALLDATA_BYTES || raw.length > MAX_CALLDATA_BYTES) {
    return { ok: false, code: "ERR_LENGTH" };
  }
  if (!raw.subarray(0, 6).equals(DATA_PREFIX_BYTES)) {
    return { ok: false, code: "ERR_PREFIX" };
  }

  for (let i = 6; i < raw.length; i++) {
    const b = raw[i]!;
    if (b < 0x21 || b > 0x7e) {
      return { ok: false, code: "ERR_BYTE_RANGE" };
    }
    if (b === 0x5c) {
      return { ok: false, code: "ERR_FORBIDDEN_ESCAPE" };
    }
  }

  const body = raw.subarray(6).toString("ascii");

  let m = DEPLOY_RE.exec(body);
  if (m) {
    const tick = m[1]!;
    const maxVal = BigInt(m[2]!);
    const limVal = BigInt(m[3]!);
    const ppm = Number(m[4]!);
    const drift = Number(m[5]!);
    const delay = Number(m[6]!);

    if (maxVal < 1n || maxVal > MAX_U128 || limVal < 1n || limVal > maxVal) {
      return { ok: false, code: "ERR_RANGE" };
    }
    if (
      ppm < MIN_PPM ||
      ppm > MAX_PPM ||
      drift < MIN_DRIFT ||
      drift > MAX_DRIFT ||
      delay < MIN_DELAY ||
      delay > MAX_DELAY
    ) {
      return { ok: false, code: "ERR_RANGE" };
    }
    return {
      ok: true,
      op: "deploy",
      tick,
      max: maxVal.toString(),
      lim: limVal.toString(),
      ppm,
      drift,
      delay,
    };
  }

  m = MINT_RE.exec(body);
  if (m) {
    const tick = m[1]!;
    const amtVal = BigInt(m[2]!);
    const anchorVal = BigInt(m[3]!);
    const qnonce = m[4]!;

    if (amtVal < 1n || amtVal > MAX_U128 || anchorVal > MAX_U64 || !parseCompositeQnonce(qnonce)) {
      return { ok: false, code: "ERR_RANGE" };
    }
    return {
      ok: true,
      op: "mint",
      tick,
      amt: amtVal.toString(),
      anchor: anchorVal.toString(),
      qnonce,
    };
  }

  m = TRANSFER_RE.exec(body);
  if (m) {
    const tick = m[1]!;
    const amtVal = BigInt(m[2]!);
    if (amtVal < 1n || amtVal > MAX_U128) {
      return { ok: false, code: "ERR_RANGE" };
    }
    return {
      ok: true,
      op: "transfer",
      tick,
      amt: amtVal.toString(),
    };
  }

  m = LIST_RE.exec(body);
  if (m) {
    const id = m[1]!;
    const tick = m[2]!;
    const amtVal = BigInt(m[3]!);
    const priceVal = BigInt(m[4]!);
    if (
      amtVal < 1n ||
      amtVal > MAX_U128 ||
      priceVal < EQC20_MARKET_MIN_PRICE_WEI ||
      priceVal > EQC20_MARKET_MAX_PRICE_WEI
    ) {
      return { ok: false, code: "ERR_RANGE" };
    }
    return {
      ok: true,
      op: "list",
      id,
      tick,
      amt: amtVal.toString(),
      price: priceVal.toString(),
    };
  }

  m = UNLIST_RE.exec(body);
  if (m) {
    return {
      ok: true,
      op: "unlist",
      id: m[1]!,
    };
  }

  m = BUY_RE.exec(body);
  if (m) {
    return {
      ok: true,
      op: "buy",
      id: m[1]!,
    };
  }

  return { ok: false, code: "ERR_SCHEMA" };
}

export interface EncodedCalldata {
  ascii: string;
  hex: string;
  bytes: Buffer;
  gas: GasEstimate;
}

function finalizeEncoded(ascii: string): EncodedCalldata {
  const bytes = Buffer.from(ascii, "ascii");
  const check = parseCanonicalCalldata(bytes);
  if (!check.ok) {
    throw new Error(`Generated payload failed canonical verification (${check.code}): ${ascii}`);
  }
  return {
    ascii,
    hex: "0x" + bytes.toString("hex"),
    bytes,
    gas: estimateEip7623Gas(bytes),
  };
}

const POS_INT_STR_RE = /^[1-9][0-9]{0,38}$/;
const U64_STR_RE = /^(0|[1-9][0-9]{0,19})$/;

function toCanonicalPosIntStr(val: bigint | string, label: string): string {
  if (typeof val === "string") {
    if (!POS_INT_STR_RE.test(val)) {
      throw new Error(`Invalid canonical positive integer for ${label}: ${val}`);
    }
    return val;
  }
  if (val < 1n) {
    throw new Error(`Invalid non-positive ${label}: ${val}`);
  }
  return val.toString();
}

function toCanonicalU64Str(val: bigint | number | string, label: string): string {
  if (typeof val === "string") {
    if (!U64_STR_RE.test(val)) {
      throw new Error(`Invalid canonical uint64 string for ${label}: ${val}`);
    }
    return val;
  }
  const b = BigInt(val);
  if (b < 0n || b > MAX_U64) {
    throw new Error(`Out-of-range uint64 for ${label}: ${val}`);
  }
  return b.toString();
}

export function encodeDeployCalldata(params: {
  tick: string;
  max: bigint | string;
  lim: bigint | string;
  ppm: number;
  drift: number;
  delay: number;
}): EncodedCalldata {
  if (!TICK_RE.test(params.tick)) {
    throw new Error(`Invalid tick: ${params.tick}`);
  }
  const maxStr = toCanonicalPosIntStr(params.max, "max");
  const limStr = toCanonicalPosIntStr(params.lim, "lim");
  const ascii = `data:,{"p":"eqc-20","op":"deploy","tick":"${params.tick}","max":"${maxStr}","lim":"${limStr}","ppm":${params.ppm},"drift":${params.drift},"delay":${params.delay}}`;
  return finalizeEncoded(ascii);
}

export function encodeMintCalldata(params: {
  tick: string;
  amt: bigint | string;
  anchor: bigint | number | string;
  qnonce: string;
}): EncodedCalldata {
  if (!TICK_RE.test(params.tick)) {
    throw new Error(`Invalid tick: ${params.tick}`);
  }
  if (!parseCompositeQnonce(params.qnonce)) {
    throw new Error(
      `Invalid 32-hex strictly-ascending 4-part composite qnonce: ${params.qnonce}`
    );
  }
  const amtStr = toCanonicalPosIntStr(params.amt, "amt");
  const anchorStr = toCanonicalU64Str(params.anchor, "anchor");
  const ascii = `data:,{"p":"eqc-20","op":"mint","tick":"${params.tick}","amt":"${amtStr}","anchor":${anchorStr},"qnonce":"${params.qnonce}"}`;
  return finalizeEncoded(ascii);
}

export function isValidSingleSubQnonce(subQnonce: string): boolean {
  return QNONCE_SUB_RE.test(subQnonce);
}

export function encodeTransferCalldata(params: {
  tick: string;
  amt: bigint | string;
}): EncodedCalldata {
  if (!TICK_RE.test(params.tick)) {
    throw new Error(`Invalid tick: ${params.tick}`);
  }
  const amtStr = toCanonicalPosIntStr(params.amt, "amt");
  const ascii = `data:,{"p":"eqc-20","op":"transfer","tick":"${params.tick}","amt":"${amtStr}"}`;
  return finalizeEncoded(ascii);
}

export function encodeListCalldata(params: {
  id: string;
  tick: string;
  amt: bigint | string;
  price: bigint | string;
}): EncodedCalldata {
  if (!ORDER_ID_RE.test(params.id)) {
    throw new Error(`Invalid 32-hex lowercase order id: ${params.id}`);
  }
  if (!TICK_RE.test(params.tick)) {
    throw new Error(`Invalid tick: ${params.tick}`);
  }
  const amtStr = toCanonicalPosIntStr(params.amt, "amt");
  const priceStr = toCanonicalPosIntStr(params.price, "price");
  const priceBig = BigInt(priceStr);
  if (priceBig < EQC20_MARKET_MIN_PRICE_WEI || priceBig > EQC20_MARKET_MAX_PRICE_WEI) {
    throw new Error(`Order price out of range [${EQC20_MARKET_MIN_PRICE_WEI}..${EQC20_MARKET_MAX_PRICE_WEI}] wei`);
  }
  const ascii = `data:,{"p":"eqc-20","op":"list","id":"${params.id}","tick":"${params.tick}","amt":"${amtStr}","price":"${priceStr}"}`;
  return finalizeEncoded(ascii);
}

export function encodeUnlistCalldata(params: { id: string }): EncodedCalldata {
  if (!ORDER_ID_RE.test(params.id)) {
    throw new Error(`Invalid 32-hex lowercase order id: ${params.id}`);
  }
  const ascii = `data:,{"p":"eqc-20","op":"unlist","id":"${params.id}"}`;
  return finalizeEncoded(ascii);
}

export function encodeBuyCalldata(params: { id: string }): EncodedCalldata {
  if (!ORDER_ID_RE.test(params.id)) {
    throw new Error(`Invalid 32-hex lowercase order id: ${params.id}`);
  }
  const ascii = `data:,{"p":"eqc-20","op":"buy","id":"${params.id}"}`;
  return finalizeEncoded(ascii);
}

/**
 * EIP-7623 Calldata Floor & Standard Execution Gas Estimator (Section 2.1.3).
 * Assumes Mainnet Type-2 tx to plain non-delegated EOA with empty AccessList.
 */
export function estimateEip7623Gas(input: string | Uint8Array): GasEstimate {
  let bytes: Uint8Array;
  if (typeof input === "string") {
    if (input.startsWith("data:,")) {
      bytes = Buffer.from(input, "ascii");
    } else {
      const clean = input.startsWith("0x") ? input.slice(2) : input;
      if (clean.length % 2 !== 0 || !HEX_RE.test(clean)) {
        throw new Error("Invalid hex input for gas estimation");
      }
      bytes = Buffer.from(clean, "hex");
    }
  } else {
    bytes = input;
  }

  let zeroBytes = 0;
  let nonZeroBytes = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) {
      zeroBytes++;
    } else {
      nonZeroBytes++;
    }
  }

  const tokens = zeroBytes * CALLDATA_ZERO_TOKEN + nonZeroBytes * CALLDATA_NONZERO_TOKEN;
  const standardExecutionGas = TX_BASE_GAS + tokens * STANDARD_TOKEN_GAS;
  const eip7623FloorGas = TX_BASE_GAS + tokens * EIP7623_FLOOR_TOKEN_GAS;
  const settledGas = Math.max(standardExecutionGas, eip7623FloorGas);

  return {
    byteLength: bytes.length,
    zeroBytes,
    nonZeroBytes,
    tokens,
    standardExecutionGas,
    eip7623FloorGas,
    settledGas,
  };
}

export function normalizeAddress20(addr: string): string {
  const prefixed = addr.startsWith("0x") ? addr : "0x" + addr;
  if (!ADDRESS_HEX_RE.test(prefixed)) {
    throw new Error(`Invalid 20-byte Ethereum address: ${addr}`);
  }
  return prefixed.toLowerCase();
}

export function normalizeHash32(hash: string): string {
  const prefixed = hash.startsWith("0x") ? hash : "0x" + hash;
  if (!HASH32_HEX_RE.test(prefixed)) {
    throw new Error(`Invalid 32-byte hash: ${hash}`);
  }
  return prefixed.toLowerCase();
}

export function formatUint32Qnonce(qnonceU32: number): string {
  return (qnonceU32 >>> 0).toString(16).padStart(8, "0");
}
