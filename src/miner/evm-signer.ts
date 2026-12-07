// Zero-Dependency Ethereum Cryptography & EIP-1559 Transaction Signer
// Implements Keccak-256 (0x01 pad), secp256k1 ECDSA (RFC 6979 + EIP-2 low-S + ecrecover self-check),
// EIP-55 Checksum Addresses, Canonical RLP, and EIP-1559 (Type-2) Raw Transactions.

import { createHmac } from "node:crypto";

// ============================================================================
// 1. Original Ethereum Keccak-256 (rate = 136 bytes, domain suffix = 0x01)
// ============================================================================

const KECCAK_RC: readonly bigint[] = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC: readonly number[] = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: readonly number[] = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

const MASK_64 = 0xffffffffffffffffn;

function rotl64(x: bigint, s: number): bigint {
  return ((x << BigInt(s)) | (x >> BigInt(64 - s))) & MASK_64;
}

function keccakF1600(state: BigUint64Array): void {
  const bc = new BigUint64Array(5);
  for (let round = 0; round < 24; round++) {
    // Theta
    for (let i = 0; i < 5; i++) {
      bc[i] =
        state[i]! ^
        state[i + 5]! ^
        state[i + 10]! ^
        state[i + 15]! ^
        state[i + 20]!;
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5]! ^ rotl64(bc[(i + 1) % 5]!, 1);
      for (let j = 0; j < 25; j += 5) {
        state[j + i] = (state[j + i]! ^ t) & MASK_64;
      }
    }

    // Rho & Pi
    let t = state[1]!;
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i]!;
      const tmp = state[j]!;
      state[j] = rotl64(t, KECCAK_ROTC[i]!);
      t = tmp;
    }

    // Chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) {
        bc[i] = state[j + i]!;
      }
      for (let i = 0; i < 5; i++) {
        state[j + i] = (bc[i]! ^ ((~bc[(i + 1) % 5]! & MASK_64) & bc[(i + 2) % 5]!)) & MASK_64;
      }
    }

    // Iota
    state[0] = (state[0]! ^ KECCAK_RC[round]!) & MASK_64;
  }
}

export function keccak256(input: Uint8Array): Buffer {
  const rate = 136; // 1088 bits
  const state = new BigUint64Array(25);
  const block = Buffer.alloc(rate);

  let offset = 0;
  while (offset + rate <= input.length) {
    block.set(input.subarray(offset, offset + rate), 0);
    for (let i = 0; i < 17; i++) {
      state[i] = (state[i]! ^ block.readBigUInt64LE(i * 8)) & MASK_64;
    }
    keccakF1600(state);
    offset += rate;
  }

  block.fill(0);
  const rem = input.length - offset;
  if (rem > 0) {
    block.set(input.subarray(offset), 0);
  }
  block[rem] = 0x01; // Original Keccak domain byte (NOT SHA3 0x06)
  block[rate - 1] = block[rate - 1]! ^ 0x80;

  for (let i = 0; i < 17; i++) {
    state[i] = (state[i]! ^ block.readBigUInt64LE(i * 8)) & MASK_64;
  }
  keccakF1600(state);

  const out = Buffer.allocUnsafe(32);
  for (let i = 0; i < 4; i++) {
    out.writeBigUInt64LE(state[i]!, i * 8);
  }
  return out;
}

// ============================================================================
// 2. secp256k1 Elliptic Curve Arithmetic, RFC 6979 Signing & ecrecover
// ============================================================================

const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_HALF_N = SECP_N >> 1n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function mod(a: bigint, m = SECP_P): bigint {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modInv(a: bigint, m = SECP_P): bigint {
  let t = 0n;
  let newT = 1n;
  let r = m;
  let newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("Scalar is not invertible");
  return t < 0n ? t + m : t;
}

function modPow(base: bigint, exp: bigint, m = SECP_P): bigint {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) res = (res * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return res;
}

interface JacobianPoint {
  x: bigint;
  y: bigint;
  z: bigint;
}

const POINT_ZERO: JacobianPoint = { x: 0n, y: 1n, z: 0n };
const POINT_G: JacobianPoint = { x: SECP_GX, y: SECP_GY, z: 1n };

function doubleJacobian(pt: JacobianPoint): JacobianPoint {
  if (pt.z === 0n || pt.y === 0n) return POINT_ZERO;
  const x = pt.x;
  const y = pt.y;
  const z = pt.z;
  const y2 = (y * y) % SECP_P;
  const s = (4n * x * y2) % SECP_P;
  const m = (3n * ((x * x) % SECP_P)) % SECP_P; // a = 0 on secp256k1
  const x3 = mod(m * m - 2n * s);
  const y4 = (y2 * y2) % SECP_P;
  const y3 = mod(m * (s - x3) - 8n * y4);
  const z3 = (2n * y * z) % SECP_P;
  return { x: x3, y: y3, z: z3 };
}

function addJacobian(p1: JacobianPoint, p2: JacobianPoint): JacobianPoint {
  if (p1.z === 0n) return p2;
  if (p2.z === 0n) return p1;

  const z1z1 = (p1.z * p1.z) % SECP_P;
  const z2z2 = (p2.z * p2.z) % SECP_P;
  const u1 = (p1.x * z2z2) % SECP_P;
  const u2 = (p2.x * z1z1) % SECP_P;
  const s1 = (p1.y * ((p2.z * z2z2) % SECP_P)) % SECP_P;
  const s2 = (p2.y * ((p1.z * z1z1) % SECP_P)) % SECP_P;

  if (u1 === u2) {
    return s1 === s2 ? doubleJacobian(p1) : POINT_ZERO;
  }

  const h = mod(u2 - u1);
  const i = mod(4n * h * h);
  const j = (h * i) % SECP_P;
  const r = mod(2n * (s2 - s1));
  const v = (u1 * i) % SECP_P;

  const x3 = mod(r * r - j - 2n * v);
  const y3 = mod(r * (v - x3) - 2n * s1 * j);
  const z3 = mod(((p1.z + p2.z) * (p1.z + p2.z) - z1z1 - z2z2) * h);
  return { x: x3, y: y3, z: z3 };
}

function scalarMul(pt: JacobianPoint, scalar: bigint): JacobianPoint {
  let k = mod(scalar, SECP_N);
  if (k === 0n) return POINT_ZERO;
  let result = POINT_ZERO;
  let addend = pt;
  while (k > 0n) {
    if ((k & 1n) === 1n) {
      result = addJacobian(result, addend);
    }
    addend = doubleJacobian(addend);
    k >>= 1n;
  }
  return result;
}

function toAffine(pt: JacobianPoint): { x: bigint; y: bigint } {
  if (pt.z === 0n) throw new Error("Point at infinity has no affine coordinates");
  const invZ = modInv(pt.z, SECP_P);
  const invZ2 = (invZ * invZ) % SECP_P;
  const invZ3 = (invZ2 * invZ) % SECP_P;
  return {
    x: (pt.x * invZ2) % SECP_P,
    y: (pt.y * invZ3) % SECP_P,
  };
}

function bigintTo32BytesBE(val: bigint): Buffer {
  const buf = Buffer.alloc(32);
  let v = val;
  for (let i = 31; i >= 0; i--) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

function bytes32ToBigIntBE(buf: Uint8Array): bigint {
  let v = 0n;
  for (let i = 0; i < buf.length; i++) {
    v = (v << 8n) | BigInt(buf[i]!);
  }
  return v;
}

export function parsePrivateKey(rawKey: string): bigint {
  const clean = rawKey.trim().startsWith("0x") ? rawKey.trim().slice(2) : rawKey.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("Invalid private key: expected 64 hex characters (32 bytes)");
  }
  const d = BigInt("0x" + clean);
  if (d <= 0n || d >= SECP_N) {
    throw new Error("Private key scalar out of valid secp256k1 range");
  }
  return d;
}

export function toChecksumAddress(address: string): string {
  const lower = (address.startsWith("0x") ? address.slice(2) : address).toLowerCase();
  if (!/^[0-9a-f]{40}$/.test(lower)) {
    throw new Error(`Invalid 20-byte Ethereum address: ${address}`);
  }
  const hashHex = keccak256(Buffer.from(lower, "ascii")).toString("hex");
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const ch = lower[i]!;
    out += parseInt(hashHex[i]!, 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

export function deriveUncompressedPublicKey64(privateKeyHex: string): Buffer {
  const d = parsePrivateKey(privateKeyHex);
  const aff = toAffine(scalarMul(POINT_G, d));
  return Buffer.concat([bigintTo32BytesBE(aff.x), bigintTo32BytesBE(aff.y)]);
}

export function deriveEthAddress(privateKeyHex: string): string {
  const pub64 = deriveUncompressedPublicKey64(privateKeyHex);
  const addrHex = keccak256(pub64).subarray(12, 32).toString("hex");
  return toChecksumAddress("0x" + addrHex);
}

/**
 * RFC 6979 deterministic nonce generation over HMAC-SHA256 for secp256k1.
 */
function generateRfc6979K(privScalar: bigint, msgHash32: Uint8Array, attempt = 0): bigint {
  const xBytes = bigintTo32BytesBE(privScalar);
  const h1 = bigintTo32BytesBE(mod(bytes32ToBigIntBE(msgHash32), SECP_N));

  let v = Buffer.alloc(32, 0x01);
  let k = Buffer.alloc(32, 0x00);

  const hmac = (key: Buffer, data: Buffer) => createHmac("sha256", key).update(data).digest();

  const extra = attempt > 0 ? Buffer.from([attempt]) : Buffer.alloc(0);
  k = hmac(k, Buffer.concat([v, Buffer.from([0x00]), xBytes, h1, extra]));
  v = hmac(k, v);
  k = hmac(k, Buffer.concat([v, Buffer.from([0x01]), xBytes, h1, extra]));
  v = hmac(k, v);

  while (true) {
    v = hmac(k, v);
    const candidate = bytes32ToBigIntBE(v);
    if (candidate >= 1n && candidate < SECP_N) {
      return candidate;
    }
    k = hmac(k, Buffer.concat([v, Buffer.from([0x00])]));
    v = hmac(k, v);
  }
}

export interface EcdsaSignature {
  yParity: 0 | 1;
  r: bigint;
  s: bigint;
}

export function signDigestSecp256k1(msgHash32: Uint8Array, privateKeyHex: string): EcdsaSignature {
  if (msgHash32.length !== 32) {
    throw new Error("Message digest must be 32 bytes");
  }
  const d = parsePrivateKey(privateKeyHex);
  const z = bytes32ToBigIntBE(msgHash32) % SECP_N;

  for (let attempt = 0; attempt < 16; attempt++) {
    const k = generateRfc6979K(d, msgHash32, attempt);
    const R = toAffine(scalarMul(POINT_G, k));
    const r = R.x % SECP_N;
    if (r === 0n) continue;

    let yParity = Number(R.y & 1n) as 0 | 1;
    // Note: if R.x >= SECP_N (prob ~2^-128), Ethereum ecrecover bit 1 would apply; skip via next attempt
    if (R.x >= SECP_N) continue;

    let s = (modInv(k, SECP_N) * ((z + ((r * d) % SECP_N)) % SECP_N)) % SECP_N;
    if (s === 0n) continue;

    // EIP-2 canonical low-S enforcement
    if (s > SECP_HALF_N) {
      s = SECP_N - s;
      yParity = (yParity ^ 1) as 0 | 1;
    }

    return { yParity, r, s };
  }
  throw new Error("Failed to produce canonical secp256k1 signature");
}

/**
 * Recovers the Ethereum address from a 32-byte digest and (yParity, r, s) signature.
 * Used as a mandatory pre-broadcast safety self-check!
 */
export function recoverAddressFromDigest(
  msgHash32: Uint8Array,
  sig: EcdsaSignature
): string {
  const { yParity, r, s } = sig;
  if (r <= 0n || r >= SECP_N || s <= 0n || s > SECP_HALF_N) {
    throw new Error("Invalid canonical ECDSA r/s range");
  }
  // Secp256k1 p ≡ 3 (mod 4), so sqrt(alpha) = alpha^((p + 1) / 4) mod p
  const x = r;
  const alpha = (((x * x) % SECP_P) * x + 7n) % SECP_P;
  let y = modPow(alpha, (SECP_P + 1n) >> 2n, SECP_P);
  if ((y * y) % SECP_P !== alpha) {
    throw new Error("Signature R.x is not on secp256k1 curve");
  }
  if (Number(y & 1n) !== yParity) {
    y = SECP_P - y;
  }

  const R: JacobianPoint = { x, y, z: 1n };
  const z = bytes32ToBigIntBE(msgHash32) % SECP_N;
  const rInv = modInv(r, SECP_N);
  const u1 = mod(-z * rInv, SECP_N);
  const u2 = (s * rInv) % SECP_N;

  // Q = u1 * G + u2 * R
  const Q = toAffine(addJacobian(scalarMul(POINT_G, u1), scalarMul(R, u2)));
  const pub64 = Buffer.concat([bigintTo32BytesBE(Q.x), bigintTo32BytesBE(Q.y)]);
  return toChecksumAddress("0x" + keccak256(pub64).subarray(12, 32).toString("hex"));
}

// ============================================================================
// 3. Minimal Canonical RLP & EIP-1559 (Type-2) Transaction Builder
// ============================================================================

type RlpItem = Uint8Array | RlpItem[];

function encodeRlpLength(len: number, baseOffset: number): Buffer {
  if (len < 56) {
    return Buffer.from([baseOffset + len]);
  }
  const hexLen = len.toString(16);
  const lenBytes = Buffer.from(hexLen.length % 2 === 0 ? hexLen : "0" + hexLen, "hex");
  return Buffer.concat([Buffer.from([baseOffset + 55 + lenBytes.length]), lenBytes]);
}

export function rlpEncode(item: RlpItem): Buffer {
  if (item instanceof Uint8Array) {
    const buf = Buffer.from(item);
    if (buf.length === 1 && buf[0]! < 0x80) {
      return buf;
    }
    return Buffer.concat([encodeRlpLength(buf.length, 0x80), buf]);
  }
  const encodedChildren = item.map((child) => rlpEncode(child));
  const payload = Buffer.concat(encodedChildren);
  return Buffer.concat([encodeRlpLength(payload.length, 0xc0), payload]);
}

export function bigintToMinimalRlpBytes(val: bigint): Buffer {
  if (val < 0n) throw new Error(`RLP uint cannot be negative: ${val}`);
  if (val === 0n) return Buffer.alloc(0);
  const hex = val.toString(16);
  return Buffer.from(hex.length % 2 === 0 ? hex : "0" + hex, "hex");
}

function hexToBytesStrict(hex: string): Buffer {
  const clean = hex.trim().startsWith("0x") ? hex.trim().slice(2) : hex.trim();
  if (clean.length === 0) return Buffer.alloc(0);
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid hex string: ${hex}`);
  }
  return Buffer.from(clean, "hex");
}

export interface Eip1559TxInput {
  chainId: bigint;
  nonce: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gasLimit: bigint;
  to: string | null;
  value: bigint;
  dataHex: string;
}

export interface SignedEip1559Tx {
  from: string;
  rawTransactionHex: string;
  txHash: string;
  signingHash: string;
}

export function signEip1559Transaction(
  tx: Eip1559TxInput,
  privateKeyHex: string
): SignedEip1559Tx {
  const isContractCreation = tx.to === null || tx.to === "";
  const toBytes = isContractCreation ? Buffer.alloc(0) : hexToBytesStrict(tx.to!);
  if (!isContractCreation && toBytes.length !== 20) {
    throw new Error(`EIP-1559 tx.to must be 20 bytes, got ${toBytes.length}`);
  }
  if (tx.maxFeePerGas < tx.maxPriorityFeePerGas) {
    throw new Error(
      `maxFeePerGas (${tx.maxFeePerGas}) cannot be less than maxPriorityFeePerGas (${tx.maxPriorityFeePerGas})`
    );
  }

  const dataBytes = hexToBytesStrict(tx.dataHex);
  const baseFields: RlpItem[] = [
    bigintToMinimalRlpBytes(tx.chainId),
    bigintToMinimalRlpBytes(tx.nonce),
    bigintToMinimalRlpBytes(tx.maxPriorityFeePerGas),
    bigintToMinimalRlpBytes(tx.maxFeePerGas),
    bigintToMinimalRlpBytes(tx.gasLimit),
    toBytes,
    bigintToMinimalRlpBytes(tx.value),
    dataBytes,
    [], // accessList
  ];

  // EIP-2718 Type 0x02 unsigned signing payload
  const unsignedPayload = Buffer.concat([Buffer.from([0x02]), rlpEncode(baseFields)]);
  const signingHashBuf = keccak256(unsignedPayload);
  const sig = signDigestSecp256k1(signingHashBuf, privateKeyHex);

  // Mandatory self-verification via ecrecover before allowing broadcast!
  const expectedSender = deriveEthAddress(privateKeyHex);
  const recoveredSender = recoverAddressFromDigest(signingHashBuf, sig);
  if (recoveredSender.toLowerCase() !== expectedSender.toLowerCase()) {
    throw new Error(
      `Internal ECDSA recovery mismatch: expected ${expectedSender}, recovered ${recoveredSender}`
    );
  }

  const signedFields: RlpItem[] = [
    ...baseFields,
    bigintToMinimalRlpBytes(BigInt(sig.yParity)),
    bigintToMinimalRlpBytes(sig.r),
    bigintToMinimalRlpBytes(sig.s),
  ];

  const rawTxBuf = Buffer.concat([Buffer.from([0x02]), rlpEncode(signedFields)]);
  const txHashBuf = keccak256(rawTxBuf);

  return {
    from: expectedSender,
    rawTransactionHex: "0x" + rawTxBuf.toString("hex"),
    txHash: "0x" + txHashBuf.toString("hex"),
    signingHash: "0x" + signingHashBuf.toString("hex"),
  };
}
