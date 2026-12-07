// EQC-20 V1.1 148-Byte Binary Seed Derivation & Zero-Bias ByteStream (Section 2.2)

import { createHash } from "node:crypto";
import {
  DOMAIN_TAG_BYTES,
  MAX_U32,
  MAX_U64,
  SEED_HASH_BYTES,
  SEED_PREIMAGE_BYTES,
  type SeedContext,
  type SeedContextBase,
} from "./constants.ts";

const HEX_CHARS_RE = /^[0-9a-fA-F]+$/;

export function hexToFixedBuffer(hex: string, expectedBytes: number): Buffer {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length !== expectedBytes * 2 || !HEX_CHARS_RE.test(clean)) {
    throw new Error(`Invalid ${expectedBytes}-byte hex value: ${hex}`);
  }
  return Buffer.from(clean, "hex");
}

function toCheckedUint64(val: bigint | number | string, fieldName: string): bigint {
  const b = BigInt(val);
  if (b < 0n || b > MAX_U64) {
    throw new Error(`${fieldName} out of uint64 range: ${val}`);
  }
  return b;
}

/**
 * Constructs the 148-byte canonical binary preimage for Seed derivation.
 */
export function buildSeedPreimage(ctx: SeedContext): Buffer {
  const buf = Buffer.allocUnsafe(SEED_PREIMAGE_BYTES);
  DOMAIN_TAG_BYTES.copy(buf, 0); // 0..12: "eqc-20:v1.1\x00"
  buf.writeBigUInt64BE(toCheckedUint64(ctx.chainId, "chainId"), 12); // 12..20
  hexToFixedBuffer(ctx.deployTxHash, 32).copy(buf, 20); // 20..52
  hexToFixedBuffer(ctx.deployBlockHash, 32).copy(buf, 52); // 52..84
  hexToFixedBuffer(ctx.minerAddress, 20).copy(buf, 84); // 84..104
  hexToFixedBuffer(ctx.anchorBlockHash, 32).copy(buf, 104); // 104..136
  buf.writeBigUInt64BE(toCheckedUint64(ctx.txNonce, "txNonce"), 136); // 136..144
  hexToFixedBuffer(ctx.qnonce, 4).copy(buf, 144); // 144..148
  return buf;
}

/**
 * Derives the 32-byte SHA-256 Seed from the 148-byte binary context.
 */
export function deriveSeed(ctx: SeedContext): Buffer {
  return createHash("sha256").update(buildSeedPreimage(ctx)).digest();
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

function sha256CompressIntoState(view: DataView, off: number, state8: Uint32Array, w: Uint32Array): void {
  for (let i = 0; i < 16; i++) {
    w[i] = view.getUint32(off + (i << 2), false);
  }
  for (let i = 16; i < 64; i++) {
    const w15 = w[i - 15]!;
    const w2 = w[i - 2]!;
    const s0 = (((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)) >>> 0;
    const s1 = (((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)) >>> 0;
    w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
  }

  let a = state8[0]!, b = state8[1]!, c = state8[2]!, d = state8[3]!;
  let e = state8[4]!, f = state8[5]!, g = state8[6]!, h = state8[7]!;

  for (let i = 0; i < 64; i++) {
    const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
    const ch = ((e & f) ^ (~e & g)) >>> 0;
    const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
    const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
    const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
    const temp2 = (S0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  state8[0] = (state8[0]! + a) >>> 0;
  state8[1] = (state8[1]! + b) >>> 0;
  state8[2] = (state8[2]! + c) >>> 0;
  state8[3] = (state8[3]! + d) >>> 0;
  state8[4] = (state8[4]! + e) >>> 0;
  state8[5] = (state8[5]! + f) >>> 0;
  state8[6] = (state8[6]! + g) >>> 0;
  state8[7] = (state8[7]! + h) >>> 0;
}

function sha256Block64FromState(
  initState8: Uint32Array,
  blockView64: DataView,
  outView32: DataView,
  w: Uint32Array
): void {
  for (let i = 0; i < 16; i++) {
    w[i] = blockView64.getUint32(i << 2, false);
  }
  for (let i = 16; i < 64; i++) {
    const w15 = w[i - 15]!;
    const w2 = w[i - 2]!;
    const s0 = (((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3)) >>> 0;
    const s1 = (((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10)) >>> 0;
    w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
  }

  const h0 = initState8[0]!, h1 = initState8[1]!, h2 = initState8[2]!, h3 = initState8[3]!;
  const h4 = initState8[4]!, h5 = initState8[5]!, h6 = initState8[6]!, h7 = initState8[7]!;
  let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;

  for (let i = 0; i < 64; i++) {
    const S1 = (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) >>> 0;
    const ch = ((e & f) ^ (~e & g)) >>> 0;
    const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
    const S0 = (((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) >>> 0;
    const maj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
    const temp2 = (S0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  outView32.setUint32(0, (h0 + a) >>> 0, false);
  outView32.setUint32(4, (h1 + b) >>> 0, false);
  outView32.setUint32(8, (h2 + c) >>> 0, false);
  outView32.setUint32(12, (h3 + d) >>> 0, false);
  outView32.setUint32(16, (h4 + e) >>> 0, false);
  outView32.setUint32(20, (h5 + f) >>> 0, false);
  outView32.setUint32(24, (h6 + g) >>> 0, false);
  outView32.setUint32(28, (h7 + h) >>> 0, false);
}

/**
 * Pre-assembles bytes 0..144 and pre-compresses SHA-256 blocks 0..127 outside the mining loop
 * so each candidate qnonce only compresses the single 64-byte tail block!
 */
export class PrepackedSeedBuilder {
  private readonly preimage: Buffer;
  private readonly midstate8 = new Uint32Array(SHA256_IV);
  private readonly tailBlock64 = new Uint8Array(64);
  private readonly tailView64 = new DataView(this.tailBlock64.buffer);
  private readonly w = new Uint32Array(64);
  private readonly seedOut = Buffer.allocUnsafe(SEED_HASH_BYTES);
  private readonly seedOutView = new DataView(
    this.seedOut.buffer,
    this.seedOut.byteOffset,
    SEED_HASH_BYTES
  );

  constructor(baseCtx: SeedContextBase) {
    this.preimage = Buffer.alloc(SEED_PREIMAGE_BYTES);
    DOMAIN_TAG_BYTES.copy(this.preimage, 0);
    this.preimage.writeBigUInt64BE(toCheckedUint64(baseCtx.chainId, "chainId"), 12);
    hexToFixedBuffer(baseCtx.deployTxHash, 32).copy(this.preimage, 20);
    hexToFixedBuffer(baseCtx.deployBlockHash, 32).copy(this.preimage, 52);
    hexToFixedBuffer(baseCtx.minerAddress, 20).copy(this.preimage, 84);
    hexToFixedBuffer(baseCtx.anchorBlockHash, 32).copy(this.preimage, 104);
    this.preimage.writeBigUInt64BE(toCheckedUint64(baseCtx.txNonce, "txNonce"), 136);

    const prefixView = new DataView(this.preimage.buffer, this.preimage.byteOffset, 128);
    sha256CompressIntoState(prefixView, 0, this.midstate8, this.w);
    sha256CompressIntoState(prefixView, 64, this.midstate8, this.w);

    this.tailBlock64.set(this.preimage.subarray(128, 144), 0);
    this.tailBlock64[20] = 0x80;
    this.tailView64.setUint32(60, 1184, false);
  }

  /**
   * Zero-allocation hot-loop seed derivation into an internal reusable 32-byte Buffer
   * (or returns a fresh copy if callers retain references across calls).
   */
  deriveForUint32FastRef(qnonceU32: number): Buffer {
    this.tailView64.setUint32(16, qnonceU32 >>> 0, false);
    sha256Block64FromState(this.midstate8, this.tailView64, this.seedOutView, this.w);
    return this.seedOut;
  }

  deriveForUint32(qnonceU32: number): Buffer {
    return Buffer.from(this.deriveForUint32FastRef(qnonceU32));
  }

  getPreimageSnapshot(qnonceU32: number): Buffer {
    const copy = Buffer.from(this.preimage);
    copy.writeUInt32BE(qnonceU32 >>> 0, 144);
    return copy;
  }
}

/**
 * Zero-allocation Reusable DeterministicByteStream(Seed):
 * Block_ctr = SHA256(Seed || u32_be(ctr))
 */
export class DeterministicByteStream {
  private readonly inBlock64 = new Uint8Array(64);
  private readonly inView64 = new DataView(this.inBlock64.buffer);
  private readonly block = new Uint8Array(32);
  private readonly blockView32 = new DataView(this.block.buffer);
  private readonly w = new Uint32Array(64);
  private counter = 0;
  private pos = 32;

  constructor(seed32?: Uint8Array) {
    this.inBlock64[36] = 0x80;
    this.inView64.setUint32(60, 288, false);
    if (seed32) {
      this.reset(seed32);
    }
  }

  reset(seed32: Uint8Array): void {
    if (seed32.length !== SEED_HASH_BYTES) {
      throw new Error(`Seed must be exactly 32 bytes, got ${seed32.length}`);
    }
    this.inBlock64.set(seed32, 0);
    this.counter = 0;
    this.pos = 32;
  }

  nextByte(): number {
    if (this.pos >= 32) {
      if (this.counter > MAX_U32) {
        throw new Error("ByteStream counter overflow");
      }
      this.inView64.setUint32(32, this.counter >>> 0, false);
      this.counter += 1;
      sha256Block64FromState(SHA256_IV, this.inView64, this.blockView32, this.w);
      this.pos = 0;
    }
    const b = this.block[this.pos]!;
    this.pos += 1;
    return b;
  }
}
