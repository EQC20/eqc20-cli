// EQC-20 V1.1 3-Stage Butterfly Interference Engine & Exact i256 Comparator (Sections 2.3 & 2.4)

import {
  CURVE_MAX_BONUS_BPS,
  DENOM,
  DETECTOR_COUNT,
  DIM,
  GALOIS_MAX_ABS_COMPONENT,
  MAX_PPM,
  QUBITS,
  SCALE,
  STAGES,
  SUBPROOF_COUNT,
  type QuantumEvaluationResult,
  type QuantumScoreSummary,
  type StageGateSchedule,
} from "./constants.ts";
import { DeterministicByteStream } from "./seed.ts";

/**
 * Appendix C Complete 5-Branch Exact Irrational Comparator:
 * Evaluates L * sqrt(2) >= R over arbitrary-precision integers (i256 / BigInt)
 * with zero floating-point rounding.
 */
export function compareLsqrt2GeR(L: bigint, R: bigint): boolean {
  if (L === 0n) return R <= 0n;
  if (L > 0n && R <= 0n) return true;
  if (L > 0n && R > 0n) return 2n * L * L >= R * R;
  if (L < 0n && R >= 0n) return false;
  return 2n * L * L <= R * R; // L < 0n && R < 0n
}

/**
 * Exact consensus threshold check:
 * P(idx) = (X + Y*sqrt(2)) / 2^56 >= ppm / 10^6
 * <=> (10^6 * Y) * sqrt(2) >= ppm * 2^56 - 10^6 * X
 */
export function checkAmplitudeThreshold(X: bigint, Y: bigint, ppm: number): boolean {
  const L = SCALE * Y;
  const R = BigInt(ppm) * DENOM - SCALE * X;
  return compareLsqrt2GeR(L, R);
}

/**
 * Deterministic Supply-Curve Difficulty (EQC-20 V1.2):
 * Evaluates smooth convex curve f(s) = (s + s^2) / 2 where s = clamp(minted, 0, max) / max,
 * scaling the required threshold from `basePpm` (at 0% minted) to
 * `min(MAX_PPM, basePpm + floor(basePpm * 4600 / 10000))` near 100% minted (~4x expected PoW work).
 * Uses 100% exact BigInt integer arithmetic — zero floating-point operations.
 */
export function computeEffectivePpm(
  basePpm: number,
  minted: bigint | string | number,
  max: bigint | string | number
): number {
  const base = BigInt(Math.trunc(basePpm));
  const clampedBase = base > BigInt(MAX_PPM) ? BigInt(MAX_PPM) : base < 1n ? 1n : base;
  const maxBig = BigInt(max);
  if (maxBig <= 0n) return Number(clampedBase);
  let m = BigInt(minted);
  if (m <= 0n) return Number(clampedBase);
  if (m > maxBig) m = maxBig;

  const deltaMax = (clampedBase * BigInt(CURVE_MAX_BONUS_BPS)) / 10_000n;
  const numerator = deltaMax * (m * maxBig + m * m);
  const denominator = 2n * maxBig * maxBig;
  const effective = clampedBase + numerator / denominator;
  return effective > BigInt(MAX_PPM) ? MAX_PPM : Number(effective);
}

export function computeMaxCurvePpm(basePpm: number): number {
  return computeEffectivePpm(basePpm, 1n, 1n);
}

/**
 * Diagnostic-only helper to display approximate probability in ppm (float64).
 * NEVER used for consensus decisions.
 */
export function approximatePeakPpm(X: bigint, Y: bigint): number {
  const num = Number(X) + Number(Y) * Math.SQRT2;
  return (num / Number(DENOM)) * 1_000_000;
}

export interface GaloisAuditReport {
  normStandardSum: bigint;
  normConjugateSum: bigint;
  expectedNormSum: bigint;
  maxX: bigint;
  maxAbsComponent: number;
  withinInt32Bound: boolean;
}

export interface DetectorReading {
  slot: number;
  basisIndex: number;
  basisKet: string;
  amplitude: [number, number, number, number];
  X: string;
  Y: string;
  approxPpm: number;
  passedThreshold: boolean;
}

export interface QuantumSpectrumInspection extends QuantumEvaluationResult {
  detectorReadings: DetectorReading[];
  approxBestPpm: number;
}

/**
 * Isolated, zero-allocation L2-cache-resident (256 KB) Quantum Interference Evaluator.
 * Safe to instantiate once per Worker thread and reuse across millions of evaluations.
 */
export class QuantumEvaluator {
  private readonly bufA = new Int32Array(DIM);
  private readonly bufB = new Int32Array(DIM);
  private readonly bufC = new Int32Array(DIM);
  private readonly bufD = new Int32Array(DIM);
  private readonly perm = new Int32Array(QUBITS);
  private readonly detectorsBuf = new Int32Array(DETECTOR_COUNT);
  private readonly seenStamp = new Uint32Array(DIM);
  private stampGen = 0;
  private readonly stream = new DeterministicByteStream();

  private nextGeneration(): number {
    this.stampGen = (this.stampGen + 1) >>> 0;
    if (this.stampGen === 0) {
      this.seenStamp.fill(0);
      this.stampGen = 1;
    }
    return this.stampGen;
  }

  private applyOddT(q: number, oddExp: number): void {
    const { bufA, bufB, bufC, bufD } = this;
    const bit = 1 << q;
    const step = bit << 1;
    if (oddExp === 1) {
      for (let base = bit; base < DIM; base += step) {
        const end = base + bit;
        for (let i = base; i < end; i++) {
          const a = bufA[i]!, b = bufB[i]!, c = bufC[i]!, d = bufD[i]!;
          bufA[i] = (-d) | 0;
          bufB[i] = a;
          bufC[i] = b;
          bufD[i] = c;
        }
      }
    } else if (oddExp === 3) {
      for (let base = bit; base < DIM; base += step) {
        const end = base + bit;
        for (let i = base; i < end; i++) {
          const a = bufA[i]!, b = bufB[i]!, c = bufC[i]!, d = bufD[i]!;
          bufA[i] = (-b) | 0;
          bufB[i] = (-c) | 0;
          bufC[i] = (-d) | 0;
          bufD[i] = a;
        }
      }
    } else if (oddExp === 5) {
      for (let base = bit; base < DIM; base += step) {
        const end = base + bit;
        for (let i = base; i < end; i++) {
          const a = bufA[i]!, b = bufB[i]!, c = bufC[i]!, d = bufD[i]!;
          bufA[i] = d;
          bufB[i] = (-a) | 0;
          bufC[i] = (-b) | 0;
          bufD[i] = (-c) | 0;
        }
      }
    } else {
      for (let base = bit; base < DIM; base += step) {
        const end = base + bit;
        for (let i = base; i < end; i++) {
          const a = bufA[i]!, b = bufB[i]!, c = bufC[i]!, d = bufD[i]!;
          bufA[i] = b;
          bufB[i] = c;
          bufC[i] = d;
          bufD[i] = (-a) | 0;
        }
      }
    }
  }

  private applyCNOT(ctrl: number, targ: number): void {
    const { bufA, bufB, bufC, bufD } = this;
    const cBit = 1 << ctrl;
    const tBit = 1 << targ;
    const low = ctrl < targ ? ctrl : targ;
    const high = ctrl < targ ? targ : ctrl;
    const stepLow = 1 << low;
    const jumpLow = stepLow << 1;
    const stepHigh = 1 << high;
    const jumpHigh = stepHigh << 1;

    for (let b2 = 0; b2 < DIM; b2 += jumpHigh) {
      for (let b1 = b2; b1 < b2 + stepHigh; b1 += jumpLow) {
        const start = b1 | cBit;
        const end = start + stepLow;
        for (let i0 = start; i0 < end; i0++) {
          const i1 = i0 | tBit;
          let t = bufA[i0]!; bufA[i0] = bufA[i1]!; bufA[i1] = t;
          t = bufB[i0]!; bufB[i0] = bufB[i1]!; bufB[i1] = t;
          t = bufC[i0]!; bufC[i0] = bufC[i1]!; bufC[i1] = t;
          t = bufD[i0]!; bufD[i0] = bufD[i1]!; bufD[i1] = t;
        }
      }
    }
  }

  /**
   * Standard Radix-2 single-qubit Hadamard butterfly pass (used in reference/audit path).
   */
  private applyHRadix2(q: number): void {
    const { bufA, bufB, bufC, bufD } = this;
    const bit = 1 << q;
    const step = bit << 1;
    for (let base = 0; base < DIM; base += step) {
      const end = base + bit;
      for (let i0 = base; i0 < end; i0++) {
        const i1 = i0 | bit;
        const a0 = bufA[i0]!, a1 = bufA[i1]!;
        const b0 = bufB[i0]!, b1 = bufB[i1]!;
        const c0 = bufC[i0]!, c1 = bufC[i1]!;
        const d0 = bufD[i0]!, d1 = bufD[i1]!;
        bufA[i0] = (a0 + a1) | 0; bufA[i1] = (a0 - a1) | 0;
        bufB[i0] = (b0 + b1) | 0; bufB[i1] = (b0 - b1) | 0;
        bufC[i0] = (c0 + c1) | 0; bufC[i1] = (c0 - c1) | 0;
        bufD[i0] = (d0 + d1) | 0; bufD[i1] = (d0 - d1) | 0;
      }
    }
  }

  /**
   * Fused Radix-4 FWHT full-layer H^{\otimes 14} butterfly pass.
   * Algebraically and bit-for-bit identical to q = 0..13 Radix-2 passes,
   * while cutting 256 KB state-array memory traffic in half (7 passes instead of 14).
   */
  private applyFullLayerHRadix4(): void {
    const { bufA, bufB, bufC, bufD } = this;
    for (let q0 = 0; q0 < QUBITS; q0 += 2) {
      const bit0 = 1 << q0;
      const bit1 = bit0 << 1;
      const step = bit0 << 2;
      for (let base = 0; base < DIM; base += step) {
        const end = base + bit0;
        for (let i00 = base; i00 < end; i00++) {
          const i01 = i00 | bit0;
          const i10 = i00 | bit1;
          const i11 = i01 | bit1;

          // Component A
          const ua0 = (bufA[i00]! + bufA[i01]!) | 0;
          const ua1 = (bufA[i00]! - bufA[i01]!) | 0;
          const va0 = (bufA[i10]! + bufA[i11]!) | 0;
          const va1 = (bufA[i10]! - bufA[i11]!) | 0;
          bufA[i00] = (ua0 + va0) | 0;
          bufA[i10] = (ua0 - va0) | 0;
          bufA[i01] = (ua1 + va1) | 0;
          bufA[i11] = (ua1 - va1) | 0;

          // Component B
          const ub0 = (bufB[i00]! + bufB[i01]!) | 0;
          const ub1 = (bufB[i00]! - bufB[i01]!) | 0;
          const vb0 = (bufB[i10]! + bufB[i11]!) | 0;
          const vb1 = (bufB[i10]! - bufB[i11]!) | 0;
          bufB[i00] = (ub0 + vb0) | 0;
          bufB[i10] = (ub0 - vb0) | 0;
          bufB[i01] = (ub1 + vb1) | 0;
          bufB[i11] = (ub1 - vb1) | 0;

          // Component C
          const uc0 = (bufC[i00]! + bufC[i01]!) | 0;
          const uc1 = (bufC[i00]! - bufC[i01]!) | 0;
          const vc0 = (bufC[i10]! + bufC[i11]!) | 0;
          const vc1 = (bufC[i10]! - bufC[i11]!) | 0;
          bufC[i00] = (uc0 + vc0) | 0;
          bufC[i10] = (uc0 - vc0) | 0;
          bufC[i01] = (uc1 + vc1) | 0;
          bufC[i11] = (uc1 - vc1) | 0;

          // Component D
          const ud0 = (bufD[i00]! + bufD[i01]!) | 0;
          const ud1 = (bufD[i00]! - bufD[i01]!) | 0;
          const vd0 = (bufD[i10]! + bufD[i11]!) | 0;
          const vd1 = (bufD[i10]! - bufD[i11]!) | 0;
          bufD[i00] = (ud0 + vd0) | 0;
          bufD[i10] = (ud0 - vd0) | 0;
          bufD[i01] = (ud1 + vd1) | 0;
          bufD[i11] = (ud1 - vd1) | 0;
        }
      }
    }
  }

  /**
   * Full reference-grade evaluation returning complete gate schedule and detector diagnostics.
   */
  evaluate(seed32: Uint8Array, targetPpm: number): QuantumEvaluationResult {
    const { bufA, bufB, bufC, bufD, perm, detectorsBuf, seenStamp, stream } = this;
    stream.reset(seed32);

    bufA.fill(1);
    bufB.fill(0);
    bufC.fill(0);
    bufD.fill(0);

    const stageSchedule: StageGateSchedule[] = [];

    for (let s = 0; s < STAGES; s++) {
      const phases: number[] = [];
      for (let q = 0; q < QUBITS; q++) {
        const oddExp = ((stream.nextByte() & 0x03) << 1) | 1;
        phases.push(oddExp);
        this.applyOddT(q, oddExp);
      }

      for (let i = 0; i < QUBITS; i++) perm[i] = i;
      for (let i = QUBITS - 1; i >= 1; i--) {
        const span = i + 1;
        const limit = 256 - (256 % span);
        let b: number;
        while (true) {
          b = stream.nextByte();
          if (b < limit) break;
        }
        const j = b % span;
        const tmp = perm[i]!;
        perm[i] = perm[j]!;
        perm[j] = tmp;
      }

      const cnots: Array<[number, number]> = [];
      for (let m = 0; m < QUBITS / 2; m++) {
        const ctrl = perm[2 * m]!;
        const targ = perm[2 * m + 1]!;
        cnots.push([ctrl, targ]);
        this.applyCNOT(ctrl, targ);
      }

      for (let q = 0; q < QUBITS; q++) {
        this.applyHRadix2(q);
      }

      stageSchedule.push({ phases, cnots });
    }

    const gen = this.nextGeneration();
    let count = 0;
    while (count < DETECTOR_COUNT) {
      const hi = stream.nextByte();
      const lo = stream.nextByte();
      const idx = ((hi << 8) | lo) & 0x3fff;
      if (seenStamp[idx] !== gen) {
        seenStamp[idx] = gen;
        detectorsBuf[count++] = idx;
      }
    }

    let passed = false;
    let bestIdx = detectorsBuf[0]!;
    let bestX = -1n;
    let bestY = 0n;

    for (let m = 0; m < DETECTOR_COUNT; m++) {
      const idx = detectorsBuf[m]!;
      const a = BigInt(bufA[idx]!);
      const b = BigInt(bufB[idx]!);
      const c = BigInt(bufC[idx]!);
      const d = BigInt(bufD[idx]!);
      const X = a * a + b * b + c * c + d * d;
      const Y = a * (b - d) + c * (b + d);

      if (checkAmplitudeThreshold(X, Y, targetPpm)) {
        passed = true;
      }
      if (bestX < 0n || !compareLsqrt2GeR(bestY - Y, X - bestX)) {
        bestIdx = idx;
        bestX = X;
        bestY = Y;
      }
    }

    return {
      passed,
      detectors: Array.from(detectorsBuf),
      bestDetector: bestIdx,
      bestAmplitude: [
        bufA[bestIdx]!,
        bufB[bestIdx]!,
        bufC[bestIdx]!,
        bufD[bestIdx]!,
      ],
      bestX: bestX.toString(),
      bestY: bestY.toString(),
      stageSchedule,
    };
  }

  /**
   * Zero-allocation fast-path evaluator for Multi-Threaded Mining & Parallel Calibration.
   * Identical mathematical result to evaluate(), without allocating JS arrays/objects per nonce.
   */
  evaluateFastSummary(seed32: Uint8Array, targetPpm: number): QuantumScoreSummary {
    const { bufA, bufB, bufC, bufD, perm, detectorsBuf, seenStamp, stream } = this;
    stream.reset(seed32);

    bufA.fill(1);
    bufB.fill(0);
    bufC.fill(0);
    bufD.fill(0);

    for (let s = 0; s < STAGES; s++) {
      for (let q = 0; q < QUBITS; q++) {
        const oddExp = ((stream.nextByte() & 0x03) << 1) | 1;
        this.applyOddT(q, oddExp);
      }

      for (let i = 0; i < QUBITS; i++) perm[i] = i;
      for (let i = QUBITS - 1; i >= 1; i--) {
        const span = i + 1;
        const limit = 256 - (256 % span);
        let b: number;
        while (true) {
          b = stream.nextByte();
          if (b < limit) break;
        }
        const j = b % span;
        const tmp = perm[i]!;
        perm[i] = perm[j]!;
        perm[j] = tmp;
      }

      for (let m = 0; m < QUBITS / 2; m++) {
        this.applyCNOT(perm[2 * m]!, perm[2 * m + 1]!);
      }

      this.applyFullLayerHRadix4();
    }

    const gen = this.nextGeneration();
    let count = 0;
    while (count < DETECTOR_COUNT) {
      const hi = stream.nextByte();
      const lo = stream.nextByte();
      const idx = ((hi << 8) | lo) & 0x3fff;
      if (seenStamp[idx] !== gen) {
        seenStamp[idx] = gen;
        detectorsBuf[count++] = idx;
      }
    }

    let passed = false;
    let bestIdx = detectorsBuf[0]!;
    let bestX = -1n;
    let bestY = 0n;

    for (let m = 0; m < DETECTOR_COUNT; m++) {
      const idx = detectorsBuf[m]!;
      const a = BigInt(bufA[idx]!);
      const b = BigInt(bufB[idx]!);
      const c = BigInt(bufC[idx]!);
      const d = BigInt(bufD[idx]!);
      const X = a * a + b * b + c * c + d * d;
      const Y = a * (b - d) + c * (b + d);

      if (checkAmplitudeThreshold(X, Y, targetPpm)) {
        passed = true;
      }
      if (bestX < 0n || !compareLsqrt2GeR(bestY - Y, X - bestX)) {
        bestIdx = idx;
        bestX = X;
        bestY = Y;
      }
    }

    return {
      passed,
      bestDetector: bestIdx,
      bestAmplitude: [
        bufA[bestIdx]!,
        bufB[bestIdx]!,
        bufC[bestIdx]!,
        bufD[bestIdx]!,
      ],
      bestX,
      bestY,
    };
  }

  /**
   * Ultra-lean boolean pass/fail check for inner mining & calibration loops.
   */
  evaluatePassOnly(seed32: Uint8Array, targetPpm: number): boolean {
    const { bufA, bufB, bufC, bufD, perm, detectorsBuf, seenStamp, stream } = this;
    stream.reset(seed32);

    bufA.fill(1);
    bufB.fill(0);
    bufC.fill(0);
    bufD.fill(0);

    for (let s = 0; s < STAGES; s++) {
      for (let q = 0; q < QUBITS; q++) {
        const oddExp = ((stream.nextByte() & 0x03) << 1) | 1;
        this.applyOddT(q, oddExp);
      }

      for (let i = 0; i < QUBITS; i++) perm[i] = i;
      for (let i = QUBITS - 1; i >= 1; i--) {
        const span = i + 1;
        const limit = 256 - (256 % span);
        let b: number;
        while (true) {
          b = stream.nextByte();
          if (b < limit) break;
        }
        const j = b % span;
        const tmp = perm[i]!;
        perm[i] = perm[j]!;
        perm[j] = tmp;
      }

      for (let m = 0; m < QUBITS / 2; m++) {
        this.applyCNOT(perm[2 * m]!, perm[2 * m + 1]!);
      }

      this.applyFullLayerHRadix4();
    }

    const gen = this.nextGeneration();
    let count = 0;
    while (count < DETECTOR_COUNT) {
      const hi = stream.nextByte();
      const lo = stream.nextByte();
      const idx = ((hi << 8) | lo) & 0x3fff;
      if (seenStamp[idx] !== gen) {
        seenStamp[idx] = gen;
        detectorsBuf[count++] = idx;
      }
    }

    const minThresholdFloor = targetPpm * 72057594037.0;
    for (let m = 0; m < DETECTOR_COUNT; m++) {
      const idx = detectorsBuf[m]!;
      const ai = bufA[idx]!, bi = bufB[idx]!, ci = bufC[idx]!, di = bufD[idx]!;
      const xf = ai * ai + bi * bi + ci * ci + di * di;
      const yf = ai * (bi - di) + ci * (bi + di);
      if ((xf + Math.abs(yf) * 1.4142136) * 1.000001 + 1024.0 < minThresholdFloor) {
        continue;
      }
      const a = BigInt(ai), b = BigInt(bi), c = BigInt(ci), d = BigInt(di);
      const X = a * a + b * b + c * c + d * d;
      const Y = a * (b - d) + c * (b + d);
      if (checkAmplitudeThreshold(X, Y, targetPpm)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Zero-allocation peak detector readout (in tenths of ppm, 0..10,000,000) from the
   * most recently evolved state in `bufA..D` and `detectorsBuf`. Used for sampled rolling miner telemetry.
   */
  sampleLastPeakTenths(): number {
    const { bufA, bufB, bufC, bufD, detectorsBuf } = this;
    const INV_NORM_TENTHS = 10_000_000 / 72057594037927936; // 1e7 / 2^56
    let bestTenths = 0;
    for (let m = 0; m < DETECTOR_COUNT; m++) {
      const idx = detectorsBuf[m]!;
      const ai = bufA[idx]!, bi = bufB[idx]!, ci = bufC[idx]!, di = bufD[idx]!;
      const xf = ai * ai + bi * bi + ci * ci + di * di;
      const yf = ai * (bi - di) + ci * (bi + di);
      const tenths = (xf + yf * Math.SQRT2) * INV_NORM_TENTHS;
      if (tenths > bestTenths) {
        bestTenths = tenths;
      }
    }
    return Math.min(10_000_000, Math.max(0, Math.round(bestTenths)));
  }

  /**
   * Verifies Section 2.4 Galois Conjugate Norm Theorem invariants across all 16,384 basis states
   * of the most recently evolved quantum state:
   *   sum_j (X_j + Y_j*sqrt(2)) == 2^56  and  sum_j (X_j - Y_j*sqrt(2)) == 2^56
   *   => sum_j X_j == 2^56, sum_j Y_j == 0, X_j <= 2^56, max(|a|,|b|,|c|,|d|) <= 2^28.
   */
  auditGaloisInvariants(): GaloisAuditReport {
    const { bufA, bufB, bufC, bufD } = this;
    let sumX = 0n;
    let sumY = 0n;
    let maxX = 0n;
    let maxAbs = 0;

    for (let j = 0; j < DIM; j++) {
      const ai = bufA[j]!;
      const bi = bufB[j]!;
      const ci = bufC[j]!;
      const di = bufD[j]!;

      const absMaxLocal = Math.max(Math.abs(ai), Math.abs(bi), Math.abs(ci), Math.abs(di));
      if (absMaxLocal > maxAbs) maxAbs = absMaxLocal;

      const a = BigInt(ai);
      const b = BigInt(bi);
      const c = BigInt(ci);
      const d = BigInt(di);
      const X = a * a + b * b + c * c + d * d;
      const Y = a * (b - d) + c * (b + d);
      sumX += X;
      sumY += Y;
      if (X > maxX) maxX = X;
    }

    // Notice: sum |alpha_j|^2 = sum X_j + (sum Y_j)*sqrt(2) = 2^56 (rational!),
    // which forces sum Y_j == 0 and sum X_j == 2^56!
    return {
      normStandardSum: sumX + sumY,
      normConjugateSum: sumX - sumY,
      expectedNormSum: DENOM,
      maxX,
      maxAbsComponent: maxAbs,
      withinInt32Bound:
        sumX === DENOM &&
        sumY === 0n &&
        maxX <= DENOM &&
        maxAbs <= GALOIS_MAX_ABS_COMPONENT,
    };
  }

  /**
   * Builds 32-detector spectrum breakdown from the most recent evaluate() run.
   */
  buildSpectrumFromLastState(
    base: QuantumEvaluationResult,
    targetPpm: number
  ): QuantumSpectrumInspection {
    const { bufA, bufB, bufC, bufD } = this;
    const detectorReadings: DetectorReading[] = base.detectors.map((idx, slot) => {
      const ai = bufA[idx]!;
      const bi = bufB[idx]!;
      const ci = bufC[idx]!;
      const di = bufD[idx]!;
      const a = BigInt(ai);
      const b = BigInt(bi);
      const c = BigInt(ci);
      const d = BigInt(di);
      const X = a * a + b * b + c * c + d * d;
      const Y = a * (b - d) + c * (b + d);
      return {
        slot,
        basisIndex: idx,
        basisKet: "|" + idx.toString(2).padStart(QUBITS, "0") + "⟩",
        amplitude: [ai, bi, ci, di],
        X: X.toString(),
        Y: Y.toString(),
        approxPpm: Number(approximatePeakPpm(X, Y).toFixed(3)),
        passedThreshold: checkAmplitudeThreshold(X, Y, targetPpm),
      };
    });

    return {
      ...base,
      detectorReadings,
      approxBestPpm: Number(
        approximatePeakPpm(BigInt(base.bestX), BigInt(base.bestY)).toFixed(3)
      ),
    };
  }
}

const defaultEvaluator = new QuantumEvaluator();

export function evaluateQuantumScore(
  seed32: Uint8Array,
  targetPpm: number
): QuantumEvaluationResult {
  return defaultEvaluator.evaluate(seed32, targetPpm);
}

export function inspectQuantumProof(
  seed32: Uint8Array,
  targetPpm: number
): QuantumSpectrumInspection {
  const base = defaultEvaluator.evaluate(seed32, targetPpm);
  return defaultEvaluator.buildSpectrumFromLastState(base, targetPpm);
}

/**
 * Evaluates all 4 sub-nonce Seeds of a V1.2 composite proof against `targetPpm`.
 * Short-circuits on the first failing sub-nonce; when all 4 pass, returns the bottleneck
 * (minimum-peak) sub-proof summary so `checkAmplitudeThreshold(bestX, bestY, targetPpm) === passed`.
 */
export function evaluateCompositeQuantumProof(
  seeds: readonly Uint8Array[],
  targetPpm: number,
  evaluator: QuantumEvaluator = defaultEvaluator
): QuantumScoreSummary & { failedSubIndex: number; bottleneckSubIndex: number } {
  if (seeds.length !== SUBPROOF_COUNT) {
    throw new Error(`Composite proof requires ${SUBPROOF_COUNT} seeds, got ${seeds.length}`);
  }
  let bottleneck: QuantumScoreSummary | null = null;
  let bottleneckIdx = 0;

  for (let k = 0; k < SUBPROOF_COUNT; k++) {
    const res = evaluator.evaluateFastSummary(seeds[k]!, targetPpm);
    if (!res.passed) {
      return {
        ...res,
        passed: false,
        failedSubIndex: k,
        bottleneckSubIndex: k,
      };
    }
    if (
      bottleneck === null ||
      // Exact integer comparison: res.X + res.Y*sqrt(2) < bottleneck.X + bottleneck.Y*sqrt(2)
      !compareLsqrt2GeR(res.bestY - bottleneck.bestY, bottleneck.bestX - res.bestX)
    ) {
      bottleneck = res;
      bottleneckIdx = k;
    }
  }

  return {
    ...bottleneck!,
    passed: true,
    failedSubIndex: -1,
    bottleneckSubIndex: bottleneckIdx,
  };
}
