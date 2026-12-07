// EQC-20 V1.2 High-Performance Multi-Threaded 4-Subproof Miner & Empirical Difficulty Calibrator

import { performance } from "node:perf_hooks";
import { SUBPROOF_COUNT, type GasEstimate, type SeedContextBase } from "../protocol/constants.ts";
import {
  encodeMintCalldata,
  formatCompositeQnonce,
  formatUint32Qnonce,
  normalizeAddress20,
} from "../protocol/parser.ts";
import {
  approximatePeakPpm,
  compareLsqrt2GeR,
  evaluateQuantumScore,
} from "../protocol/quantum.ts";
import { deriveSeed } from "../protocol/seed.ts";
import { QuantumWorkerPool } from "../worker/pool.ts";
import type { WorkerMineFoundItem } from "../worker/quantum-worker.ts";

export interface MineProgressSample {
  evaluated: number;
  evalPerSec: number;
  elapsedSec: number;
  sampleQnonce: string;
  samplePeakPpm: number;
  bestQnonce: string;
  bestPeakPpm: number;
  targetPpm: number;
  subProofsFound: number;
  subProofsTarget: number;
}

export interface MineJobParams extends SeedContextBase {
  tick: string;
  amt: bigint | string;
  anchor: bigint | number | string;
  targetPpm: number;
  startNonce?: number;
  maxNonces?: number;
  targetSolutions?: number;
  chunkSize?: number;
  threads?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  pool?: QuantumWorkerPool;
  onProgress?: (sample: MineProgressSample) => void;
  progressIntervalMs?: number;
}

export interface MinedSolution {
  qnonce: string;
  qnonceUint32: number;
  subNonces: [string, string, string, string];
  subNonceUint32s: [number, number, number, number];
  subPeaksPpm: [number, number, number, number];
  seedHex: string;
  detectors: number[];
  bestDetector: number;
  bestAmplitude: [number, number, number, number];
  bestX: string;
  bestY: string;
  approxPeakPpm: number;
  calldataAscii: string;
  calldataHex: string;
  gas: GasEstimate;
  txTemplate: {
    from: string;
    to: string;
    value: "0x0";
    nonce: string;
    data: string;
  };
}

export interface MineResult {
  found: boolean;
  aborted: boolean;
  solutions: MinedSolution[];
  totalEvaluated: number;
  elapsedSec: number;
  evalPerSec: number;
  threadsUsed: number;
}

export interface CalibrationOptions {
  samples: number;
  targetPpm: number;
  threads?: number;
  startNonce?: number;
  baseCtx?: SeedContextBase;
  pool?: QuantumWorkerPool;
}

export interface CalibrationReport {
  samples: number;
  targetPpm: number;
  hits: number;
  empiricalHitRate: number;
  expectedTrialsPerHit: number | null;
  wilson95CI: [number, number];
  evalPerSec: number;
  elapsedSec: number;
  threadsUsed: number;
}

const DEFAULT_CALIBRATION_CTX: SeedContextBase = {
  chainId: 1,
  deployTxHash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  deployBlockHash: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  minerAddress: "0xcccccccccccccccccccccccccccccccccccccccc",
  anchorBlockHash: "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
  txNonce: 0,
};

/**
 * Computes Wilson Score 95% Confidence Interval (z = 1.959964) for binomial hit rate (EQC-02).
 */
export function computeWilson95CI(hits: number, samples: number): [number, number] {
  if (samples <= 0) return [0, 0];
  const z = 1.959964;
  const pHat = hits / samples;
  const z2 = z * z;
  const denom = 1 + z2 / samples;
  const center = (pHat + z2 / (2 * samples)) / denom;
  const half =
    (z * Math.sqrt((pHat * (1 - pHat)) / samples + z2 / (4 * samples * samples))) / denom;
  return [Math.max(0, center - half), Math.min(1, center + half)];
}

/**
 * Multi-threaded EQC-20 V1.1 Proof-of-Interference Miner.
 * Uses SharedArrayBuffer atomic work-stealing across CPU cores + main-thread double verification.
 */
export async function mineQuantumProof(params: MineJobParams): Promise<MineResult> {
  const startNonce = (params.startNonce ?? 0) >>> 0;
  const maxNonces = Math.min(params.maxNonces ?? 0x1_0000_0000, 0x1_0000_0000);
  const targetCompositeSolutions = Math.max(1, params.targetSolutions ?? 1);
  const requiredSubNonces = targetCompositeSolutions * SUBPROOF_COUNT;
  const chunkSize = Math.max(8, params.chunkSize ?? 32);

  const normalizedMiner = normalizeAddress20(params.minerAddress);
  const baseCtx: SeedContextBase = {
    chainId: params.chainId,
    deployTxHash: params.deployTxHash,
    deployBlockHash: params.deployBlockHash,
    minerAddress: normalizedMiner,
    anchorBlockHash: params.anchorBlockHash,
    txNonce: params.txNonce,
  };

  const ownsPool = !params.pool;
  const pool = params.pool ?? new QuantumWorkerPool(params.threads);

  // 6 x uint64 shared state: [nextOffset, foundCount, stopFlag, totalEvaluated, latestSample, bestPeakSample]
  const sharedBuf = new SharedArrayBuffer(48);
  const sharedView = new BigUint64Array(sharedBuf);

  let aborted = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let progressTimer: ReturnType<typeof setInterval> | undefined;
  let lastReportedEvaluated = 0;
  let progressEmitCount = 0;

  const onAbort = () => {
    aborted = true;
    Atomics.store(sharedView, 2, 1n);
  };

  if (params.signal) {
    if (params.signal.aborted) {
      onAbort();
    } else {
      params.signal.addEventListener("abort", onAbort, { once: true });
    }
  }

  if (params.timeoutMs !== undefined && params.timeoutMs > 0) {
    timer = setTimeout(() => {
      aborted = true;
      Atomics.store(sharedView, 2, 1n);
    }, params.timeoutMs);
  }

  const t0 = performance.now();
  const emitProgressIfReady = () => {
    if (!params.onProgress) return;
    const rawLatest = Atomics.load(sharedView, 4);
    if ((rawLatest & 0x8000_0000n) === 0n) return;
    const evaluatedNow = Number(Atomics.load(sharedView, 3));
    if (evaluatedNow <= lastReportedEvaluated) return;
    lastReportedEvaluated = evaluatedNow;
    progressEmitCount++;

    const sampleQnonceU32 = Number((rawLatest >> 32n) & 0xffff_ffffn);
    const samplePeakPpm = Number(rawLatest & 0x7fff_ffffn) / 10;
    const rawBest = Atomics.load(sharedView, 5);
    const bestPeakPpm = Number(rawBest >> 32n) / 10;
    const bestQnonceU32 = Number(rawBest & 0xffff_ffffn);
    const subProofsFound = Math.min(requiredSubNonces, Number(Atomics.load(sharedView, 1)));
    const elapsedNow = Math.max(1e-3, (performance.now() - t0) / 1000);

    params.onProgress({
      evaluated: evaluatedNow,
      evalPerSec: Number((evaluatedNow / elapsedNow).toFixed(1)),
      elapsedSec: Number(elapsedNow.toFixed(3)),
      sampleQnonce: formatUint32Qnonce(sampleQnonceU32),
      samplePeakPpm,
      bestQnonce: formatUint32Qnonce(bestQnonceU32),
      bestPeakPpm,
      targetPpm: params.targetPpm,
      subProofsFound,
      subProofsTarget: requiredSubNonces,
    });
  };

  if (params.onProgress) {
    const intervalMs = Math.max(40, Math.trunc(params.progressIntervalMs ?? 120));
    progressTimer = setInterval(() => {
      if (Atomics.load(sharedView, 2) === 0n) {
        emitProgressIfReady();
      }
    }, intervalMs);
  }

  try {
    const requestedThreads =
      params.threads !== undefined
        ? Math.max(1, Math.min(pool.size, Math.floor(params.threads)))
        : pool.size;
    const activeWorkers = Math.min(requestedThreads, Math.max(1, Math.ceil(maxNonces / chunkSize)));
    const workerPromises = Array.from({ length: activeWorkers }, (_, wIdx) =>
      pool.dispatchToWorker(wIdx, {
        type: "mine_shared",
        baseCtx,
        targetPpm: params.targetPpm,
        startNonce,
        maxNonces,
        targetSolutions: requiredSubNonces,
        chunkSize,
        sharedState: sharedBuf,
      })
    );

    const responses = await Promise.all(workerPromises);
    if (progressTimer !== undefined) {
      clearInterval(progressTimer);
      progressTimer = undefined;
    }
    if (progressEmitCount === 0) {
      emitProgressIfReady();
    }
    const elapsedSec = Math.max(1e-6, (performance.now() - t0) / 1000);
    const totalEvaluated = Number(Atomics.load(sharedView, 3));

    const rawFound: WorkerMineFoundItem[] = [];
    for (const r of responses) {
      if (r.ok && r.type === "mine_shared") {
        rawFound.push(...r.found);
      }
    }

    // Sort deterministically by unsigned qnonceU32 ascending and deduplicate
    rawFound.sort((a, b) => (a.qnonceU32 < b.qnonceU32 ? -1 : a.qnonceU32 > b.qnonceU32 ? 1 : 0));

    interface VerifiedSubItem {
      qnonce: string;
      qnonceU32: number;
      seedHex: string;
      detectors: number[];
      bestDetector: number;
      bestAmplitude: [number, number, number, number];
      bestXStr: string;
      bestYStr: string;
      bestX: bigint;
      bestY: bigint;
      approxPeakPpm: number;
    }

    const verifiedSubs: VerifiedSubItem[] = [];
    const seenU32 = new Set<number>();

    for (const candidate of rawFound) {
      if (seenU32.has(candidate.qnonceU32)) continue;
      seenU32.add(candidate.qnonceU32);

      // Main-thread independent re-verification (guards against worker memory/CPU bit flips)
      const verifiedSeed = deriveSeed({ ...baseCtx, qnonce: candidate.qnonce });
      const check = evaluateQuantumScore(verifiedSeed, params.targetPpm);
      if (!check.passed || verifiedSeed.toString("hex") !== candidate.seedHex) {
        throw new Error(`Worker proof failed main-thread re-verification: qnonce=${candidate.qnonce}`);
      }
      const bestX = BigInt(check.bestX);
      const bestY = BigInt(check.bestY);
      verifiedSubs.push({
        qnonce: candidate.qnonce,
        qnonceU32: candidate.qnonceU32,
        seedHex: candidate.seedHex,
        detectors: check.detectors,
        bestDetector: check.bestDetector,
        bestAmplitude: check.bestAmplitude,
        bestXStr: check.bestX,
        bestYStr: check.bestY,
        bestX,
        bestY,
        approxPeakPpm: Number(approximatePeakPpm(bestX, bestY).toFixed(3)),
      });

      if (verifiedSubs.length >= requiredSubNonces) break;
    }

    const verifiedSolutions: MinedSolution[] = [];
    for (
      let groupIdx = 0;
      groupIdx + SUBPROOF_COUNT <= verifiedSubs.length &&
      verifiedSolutions.length < targetCompositeSolutions;
      groupIdx += SUBPROOF_COUNT
    ) {
      const s0 = verifiedSubs[groupIdx]!;
      const s1 = verifiedSubs[groupIdx + 1]!;
      const s2 = verifiedSubs[groupIdx + 2]!;
      const s3 = verifiedSubs[groupIdx + 3]!;
      const tuple = [s0, s1, s2, s3] as const;

      const compositeQnonce = formatCompositeQnonce([
        s0.qnonceU32,
        s1.qnonceU32,
        s2.qnonceU32,
        s3.qnonceU32,
      ]);

      // Bottleneck sub-proof (exact integer minimum across the 4 sub-proofs)
      let bottleneck: VerifiedSubItem = s0;
      for (let k = 1; k < SUBPROOF_COUNT; k++) {
        const cur = tuple[k]!;
        if (!compareLsqrt2GeR(cur.bestY - bottleneck.bestY, bottleneck.bestX - cur.bestX)) {
          bottleneck = cur;
        }
      }

      const encoded = encodeMintCalldata({
        tick: params.tick,
        amt: params.amt,
        anchor: params.anchor,
        qnonce: compositeQnonce,
      });

      verifiedSolutions.push({
        qnonce: compositeQnonce,
        qnonceUint32: bottleneck.qnonceU32,
        subNonces: [s0.qnonce, s1.qnonce, s2.qnonce, s3.qnonce],
        subNonceUint32s: [s0.qnonceU32, s1.qnonceU32, s2.qnonceU32, s3.qnonceU32],
        subPeaksPpm: [
          s0.approxPeakPpm,
          s1.approxPeakPpm,
          s2.approxPeakPpm,
          s3.approxPeakPpm,
        ],
        seedHex: bottleneck.seedHex,
        detectors: bottleneck.detectors,
        bestDetector: bottleneck.bestDetector,
        bestAmplitude: bottleneck.bestAmplitude,
        bestX: bottleneck.bestXStr,
        bestY: bottleneck.bestYStr,
        approxPeakPpm: bottleneck.approxPeakPpm,
        calldataAscii: encoded.ascii,
        calldataHex: encoded.hex,
        gas: encoded.gas,
        txTemplate: {
          from: normalizedMiner,
          to: normalizedMiner, // Section 2.5.1: mint requires tx.to == tx.from
          value: "0x0",
          nonce: "0x" + BigInt(params.txNonce).toString(16),
          data: encoded.hex,
        },
      });
    }

    return {
      found: verifiedSolutions.length > 0,
      aborted,
      solutions: verifiedSolutions,
      totalEvaluated,
      elapsedSec: Number(elapsedSec.toFixed(4)),
      evalPerSec: Number((totalEvaluated / elapsedSec).toFixed(1)),
      threadsUsed: activeWorkers,
    };
  } finally {
    if (progressTimer !== undefined) clearInterval(progressTimer);
    if (timer !== undefined) clearTimeout(timer);
    if (params.signal) {
      params.signal.removeEventListener("abort", onAbort);
    }
    if (ownsPool) {
      await pool.close();
    }
  }
}

/**
 * Multi-threaded Monte Carlo Empirical Hit-Rate & Wilson 95% CI Calibrator (Section 2.3 & EQC-02).
 */
export async function calibrateDifficulty(opts: CalibrationOptions): Promise<CalibrationReport> {
  if (!Number.isInteger(opts.samples) || opts.samples <= 0) {
    throw new Error(`samples must be a positive integer, got ${opts.samples}`);
  }
  const baseCtx = opts.baseCtx ?? DEFAULT_CALIBRATION_CTX;
  const startNonce = (opts.startNonce ?? 0) >>> 0;
  const ownsPool = !opts.pool;
  const pool = opts.pool ?? new QuantumWorkerPool(opts.threads);

  const t0 = performance.now();
  try {
    const requestedThreads =
      opts.threads !== undefined
        ? Math.max(1, Math.min(pool.size, Math.floor(opts.threads)))
        : pool.size;
    const activeWorkers = Math.min(requestedThreads, opts.samples);
    const baseSlice = Math.floor(opts.samples / activeWorkers);
    const remainder = opts.samples % activeWorkers;

    let cursor = startNonce;
    const tasks: Array<Promise<{ hits: number; count: number }>> = [];

    for (let wIdx = 0; wIdx < activeWorkers; wIdx++) {
      const count = baseSlice + (wIdx < remainder ? 1 : 0);
      const chunkStart = cursor;
      cursor = (cursor + count) >>> 0;

      tasks.push(
        pool
          .dispatchToWorker(wIdx, {
            type: "calibrate_chunk",
            baseCtx,
            targetPpm: opts.targetPpm,
            startNonce: chunkStart,
            count,
          })
          .then((res) => {
            if (!res.ok || res.type !== "calibrate_chunk") {
              throw new Error("Unexpected worker calibration response");
            }
            return { hits: res.hits, count: res.count };
          })
      );
    }

    const parts = await Promise.all(tasks);
    const elapsedSec = Math.max(1e-6, (performance.now() - t0) / 1000);
    const totalHits = parts.reduce((acc, p) => acc + p.hits, 0);
    const pHat = totalHits / opts.samples;
    const wilson95CI = computeWilson95CI(totalHits, opts.samples);

    return {
      samples: opts.samples,
      targetPpm: opts.targetPpm,
      hits: totalHits,
      empiricalHitRate: pHat,
      expectedTrialsPerHit: totalHits > 0 ? Number((opts.samples / totalHits).toFixed(2)) : null,
      wilson95CI,
      evalPerSec: Number((opts.samples / elapsedSec).toFixed(1)),
      elapsedSec: Number(elapsedSec.toFixed(3)),
      threadsUsed: activeWorkers,
    };
  } finally {
    if (ownsPool) {
      await pool.close();
    }
  }
}
