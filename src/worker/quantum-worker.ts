// EQC-20 V1.2 Dedicated Worker Thread: Composite Verification, Atomic Work-Stealing Mining & Calibration

import { parentPort } from "node:worker_threads";
import type { SeedContextBase } from "../protocol/constants.ts";
import { formatUint32Qnonce } from "../protocol/parser.ts";
import { evaluateCompositeQuantumProof, QuantumEvaluator } from "../protocol/quantum.ts";
import { PrepackedSeedBuilder } from "../protocol/seed.ts";

export interface VerifyBatchTaskItem {
  id: number;
  seeds: Uint8Array[];
  ppm: number;
}

export interface VerifyBatchItemOutput {
  id: number;
  passed: boolean;
  bestDetector: number;
  bestAmplitude: [number, number, number, number];
  bestX: string;
  bestY: string;
}

export interface WorkerMineFoundItem {
  qnonceU32: number;
  qnonce: string;
  seedHex: string;
  detectors: number[];
  bestDetector: number;
  bestAmplitude: [number, number, number, number];
  bestX: string;
  bestY: string;
}

export type WorkerRequest =
  | {
      taskId: number;
      type: "verify_chunk";
      items: VerifyBatchTaskItem[];
    }
  | {
      taskId: number;
      type: "mine_shared";
      baseCtx: SeedContextBase;
      targetPpm: number;
      startNonce: number;
      maxNonces: number;
      targetSolutions: number;
      chunkSize: number;
      sharedState: SharedArrayBuffer;
    }
  | {
      taskId: number;
      type: "calibrate_chunk";
      baseCtx: SeedContextBase;
      targetPpm: number;
      startNonce: number;
      count: number;
    };

export type WorkerRequestWithoutId = WorkerRequest extends infer T
  ? T extends { taskId: number }
    ? Omit<T, "taskId">
    : never
  : never;

export type WorkerResponse =
  | {
      taskId: number;
      ok: true;
      type: "verify_chunk";
      results: VerifyBatchItemOutput[];
    }
  | {
      taskId: number;
      ok: true;
      type: "mine_shared";
      found: WorkerMineFoundItem[];
      evaluated: number;
    }
  | {
      taskId: number;
      ok: true;
      type: "calibrate_chunk";
      hits: number;
      count: number;
    }
  | {
      taskId: number;
      ok: false;
      error: string;
    };

// Persistent 256 KB L2-cache-resident workspace per worker thread
const evaluator = new QuantumEvaluator();

// Shared BigUint64Array slot layout (6 x uint64 = 48 bytes):
// [0]: nextOffset, [1]: foundCount, [2]: stopFlag, [3]: totalEvaluated,
// [4]: latestSample ((qnonceU32 << 32) | 0x80000000 | peakTenths),
// [5]: bestPeakSample ((peakTenths << 32) | qnonceU32)
const SLOT_NEXT_OFFSET = 0;
const SLOT_FOUND_COUNT = 1;
const SLOT_STOP_FLAG = 2;
const SLOT_TOTAL_EVALUATED = 3;
const SLOT_LATEST_SAMPLE = 4;
const SLOT_BEST_PEAK = 5;

if (parentPort) {
  const port = parentPort;
  port.on("message", (msg: WorkerRequest) => {
    try {
      if (msg.type === "verify_chunk") {
        const results: VerifyBatchItemOutput[] = [];
        for (let i = 0; i < msg.items.length; i++) {
          const item = msg.items[i]!;
          const res = evaluateCompositeQuantumProof(item.seeds, item.ppm, evaluator);
          results.push({
            id: item.id,
            passed: res.passed,
            bestDetector: res.bestDetector,
            bestAmplitude: res.bestAmplitude,
            bestX: res.bestX.toString(),
            bestY: res.bestY.toString(),
          });
        }
        const reply: WorkerResponse = {
          taskId: msg.taskId,
          ok: true,
          type: "verify_chunk",
          results,
        };
        port.postMessage(reply);
        return;
      }

      if (msg.type === "mine_shared") {
        const shared = new BigUint64Array(msg.sharedState);
        const seedBuilder = new PrepackedSeedBuilder(msg.baseCtx);
        const limitOffset = BigInt(msg.maxNonces);
        const chunkBig = BigInt(msg.chunkSize);
        const targetCountBig = BigInt(msg.targetSolutions);
        const startU32 = msg.startNonce >>> 0;

        const found: WorkerMineFoundItem[] = [];
        let localEvaluated = 0;

        while (Atomics.load(shared, SLOT_STOP_FLAG) === 0n) {
          const claimStart = Atomics.add(shared, SLOT_NEXT_OFFSET, chunkBig);
          if (claimStart >= limitOffset) {
            break;
          }
          const claimEnd =
            claimStart + chunkBig <= limitOffset ? claimStart + chunkBig : limitOffset;

          let chunkEvaluated = 0;
          let lastQnonceU32 = 0;
          for (let offset = claimStart; offset < claimEnd; offset++) {
            if ((chunkEvaluated & 7) === 0 && Atomics.load(shared, SLOT_STOP_FLAG) !== 0n) {
              break;
            }
            const qnonceU32 = (startU32 + Number(offset)) >>> 0;
            lastQnonceU32 = qnonceU32;
            const seed = seedBuilder.deriveForUint32FastRef(qnonceU32);
            chunkEvaluated++;

            if (evaluator.evaluatePassOnly(seed, msg.targetPpm)) {
              const full = evaluator.evaluate(seed, msg.targetPpm);
              if (full.passed) {
                found.push({
                  qnonceU32,
                  qnonce: formatUint32Qnonce(qnonceU32),
                  seedHex: seed.toString("hex"),
                  detectors: full.detectors,
                  bestDetector: full.bestDetector,
                  bestAmplitude: full.bestAmplitude,
                  bestX: full.bestX,
                  bestY: full.bestY,
                });
                const prev = Atomics.add(shared, SLOT_FOUND_COUNT, 1n);
                if (prev + 1n >= targetCountBig) {
                  Atomics.store(shared, SLOT_STOP_FLAG, 1n);
                  break;
                }
              }
            }
          }

          localEvaluated += chunkEvaluated;
          Atomics.add(shared, SLOT_TOTAL_EVALUATED, BigInt(chunkEvaluated));

          if (
            chunkEvaluated > 0 &&
            shared.length >= 6 &&
            Atomics.load(shared, SLOT_STOP_FLAG) === 0n
          ) {
            const peakTenths = evaluator.sampleLastPeakTenths();
            const packedLatest =
              (BigInt(lastQnonceU32) << 32n) | 0x8000_0000n | BigInt(peakTenths & 0x7fff_ffff);
            Atomics.store(shared, SLOT_LATEST_SAMPLE, packedLatest);

            const packedBest = (BigInt(peakTenths) << 32n) | BigInt(lastQnonceU32);
            let prevBest = Atomics.load(shared, SLOT_BEST_PEAK);
            while (packedBest > prevBest) {
              const old = Atomics.compareExchange(shared, SLOT_BEST_PEAK, prevBest, packedBest);
              if (old === prevBest) break;
              prevBest = old;
            }
          }
        }

        const reply: WorkerResponse = {
          taskId: msg.taskId,
          ok: true,
          type: "mine_shared",
          found,
          evaluated: localEvaluated,
        };
        port.postMessage(reply);
        return;
      }

      if (msg.type === "calibrate_chunk") {
        const seedBuilder = new PrepackedSeedBuilder(msg.baseCtx);
        const startU32 = msg.startNonce >>> 0;
        let hits = 0;
        for (let i = 0; i < msg.count; i++) {
          const qnonceU32 = (startU32 + i) >>> 0;
          const seed = seedBuilder.deriveForUint32FastRef(qnonceU32);
          if (evaluator.evaluatePassOnly(seed, msg.targetPpm)) {
            hits++;
          }
        }
        const reply: WorkerResponse = {
          taskId: msg.taskId,
          ok: true,
          type: "calibrate_chunk",
          hits,
          count: msg.count,
        };
        port.postMessage(reply);
        return;
      }
    } catch (err) {
      const reply: WorkerResponse = {
        taskId: msg.taskId,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
      port.postMessage(reply);
    }
  });
}
