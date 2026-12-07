// EQC-20 V1.1 Multi-Core Worker Thread Pool

import { availableParallelism } from "node:os";
import { Worker } from "node:worker_threads";
import {
  evaluateCompositeQuantumProof,
  QuantumEvaluator,
} from "../protocol/quantum.ts";
import type {
  VerifyBatchItemOutput,
  VerifyBatchTaskItem,
  WorkerRequest,
  WorkerRequestWithoutId,
  WorkerResponse,
} from "./quantum-worker.ts";

interface PendingTask {
  workerIndex: number;
  resolve: (res: WorkerResponse) => void;
  reject: (err: Error) => void;
}

export class QuantumWorkerPool {
  readonly size: number;
  private readonly workerUrl = new URL("./quantum-worker.ts", import.meta.url);
  private readonly workers: Worker[] = [];
  private readonly pending = new Map<number, PendingTask>();
  private nextTaskId = 1;
  private closed = false;
  private readonly inlineEvaluator = new QuantumEvaluator();

  constructor(threads?: number) {
    const detected = availableParallelism();
    this.size = Math.max(1, threads ?? Math.max(1, detected - 1));

    for (let i = 0; i < this.size; i++) {
      this.workers.push(this.spawnWorker(i));
    }
  }

  private rejectTasksForWorker(slotIndex: number, err: Error): void {
    for (const [id, entry] of this.pending.entries()) {
      if (entry.workerIndex === slotIndex) {
        this.pending.delete(id);
        entry.reject(err);
      }
    }
  }

  private spawnWorker(slotIndex: number): Worker {
    const worker = new Worker(this.workerUrl);
    worker.on("message", (res: WorkerResponse) => {
      const entry = this.pending.get(res.taskId);
      if (!entry) return;
      this.pending.delete(res.taskId);
      if (!res.ok) {
        entry.reject(new Error(res.error));
      } else {
        entry.resolve(res);
      }
    });
    worker.on("error", (err: Error) => {
      this.rejectTasksForWorker(slotIndex, err);
    });
    worker.on("exit", (code: number) => {
      if (this.closed) return;
      const err = new Error(`Quantum worker #${slotIndex} exited unexpectedly with code ${code}`);
      this.rejectTasksForWorker(slotIndex, err);
      if (this.workers[slotIndex] === worker) {
        this.workers[slotIndex] = this.spawnWorker(slotIndex);
      }
    });
    return worker;
  }

  dispatchToWorker(workerIndex: number, reqWithoutId: WorkerRequestWithoutId): Promise<WorkerResponse> {
    if (this.closed) {
      return Promise.reject(new Error("QuantumWorkerPool is already closed"));
    }
    const worker = this.workers[workerIndex];
    if (!worker) {
      return Promise.reject(new Error(`Invalid worker index ${workerIndex}`));
    }
    const taskId = this.nextTaskId++;
    const fullReq = { ...reqWithoutId, taskId } as WorkerRequest;
    return new Promise<WorkerResponse>((resolve, reject) => {
      this.pending.set(taskId, { workerIndex, resolve, reject });
      try {
        worker.postMessage(fullReq);
      } catch (err) {
        this.pending.delete(taskId);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  /**
   * Stage 4 Parallel Batch Quantum Verification (Section 2.5.4).
   * Evaluates candidate Mint seeds in parallel across worker threads,
   * returning results ordered identically to the input array.
   */
  async verifyBatch(items: VerifyBatchTaskItem[]): Promise<VerifyBatchItemOutput[]> {
    if (items.length === 0) return [];

    // Inline fast path for single-item batches to skip IPC latency
    if (items.length === 1 || this.size === 1) {
      return items.map((item) => {
        const res = evaluateCompositeQuantumProof(item.seeds, item.ppm, this.inlineEvaluator);
        return {
          id: item.id,
          passed: res.passed,
          bestDetector: res.bestDetector,
          bestAmplitude: res.bestAmplitude,
          bestX: res.bestX.toString(),
          bestY: res.bestY.toString(),
        };
      });
    }

    const activeWorkers = Math.min(this.size, items.length);
    const chunks: VerifyBatchTaskItem[][] = Array.from({ length: activeWorkers }, () => []);
    for (let i = 0; i < items.length; i++) {
      chunks[i % activeWorkers]!.push(items[i]!);
    }

    const responses = await Promise.all(
      chunks.map((chunk, wIdx) =>
        this.dispatchToWorker(wIdx, {
          type: "verify_chunk",
          items: chunk,
        })
      )
    );

    const byId = new Map<number, VerifyBatchItemOutput>();
    for (const res of responses) {
      if (res.ok && res.type === "verify_chunk") {
        for (const out of res.results) {
          byId.set(out.id, out);
        }
      }
    }

    return items.map((item) => {
      const found = byId.get(item.id);
      if (!found) {
        throw new Error(`Missing parallel verification output for item id=${item.id}`);
      }
      return found;
    });
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    const closeErr = new Error("QuantumWorkerPool closed while task was in flight");
    for (const [id, entry] of this.pending.entries()) {
      this.pending.delete(id);
      entry.reject(closeErr);
    }
    await Promise.all(this.workers.map((w) => w.terminate()));
    this.workers.length = 0;
  }
}
