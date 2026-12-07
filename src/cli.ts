#!/usr/bin/env node
// EQC-20 V1.1 Production CLI & Mainnet Auto-Miner ($ATOM-style RPC Sync + EIP-1559 Signing)

import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { Eqc20Indexer } from "./indexer/indexer.ts";
import { SqliteStateStore } from "./indexer/storage.ts";
import type { ChainBlock } from "./indexer/types.ts";
import {
  deriveEthAddress,
  signEip1559Transaction,
  toChecksumAddress,
} from "./miner/evm-signer.ts";
import {
  calibrateDifficulty,
  mineQuantumProof,
  type MineProgressSample,
} from "./miner/miner.ts";
import {
  DEFAULT_GENESIS_PPM,
  SINGLE_MINT_PER_ADDR_PER_BLOCK_HEIGHT,
  SUBPROOF_COUNT,
} from "./protocol/constants.ts";
import {
  encodeDeployCalldata,
  encodeTransferCalldata,
  formatUint32Qnonce,
  normalizeAddress20,
  parseCanonicalCalldata,
  parseCompositeQnonce,
} from "./protocol/parser.ts";
import {
  approximatePeakPpm,
  computeEffectivePpm,
  computeMaxCurvePpm,
  evaluateCompositeQuantumProof,
  evaluateQuantumScore,
} from "./protocol/quantum.ts";
import { deriveSeed } from "./protocol/seed.ts";
import { buildCanonicalVectors } from "./vectors.ts";
import { QuantumWorkerPool } from "./worker/pool.ts";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ENV_FILE = join(__dirname, "..", ".env");
if (existsSync(ENV_FILE) && typeof process.loadEnvFile === "function") {
  process.loadEnvFile(ENV_FILE);
}

const GWEI = 1_000_000_000n;
const RPC_TIMEOUT_MS = 12_000;
export const DEFAULT_PUBLIC_SERVER_URL = "https://eqc20.com";

class CliRpcError extends Error {}

export class CliSetupError extends Error {
  constructor(title: string, steps: string[]) {
    const body = [
      "",
      "================================================================",
      ` [Setup Guide] ${title}`,
      "================================================================",
      ...steps.map((s) => ` ${s}`),
      "================================================================",
      "",
    ].join("\n");
    super(body);
    this.name = "CliSetupError";
  }
}

function isPlaceholderValue(val: string): boolean {
  const lower = val.trim().toLowerCase();
  if (!lower) return true;
  return (
    lower === "0x..." ||
    lower === "0x" ||
    lower.includes("your_") ||
    lower.includes("your-") ||
    lower.includes("<your") ||
    lower.includes("replace_me") ||
    lower.includes("xxx")
  );
}

export function validateCliRpcUrl(rawUrl: string | undefined, envExists = existsSync(ENV_FILE)): string {
  const trimmed = (rawUrl ?? "").trim();
  if (!trimmed || isPlaceholderValue(trimmed)) {
    const copyStep = envExists
      ? "1. Open `.env` in the project root and locate `EQC20_RPC_URL=`"
      : "1. Create your `.env` configuration file from the template:\n      Windows (PowerShell): copy .env.example .env\n      macOS / Linux       : cp .env.example .env";
    throw new CliSetupError("Missing Ethereum Mainnet RPC Endpoint (EQC20_RPC_URL)", [
      copyStep,
      "2. Paste an Ethereum Mainnet HTTP(S) JSON-RPC URL into `.env`, for example:",
      "     - Recommended (free dedicated endpoint, higher reliability & no shared throttling):",
      "       Alchemy (https://www.alchemy.com) or Infura (https://www.infura.io)",
      "     - Or use a free public Ethereum Mainnet RPC (may rate-limit under heavy traffic):",
      "       EQC20_RPC_URL=https://ethereum-rpc.publicnode.com",
      "3. To benchmark your local CPU offline without an RPC endpoint, run:",
      "     npm run mine -- --offline",
    ]);
  }
  if (/^wss?:\/\//i.test(trimmed)) {
    throw new CliSetupError("WebSocket URL Not Supported for EQC20_RPC_URL", [
      `Detected a WebSocket endpoint: ${trimmed.slice(0, 36)}...`,
      "The CLI miner requires an HTTP or HTTPS JSON-RPC URL starting with `https://` or `http://`.",
      "Example: EQC20_RPC_URL=https://ethereum-rpc.publicnode.com",
    ]);
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new CliSetupError("Invalid EQC20_RPC_URL Format", [
      "EQC20_RPC_URL must start with `https://` or `http://`.",
      "Check your `.env` file and verify that the full RPC URL was pasted accurately.",
    ]);
  }
  return trimmed;
}

export function validateCliPrivateKey(rawKey: string | undefined): string {
  const trimmed = (rawKey ?? "").trim();
  if (!trimmed || isPlaceholderValue(trimmed)) {
    throw new CliSetupError("Missing Hot Mining Wallet Private Key (EQC20_PRIVATE_KEY)", [
      "Always mine with a fresh dedicated hot wallet (NEVER use your primary cold vault):",
      "1. Generate a fresh Ethereum mining wallet offline:",
      "     npm run wallet:new",
      "2. Paste the generated Private Key into `.env`:",
      "     EQC20_PRIVATE_KEY=0x<your_64_hex_private_key>",
      "3. Fund the generated wallet address with a small amount of Mainnet ETH for gas (~25,840 gas per mint; 0.003 - 0.01 ETH is plenty)",
      "4. Verify your balance and start mining:",
      "     npm run balance",
      "     npm run mine",
    ]);
  }
  if (/\s/.test(trimmed)) {
    throw new CliSetupError("Invalid Private Key: Mnemonic Seed Phrase Detected", [
      "EQC20_PRIVATE_KEY expects a 64-character hex private key (`0x...`), not a 12/24-word mnemonic seed phrase.",
      "Run `npm run wallet:new` to generate a dedicated hot mining wallet and paste its `0x...` Private Key.",
    ]);
  }
  const cleanHex = trimmed.startsWith("0x") || trimmed.startsWith("0X") ? trimmed.slice(2) : trimmed;
  if (/^[0-9a-fA-F]{40}$/.test(cleanHex)) {
    throw new CliSetupError("Invalid Private Key: Wallet Address Pasted Instead of Private Key", [
      `Detected a 40-hex Ethereum public address (0x${cleanHex.slice(0, 10)}...), which cannot sign transactions.`,
      "Set EQC20_PRIVATE_KEY in `.env` to a 64-hex private key (`0x` + 64 hex characters; run `npm run wallet:new` to create one).",
    ]);
  }
  if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
    throw new CliSetupError("Invalid Private Key Length or Hex Characters", [
      "EQC20_PRIVATE_KEY must be `0x` followed by exactly 64 hexadecimal characters (66 characters total).",
      "Check `.env` for extra quotes/characters, or run `npm run wallet:new` to generate a valid key.",
    ]);
  }
  return "0x" + cleanHex;
}

export function createCliRpcCaller(endpoint: string) {
  let cleanUrl = endpoint;
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  try {
    const parsed = new URL(endpoint);
    if (parsed.username || parsed.password) {
      const user = decodeURIComponent(parsed.username);
      const pass = decodeURIComponent(parsed.password);
      parsed.username = "";
      parsed.password = "";
      cleanUrl = parsed.toString();
      headers["Authorization"] =
        "Basic " + Buffer.from(`${user}:${pass}`, "utf8").toString("base64");
    }
  } catch {
    /* keep raw endpoint */
  }

  return async (method: string, params: unknown[]): Promise<unknown> => {
    let lastErr: unknown;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const res = await fetch(cleanUrl, {
          method: "POST",
          headers,
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
          signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
        });
        if (!res.ok) {
          throw new Error(`RPC HTTP ${res.status}`);
        }
        const json = (await res.json()) as { result?: unknown; error?: { message?: string } };
        if (json.error) {
          throw new CliRpcError(json.error.message ?? `RPC error on ${method}`);
        }
        return json.result;
      } catch (err) {
        lastErr = err;
        if (err instanceof CliRpcError) throw err;
        if (attempt < 2) {
          await new Promise((r) => setTimeout(r, 250 * (attempt + 1)));
        }
      }
    }
    throw lastErr;
  };
}

function parseGweiToWei(gweiStr: string): bigint {
  const s = gweiStr.trim();
  if (!/^\d+(\.\d{1,9})?$/.test(s)) {
    throw new Error(`Invalid gwei amount: ${gweiStr}`);
  }
  const [whole = "0", frac = ""] = s.split(".");
  return BigInt(whole) * GWEI + BigInt(frac.padEnd(9, "0"));
}

function formatGwei(wei: bigint): string {
  const whole = wei / GWEI;
  const rem = (wei % GWEI).toString().padStart(9, "0").slice(0, 3).replace(/0+$/, "");
  return rem ? `${whole}.${rem}` : `${whole}`;
}

function formatEth(wei: bigint): string {
  const whole = wei / 1_000_000_000_000_000_000n;
  const frac = (wei % 1_000_000_000_000_000_000n)
    .toString()
    .padStart(18, "0")
    .slice(0, 6)
    .replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : `${whole}`;
}

function makeHash32(tag: string): string {
  return "0x" + createHash("sha256").update(tag, "utf8").digest("hex");
}

function formatRollingTryLine(p: MineProgressSample): string {
  const triesStr = p.evaluated.toLocaleString().padStart(9);
  const peakStr = p.samplePeakPpm.toFixed(1).padStart(8);
  const bestStr = p.bestPeakPpm.toFixed(1).padStart(8);
  const rateStr = Math.round(p.evalPerSec).toLocaleString();
  const subTag = `${p.subProofsFound}/${p.subProofsTarget}`;
  return `  [TRY #${triesStr} | ${subTag}] sub=0x${p.sampleQnonce} | peak=${peakStr} / ${p.targetPpm.toLocaleString()} ppm | best=${bestStr} ppm | ${rateStr}/s`;
}

async function estimateEip1559Fees(
  rpcCall: (method: string, params: unknown[]) => Promise<unknown>,
  maxGweiCap: string,
  priorityGweiOverride?: string
): Promise<{ maxFeePerGas: bigint; maxPriorityFeePerGas: bigint; baseFeePerGas: bigint }> {
  const maxCapWei = parseGweiToWei(maxGweiCap);
  const latestBlk = (await rpcCall("eth_getBlockByNumber", ["latest", false])) as {
    baseFeePerGas?: string;
  } | null;
  const baseFee = latestBlk?.baseFeePerGas ? BigInt(latestBlk.baseFeePerGas) : GWEI;

  let priorityFee: bigint;
  if (priorityGweiOverride !== undefined && priorityGweiOverride !== "") {
    priorityFee = parseGweiToWei(priorityGweiOverride);
  } else {
    try {
      const tipHex = (await rpcCall("eth_maxPriorityFeePerGas", [])) as string;
      priorityFee = typeof tipHex === "string" && tipHex.startsWith("0x") ? BigInt(tipHex) : GWEI / 10n;
      // Floor at 0.05 gwei so transactions propagate promptly across Mainnet relays
      if (priorityFee < 50_000_000n) priorityFee = 50_000_000n;
    } catch {
      priorityFee = 100_000_000n; // 0.1 gwei default
    }
  }

  if (baseFee + priorityFee > maxCapWei) {
    throw new Error(
      `Network gas (${formatGwei(baseFee + priorityFee)} gwei) exceeds --max-gwei safety cap (${maxGweiCap} gwei)`
    );
  }

  const targetMax = baseFee * 2n + priorityFee;
  const maxFeePerGas = targetMax <= maxCapWei ? targetMax : maxCapWei;
  return { maxFeePerGas, maxPriorityFeePerGas: priorityFee, baseFeePerGas: baseFee };
}

async function waitForReceipt(
  rpcCall: (method: string, params: unknown[]) => Promise<unknown>,
  txHash: string,
  pollIntervalMs = 3000,
  timeoutMs = 180_000
): Promise<{ blockNumber: bigint; blockHash: string; gasUsed: bigint; status: number }> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const rc = (await rpcCall("eth_getTransactionReceipt", [txHash])) as {
      blockNumber?: string;
      blockHash?: string;
      gasUsed?: string;
      status?: string;
    } | null;
    if (rc?.blockNumber && rc?.blockHash && rc?.status) {
      return {
        blockNumber: BigInt(rc.blockNumber),
        blockHash: rc.blockHash,
        gasUsed: rc.gasUsed ? BigInt(rc.gasUsed) : 0n,
        status: rc.status === "0x1" ? 1 : 0,
      };
    }
    await new Promise((r) => setTimeout(r, pollIntervalMs));
  }
  throw new Error(`Timed out waiting for confirmation of tx ${txHash}`);
}

export interface LiveTokenOnChainMeta {
  tick: string;
  max: bigint;
  lim: bigint;
  ppm: number;
  drift: number;
  delay: number;
  deployTxHash: string;
  deployBlockHash: string;
  deployBlockNumber: bigint;
  startBlock: bigint;
}

/**
 * Trustlessly resolves EQC-20 token metadata directly from the L1 deploy transaction & receipt
 * (with optional indexer fallback if only `--server` was provided instead of `--deploy-tx`).
 */
export async function resolveLiveTokenMeta(opts: {
  rpcCall: (method: string, params: unknown[]) => Promise<unknown>;
  deployTxHash?: string;
  serverUrl?: string;
  tick?: string;
}): Promise<LiveTokenOnChainMeta> {
  let txHash = opts.deployTxHash?.trim() || "";

  const explicitTick = opts.tick?.trim() ? opts.tick.trim().toUpperCase() : "";
  const lookupTick = explicitTick || "QNTM";

  if (!txHash && opts.serverUrl) {
    const base = opts.serverUrl.replace(/\/+$/, "");
    const r = await fetch(`${base}/api/overview`, { signal: AbortSignal.timeout(8000) });
    if (r.ok) {
      const ov = (await r.json()) as {
        tokens?: Array<{ tick: string; deployTxHash: string }>;
      };
      const found = ov.tokens?.find((t) => t.tick === lookupTick);
      if (found?.deployTxHash) {
        txHash = found.deployTxHash;
      }
    }
  }

  if (!txHash) {
    throw new CliSetupError(`Genesis Deploy Transaction Not Found for $${lookupTick}`, [
      `Could not resolve $${lookupTick} deploy metadata from indexer (${opts.serverUrl || DEFAULT_PUBLIC_SERVER_URL}):`,
      `1. If $${lookupTick} genesis deployment has not been broadcast on Mainnet yet, wait for deployment confirmation and retry \`npm run mine\`;`,
      "2. If you already know the genesis deploy transaction hash, set it explicitly in `.env`:",
      "     EQC20_DEPLOY_TX=0x<64_hex_deploy_tx_hash>",
    ]);
  }

  const [rawTx, receipt] = (await Promise.all([
    opts.rpcCall("eth_getTransactionByHash", [txHash]),
    opts.rpcCall("eth_getTransactionReceipt", [txHash]),
  ])) as [
    { from?: string; to?: string | null; value?: string; input?: string } | null,
    { status?: string; blockHash?: string; blockNumber?: string } | null,
  ];

  if (!rawTx || !receipt?.blockHash || !receipt?.blockNumber) {
    throw new Error(`Deploy transaction ${txHash} not found or not yet confirmed on RPC`);
  }
  if (receipt.status !== "0x1") {
    throw new Error(`Deploy transaction ${txHash} reverted on-chain (status=${receipt.status})`);
  }
  if (!rawTx.to || !rawTx.from || rawTx.to.toLowerCase() !== rawTx.from.toLowerCase()) {
    throw new Error(`Deploy transaction ${txHash} violates EQC-20 self-address rule (to !== from)`);
  }
  if (BigInt(rawTx.value ?? "0x0") !== 0n) {
    throw new Error(`Deploy transaction ${txHash} violates EQC-20 value == 0 rule`);
  }

  const parsed = parseCanonicalCalldata(rawTx.input ?? "0x");
  if (!parsed.ok || parsed.op !== "deploy") {
    throw new Error(`Transaction ${txHash} does not carry a valid canonical EQC-20 deploy payload`);
  }
  if (explicitTick && parsed.tick !== explicitTick) {
    throw new Error(
      `Deploy transaction ${txHash} deploys $${parsed.tick}, which does not match requested ticker $${explicitTick}`
    );
  }

  const deployBlockNumber = BigInt(receipt.blockNumber);
  return {
    tick: parsed.tick,
    max: BigInt(parsed.max),
    lim: BigInt(parsed.lim),
    ppm: parsed.ppm,
    drift: parsed.drift,
    delay: parsed.delay,
    deployTxHash: txHash.toLowerCase(),
    deployBlockHash: receipt.blockHash.toLowerCase(),
    deployBlockNumber,
    startBlock: deployBlockNumber + BigInt(parsed.delay),
  };
}

export interface LiveCliMineOptions {
  rpcUrl: string;
  privateKey?: string;
  minerAddress?: string;
  deployTx?: string;
  serverUrl?: string;
  expectedChainId?: bigint;
  tick?: string;
  amt?: string;
  threads?: number;
  count?: number;
  loop?: boolean;
  dryRun?: boolean;
  maxGwei?: string;
  priorityGwei?: string;
  pollConfirmMs?: number;
  signal?: AbortSignal;
  log?: (line: string) => void;
}

export async function runLiveRpcMiner(opts: LiveCliMineOptions): Promise<{
  mintedRounds: number;
  txHashes: string[];
  lastProofCalldataHex: string | null;
}> {
  const log = opts.log ?? ((msg: string) => console.log(msg));
  const validatedRpcUrl = validateCliRpcUrl(opts.rpcUrl);
  const rpcCall = createCliRpcCaller(validatedRpcUrl);
  const maxGwei = opts.maxGwei ?? process.env.EQC20_MAX_GWEI ?? "50";
  const pollConfirmMs = opts.pollConfirmMs ?? 3000;

  const rawPrivKey = opts.privateKey?.trim() || "";
  const isDryRun = Boolean(opts.dryRun);
  let privKey = "";
  let minerChecksum = "";

  if (isDryRun && !rawPrivKey && opts.minerAddress) {
    minerChecksum = toChecksumAddress(normalizeAddress20(opts.minerAddress));
  } else if (isDryRun && !rawPrivKey && !opts.minerAddress) {
    // Allow `--dry-run` without a configured key by using a valid placeholder miner address
    minerChecksum = "0x1111111111111111111111111111111111111111";
  } else {
    privKey = validateCliPrivateKey(rawPrivKey);
    minerChecksum = deriveEthAddress(privKey);
  }

  const canBroadcast = Boolean(privKey) && !isDryRun;
  const minerLower = minerChecksum.toLowerCase();

  let chainHex: string;
  try {
    chainHex = (await rpcCall("eth_chainId", [])) as string;
  } catch (err) {
    throw new CliSetupError("Failed to Connect to Configured RPC Endpoint", [
      `Reason: ${err instanceof Error ? err.message : String(err)}`,
      "Troubleshooting steps:",
      "1. Verify that `EQC20_RPC_URL` in `.env` is complete and its API key is active;",
      "2. If you are behind an HTTP/HTTPS proxy or VPN, ensure `HTTPS_PROXY` points to your active local proxy port;",
      "3. If a shared public RPC returned HTTP 429/403 rate limits, create a free dedicated Mainnet endpoint at https://www.alchemy.com.",
    ]);
  }
  const chainId = BigInt(chainHex);
  if (opts.expectedChainId !== undefined && chainId !== opts.expectedChainId) {
    throw new CliSetupError("Wrong Ethereum Network on RPC Endpoint", [
      `Your RPC reported chainId = ${chainId}, but target chainId = ${opts.expectedChainId} (Ethereum Mainnet).`,
      "Make sure you did not paste a Sepolia testnet or L2 (Base / Arbitrum) RPC URL.",
      "Update `EQC20_RPC_URL` in `.env` to an Ethereum Mainnet endpoint and retry.",
    ]);
  }

  const meta = await resolveLiveTokenMeta({
    rpcCall,
    deployTxHash: opts.deployTx,
    serverUrl: opts.serverUrl,
    tick: opts.tick,
  });

  const requestedAmt = opts.amt?.trim() || meta.lim.toString();
  if (!/^[1-9][0-9]{0,38}$/.test(requestedAmt) || BigInt(requestedAmt) > meta.lim) {
    throw new Error(`Invalid mint amount ${requestedAmt} (must be 1..${meta.lim.toString()})`);
  }

  const pool = new QuantumWorkerPool(opts.threads);
  const txHashes: string[] = [];
  let lastProofCalldataHex: string | null = null;
  const targetRounds = opts.loop ? Number.POSITIVE_INFINITY : Math.max(1, opts.count ?? 1);

  log(`================================================================`);
  log(` EQC-20 V1.2 CLI Miner · $${meta.tick} (chainId=${chainId})`);
  log(` Miner Wallet : ${minerChecksum}${canBroadcast ? " [LIVE AUTO-BROADCAST]" : " [DRY-RUN / NO BROADCAST]"}`);
  log(
    ` CPU Threads  : ${pool.size} worker threads | Curve θ=${meta.ppm}..${computeMaxCurvePpm(meta.ppm)} ppm (${SUBPROOF_COUNT}-part proof) | Drift=${meta.drift} blk`
  );
  log(` Block Cap    : Max 1 mint / block / address (from Block #${SINGLE_MINT_PER_ADDR_PER_BLOCK_HEIGHT.toLocaleString()})`);
  log(` Deploy Anchor: Block #${meta.deployBlockNumber} (${meta.deployTxHash.slice(0, 18)}...)`);
  log(`================================================================`);

  try {
    let completed = 0;
    let lastKnownMinted = 0n;
    const indexerBaseUrl = (opts.serverUrl ?? "").replace(/\/+$/, "");
    while (completed < targetRounds && !opts.signal?.aborted) {
      // Query live minted supply & sold-out status from EQC-20 indexer server so targetPpm follows the live curve
      if (indexerBaseUrl) {
        let supplyLoaded = false;
        let supplyExhausted = false;
        let lastSupplyErr = "unknown indexer error";
        for (let attempt = 0; attempt < 3 && !opts.signal?.aborted; attempt++) {
          try {
            const r = await fetch(`${indexerBaseUrl}/api/tokens/${encodeURIComponent(meta.tick)}`, {
              signal: AbortSignal.timeout(4000),
            });
            if (!r.ok) {
              lastSupplyErr = `HTTP ${r.status}`;
            } else {
              const d = (await r.json()) as {
                token?: { exhausted?: boolean; remaining?: string; minted?: string };
              };
              if (d.token?.minted && /^\d+$/.test(d.token.minted)) {
                lastKnownMinted = BigInt(d.token.minted);
                supplyLoaded = true;
                if (
                  d.token.exhausted ||
                  d.token.remaining === "0" ||
                  lastKnownMinted >= meta.max
                ) {
                  supplyExhausted = true;
                }
                break;
              }
              lastSupplyErr = "missing token.minted in indexer response";
            }
          } catch (err) {
            lastSupplyErr = err instanceof Error ? err.message : String(err);
          }
          if (attempt < 2 && !opts.signal?.aborted) {
            await new Promise((r) => setTimeout(r, Math.min(300 * (attempt + 1), pollConfirmMs)));
          }
        }

        if (opts.signal?.aborted) break;

        if (!supplyLoaded) {
          if (opts.loop) {
            log(
              `[WAIT] Cannot verify live $${meta.tick} supply from indexer (${indexerBaseUrl}: ${lastSupplyErr}) — refusing to mine with stale difficulty; retrying...`
            );
            await new Promise((r) => setTimeout(r, pollConfirmMs));
            continue;
          }
          throw new Error(
            `Failed to query live $${meta.tick} supply from indexer (${indexerBaseUrl}): ${lastSupplyErr}. Refusing to compute PoW difficulty from stale/zero supply.`
          );
        }

        if (supplyExhausted) {
          log(`[STOP] $${meta.tick} supply is 100% minted out! Exiting cleanly.`);
          break;
        }
      }

      const consensusEffectivePpm = computeEffectivePpm(meta.ppm, lastKnownMinted, meta.max);
      const curveCeilingPpm = computeMaxCurvePpm(meta.ppm);
      const remainingSupply = meta.max > lastKnownMinted ? meta.max - lastKnownMinted : 0n;
      const targetMinePpm =
        remainingSupply > meta.lim * 20n
          ? Math.min(curveCeilingPpm, consensusEffectivePpm + 16)
          : consensusEffectivePpm;

      // 1. Fetch live chain tip, confirmed/pending nonces & ETH balance
      const [latestBlk, confirmedNonceHex, pendingNonceHex, ethBalHex] = (await Promise.all([
        rpcCall("eth_getBlockByNumber", ["latest", false]),
        rpcCall("eth_getTransactionCount", [minerChecksum, "latest"]),
        rpcCall("eth_getTransactionCount", [minerChecksum, "pending"]),
        rpcCall("eth_getBalance", [minerChecksum, "latest"]),
      ])) as [{ number?: string; hash?: string } | null, string, string, string];

      if (!latestBlk?.number || !latestBlk?.hash) {
        throw new Error("RPC returned empty latest block");
      }

      const tipNum = BigInt(latestBlk.number);
      const tipHash = latestBlk.hash.toLowerCase();
      const confirmedNonce = BigInt(confirmedNonceHex);
      const txNonce = BigInt(pendingNonceHex);
      const ethBalWei = BigInt(ethBalHex);

      // Avoid putting 2 mints from the same address into the same Ethereum block from activation height onward
      if (
        canBroadcast &&
        chainId === 1n &&
        tipNum + 1n >= SINGLE_MINT_PER_ADDR_PER_BLOCK_HEIGHT &&
        txNonce > confirmedNonce
      ) {
        log(
          `[WAIT] ${txNonce - confirmedNonce} unconfirmed tx in mempool (max 1 mint / block / address) — waiting for L1 block confirmation...`
        );
        await new Promise((r) => setTimeout(r, pollConfirmMs));
        continue;
      }

      // Pre-flight ETH gas check BEFORE spending CPU cycles mining!
      if (canBroadcast && ethBalWei === 0n) {
        throw new CliSetupError("Insufficient ETH for Gas (0 ETH Balance)", [
          `Miner Wallet Address: ${minerChecksum}`,
          "Your mining wallet currently holds 0 ETH on Mainnet and cannot broadcast mined proofs.",
          "1. Transfer a small amount of Ethereum Mainnet ETH to the address above (~25,840 gas per mint; 0.003 - 0.01 ETH covers many mints);",
          "2. Run `npm run balance` to confirm arrival and estimated mint capacity, then run `npm run mine`;",
          "3. To test mining against live blocks without broadcasting or spending ETH, pass `--dry-run`:",
          "     npm run mine -- --dry-run",
        ]);
      }

      // Wait automatically if cooldown window hasn't opened yet!
      if (tipNum < meta.startBlock) {
        const left = meta.startBlock - tipNum;
        log(
          `[COOLDOWN] Current block #${tipNum} < startBlock #${meta.startBlock} (${left} blk remaining) — waiting...`
        );
        await new Promise((r) => setTimeout(r, pollConfirmMs));
        continue;
      }

      log(
        `\n[Round ${completed + 1}] Mining ${requestedAmt} $${meta.tick} | θ=${consensusEffectivePpm.toLocaleString()} ppm | anchor=#${tipNum} (${tipHash.slice(0, 14)}…) | nonce=${txNonce} | bal=${formatEth(ethBalWei)} ETH`
      );

      const mineRes = await mineQuantumProof({
        chainId,
        deployTxHash: meta.deployTxHash,
        deployBlockHash: meta.deployBlockHash,
        minerAddress: minerLower,
        anchorBlockHash: tipHash,
        txNonce,
        tick: meta.tick,
        amt: requestedAmt,
        anchor: tipNum,
        targetPpm: targetMinePpm,
        startNonce: randomBytes(4).readUInt32BE(0),
        maxNonces: 4_500_000,
        pool,
        signal: opts.signal,
        onProgress: (sample) => log(formatRollingTryLine(sample)),
      });

      if (opts.signal?.aborted) break;

      if (!mineRes.found || !mineRes.solutions[0]) {
        log(
          `[MISS] Checked ${mineRes.totalEvaluated.toLocaleString()} nonces (${mineRes.evalPerSec.toLocaleString()}/s) without hit — refreshing latest anchor...`
        );
        continue;
      }

      const win = mineRes.solutions[0];
      lastProofCalldataHex = win.calldataHex;
      log(
        `[HIT! 4/4] qnonce=${win.qnonce} | minPeak=${win.approxPeakPpm} ppm | ${mineRes.totalEvaluated.toLocaleString()} tries in ${mineRes.elapsedSec}s (${mineRes.evalPerSec.toLocaleString()} eval/s)`
      );

      if (!canBroadcast) {
        log(`[DRY-RUN] Calldata (${win.gas.byteLength}B, ~${win.gas.settledGas} gas): ${win.calldataAscii}`);
        log(`[DRY-RUN] Hex: ${win.calldataHex}`);
        completed++;
        break;
      }

      // 2. Pre-broadcast safety check: verify anchor was NOT reorged, drift window is still open, and nonce didn't move!
      const [freshLatest, anchorCheck, freshNonceHex] = (await Promise.all([
        rpcCall("eth_getBlockByNumber", ["latest", false]),
        rpcCall("eth_getBlockByNumber", ["0x" + tipNum.toString(16), false]),
        rpcCall("eth_getTransactionCount", [minerChecksum, "pending"]),
      ])) as [
        { number?: string } | null,
        { hash?: string } | null,
        string,
      ];

      const freshTipNum = freshLatest?.number ? BigInt(freshLatest.number) : tipNum;
      const freshNonce = BigInt(freshNonceHex);

      if (!anchorCheck?.hash || anchorCheck.hash.toLowerCase() !== tipHash) {
        log(`[SKIP] Anchor block #${tipNum} was reorged while mining — re-mining on new canonical tip!`);
        continue;
      }
      if (freshTipNum >= tipNum + BigInt(meta.drift)) {
        log(
          `[SKIP] Drift window closed while mining (chain at #${freshTipNum}, max valid #${tipNum + BigInt(meta.drift)}) — re-mining!`
        );
        continue;
      }
      if (freshNonce !== txNonce) {
        log(`[SKIP] Wallet nonce moved (${txNonce} -> ${freshNonce}) — re-mining with fresh nonce!`);
        continue;
      }

      // 3. Estimate EIP-1559 fees, check ETH balance, sign locally & broadcast!
      const fees = await estimateEip1559Fees(rpcCall, maxGwei, opts.priorityGwei);
      const gasLimit = BigInt(Math.max(30_000, win.gas.settledGas + 4_000));
      const maxCostWei = gasLimit * fees.maxFeePerGas;
      if (ethBalWei < maxCostWei) {
        throw new Error(
          `Insufficient ETH balance: have ${formatEth(ethBalWei)} ETH, need >= ${formatEth(maxCostWei)} ETH for gas ceiling`
        );
      }

      const signed = signEip1559Transaction(
        {
          chainId,
          nonce: txNonce,
          maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
          maxFeePerGas: fees.maxFeePerGas,
          gasLimit,
          to: minerChecksum,
          value: 0n,
          dataHex: win.calldataHex,
        },
        privKey
      );

      const sentHash = (await rpcCall("eth_sendRawTransaction", [
        signed.rawTransactionHex,
      ])) as string;
      const finalHash = sentHash || signed.txHash;
      txHashes.push(finalHash);
      log(
        `[TX SENT] ${finalHash} (baseFee=${formatGwei(fees.baseFeePerGas)} gwei, maxFee=${formatGwei(fees.maxFeePerGas)} gwei) — awaiting L1 confirmation...`
      );

      const receipt = await waitForReceipt(rpcCall, finalHash, pollConfirmMs);
      if (receipt.status !== 1) {
        throw new Error(`Mint transaction ${finalHash} reverted in block #${receipt.blockNumber}`);
      }

      if (receipt.blockNumber <= tipNum || receipt.blockNumber - tipNum > BigInt(meta.drift)) {
        const driftMsg = `Mint transaction ${finalHash} landed in Block #${receipt.blockNumber}, outside anchor #${tipNum} drift window (1..${meta.drift} blocks)`;
        log(`[REJECTED ✗] ${driftMsg} — inscription NOT minted.`);
        if (!opts.loop) {
          throw new Error(driftMsg);
        }
        continue;
      }

      if (indexerBaseUrl) {
        const settleWaitStepMs = Math.min(2000, Math.max(25, pollConfirmMs));
        let verifiedState: "applied" | "rejected" | "unindexed" | "pending" = "pending";
        let settledOutcome = "";
        let settledCreditedAmt = requestedAmt;
        let settledClamped = false;
        let sawTipPastReceipt = false;

        for (let pollIdx = 0; pollIdx < 8 && !opts.signal?.aborted; pollIdx++) {
          try {
            const [addrRes, ovRes] = await Promise.all([
              fetch(`${indexerBaseUrl}/api/address/${encodeURIComponent(minerChecksum)}`, {
                signal: AbortSignal.timeout(4000),
              }),
              fetch(`${indexerBaseUrl}/api/overview`, {
                signal: AbortSignal.timeout(4000),
              }),
            ]);

            if (addrRes.ok) {
              const addrData = (await addrRes.json()) as {
                settlements?: Array<{
                  txHash?: string;
                  applied?: boolean;
                  outcome?: string;
                  creditedAmt?: string;
                  clamped?: boolean;
                }>;
              };
              const match = addrData.settlements?.find(
                (s) => s.txHash?.toLowerCase() === finalHash.toLowerCase()
              );
              if (match) {
                settledOutcome = match.outcome ?? (match.applied ? "APPLIED_MINT" : "REJECTED");
                if (match.applied) {
                  verifiedState = "applied";
                  if (match.creditedAmt) settledCreditedAmt = match.creditedAmt;
                  settledClamped = Boolean(match.clamped);
                } else {
                  verifiedState = "rejected";
                }
                break;
              }
            }

            if (ovRes.ok) {
              const ovData = (await ovRes.json()) as { tip?: { number?: string } | null };
              const idxTip =
                ovData.tip?.number && /^\d+$/.test(ovData.tip.number)
                  ? BigInt(ovData.tip.number)
                  : null;
              if (idxTip !== null && idxTip >= receipt.blockNumber) {
                if (sawTipPastReceipt) {
                  verifiedState = "unindexed";
                  break;
                }
                sawTipPastReceipt = true;
              }
            }
          } catch {
            /* retry indexer settlement check within bounded window */
          }

          if (pollIdx < 7 && !opts.signal?.aborted) {
            await new Promise((r) => setTimeout(r, settleWaitStepMs));
          }
        }

        if (verifiedState === "applied") {
          completed++;
          log(
            `[CONFIRMED ✓] Minted ${settledCreditedAmt} $${meta.tick}${
              settledClamped ? " (CLAMPED final lot)" : ""
            } in Block #${receipt.blockNumber} (gasUsed=${receipt.gasUsed.toString()}, verified by indexer) [${completed}/${
              opts.loop ? "∞" : targetRounds
            }]`
          );
          continue;
        }

        if (verifiedState === "rejected") {
          log(
            `[REJECTED BY INDEXER ✗] Tx ${finalHash} succeeded on EVM in Block #${receipt.blockNumber}, but EQC-20 indexer rejected mint (${settledOutcome}).`
          );
          if (!opts.loop) {
            throw new Error(
              `Mint transaction ${finalHash} rejected by EQC-20 indexer (${settledOutcome})`
            );
          }
          if (settledOutcome === "REJECT_SUPPLY_EXHAUSTED") {
            log(`[STOP] $${meta.tick} supply is exhausted — exiting cleanly.`);
            break;
          }
          continue;
        }

        if (verifiedState === "unindexed") {
          log(
            `[NOT INDEXED ✗] Indexer synced past Block #${receipt.blockNumber} without settling tx ${finalHash} (possible L1 reorg or rejected envelope).`
          );
          if (!opts.loop) {
            throw new Error(
              `Mint transaction ${finalHash} was not settled by EQC-20 indexer at Block #${receipt.blockNumber}`
            );
          }
          continue;
        }

        log(
          `[L1 INCLUDED · AWAITING INDEXER] Tx ${finalHash} included in Block #${receipt.blockNumber} (gasUsed=${receipt.gasUsed.toString()}); indexer has not caught up yet — run \`npm run balance\` to confirm inscription settlement.`
        );
        if (!opts.loop) {
          break;
        }
        continue;
      }

      completed++;
      const nextMinted = lastKnownMinted + BigInt(requestedAmt);
      lastKnownMinted = nextMinted > meta.max ? meta.max : nextMinted;
      log(
        `[L1 CONFIRMED ✓] Included ${requestedAmt} $${meta.tick} mint payload in Block #${receipt.blockNumber} (gasUsed=${receipt.gasUsed.toString()}) [${completed}/${opts.loop ? "∞" : targetRounds}]`
      );
    }

    return {
      mintedRounds: completed || (!canBroadcast && lastProofCalldataHex ? 1 : 0),
      txHashes,
      lastProofCalldataHex,
    };
  } finally {
    await pool.close();
  }
}

function printHelp(): void {
  console.log(`EQC-20 V1.1 Protocol Suite & Mainnet CLI Miner

Usage:
  node --use-env-proxy src/cli.ts <command> [options]

Commands:
  wallet        Generate a fresh dedicated Ethereum mining wallet (address + private key) offline
  balance       Check ETH gas balance, estimated remaining mints & EQC-20 inscription balances
  holders       View paginated EQC-20 token holders leaderboard & supply progress
  deploy        Sign & broadcast an EQC-20 genesis deploy transaction on L1 (reads .env)
  mine          Run multi-core miner (auto-fetches live RPC anchor & broadcasts when .env/RPC is set)
  transfer      Sign & broadcast an EQC-20 token transfer transaction on L1
  calibrate     Run multi-core Monte Carlo empirical hit-rate & Wilson 95% CI calibration
  verify        Verify a candidate Mint calldata against chain context
  selftest      Run Appendix C, Appendix D (J01-J09), Galois bound & Radix-4 self-tests
  vectors       Export canonical JSON test vectors
  demo          Run local end-to-end simulation (Deploy -> Cooldown -> Mine -> Clamp -> Reorg)

Mainnet CLI Examples (.env holds EQC20_RPC_URL, EQC20_DEPLOY_TX, EQC20_PRIVATE_KEY):
  npm run wallet:new
  npm run balance                               # Check .env miner wallet ETH + QNTM balance & history
  npm run balance -- 0x1234...                  # Check any Ethereum address
  npm run holders                               # View top 25 QNTM holders (use -- --page 2 for next page)
  npm run mine                                  # Mine & broadcast 1 lot (1,000 QNTM) using max-1 CPU threads
  npm run mine:loop                             # Continuously mine QNTM (Ctrl+C to stop cleanly)
  npm run transfer -- --to 0x... --amt 500      # Transfer 500 QNTM
`);
}

export interface CliBalanceOptions {
  address?: string;
  privateKey?: string;
  rpcUrl?: string;
  serverUrl?: string;
  dbPath?: string;
  chainId?: bigint;
  tick?: string;
  limit?: number;
  log?: (line: string) => void;
}

export async function runCliBalance(opts: CliBalanceOptions) {
  const log = opts.log ?? ((line: string) => console.log(line));
  const rawAddr = opts.address?.trim() || "";
  const privKey = opts.privateKey?.trim() || "";

  let checksumAddr = "";
  if (rawAddr) {
    checksumAddr = toChecksumAddress(normalizeAddress20(rawAddr));
  } else if (privKey && !isPlaceholderValue(privKey)) {
    checksumAddr = deriveEthAddress(validateCliPrivateKey(privKey));
  } else {
    throw new CliSetupError("Missing Wallet Address for Balance Lookup", [
      "Choose one of the following ways to check balances:",
      "1. Pass any Ethereum address directly:",
      "     npm run balance -- 0x<ethereum_address>",
      "2. Or set `EQC20_PRIVATE_KEY` in `.env` and run:",
      "     npm run balance",
    ]);
  }

  const tick = (opts.tick || "QNTM").toUpperCase();
  const historyLimit = Math.min(50, Math.max(1, Math.trunc(opts.limit ?? 10)));

  // 1. Optional L1 RPC query (ETH balance, confirmed/pending nonces, gas per mint estimate)
  let ethBalanceWei: bigint | null = null;
  let confirmedNonce: bigint | null = null;
  let pendingNonce: bigint | null = null;
  let baseFeeWei: bigint | null = null;
  let affordableMints: bigint | null = null;

  if (opts.rpcUrl) {
    try {
      const rpcCall = createCliRpcCaller(opts.rpcUrl);
      const [balHex, confHex, pendHex, latestBlk] = (await Promise.all([
        rpcCall("eth_getBalance", [checksumAddr, "latest"]),
        rpcCall("eth_getTransactionCount", [checksumAddr, "latest"]),
        rpcCall("eth_getTransactionCount", [checksumAddr, "pending"]),
        rpcCall("eth_getBlockByNumber", ["latest", false]),
      ])) as [string, string, string, { baseFeePerGas?: string } | null];

      ethBalanceWei = BigInt(balHex);
      confirmedNonce = BigInt(confHex);
      pendingNonce = BigInt(pendHex);
      baseFeeWei = latestBlk?.baseFeePerGas ? BigInt(latestBlk.baseFeePerGas) : GWEI;
      const perMintCostWei = 25_840n * (baseFeeWei + 100_000_000n);
      affordableMints = perMintCostWei > 0n ? ethBalanceWei / perMintCostWei : null;
    } catch (err) {
      log(`[WARN] Could not query L1 RPC (${err instanceof Error ? err.message : err})`);
    }
  }

  // 2. EQC-20 Indexer query (HTTP server first, local SQLite fallback if server is offline)
  const serverUrl = (
    opts.serverUrl ??
    process.env.EQC20_SERVER_URL ??
    DEFAULT_PUBLIC_SERVER_URL
  ).replace(/\/+$/, "");
  let indexedTip: string | null = null;
  let balances: Array<{ tick: string; balance: string }> = [];
  let settlements: Array<{
    blockNumber: string;
    txHash: string;
    from?: string;
    to?: string | null;
    op: string | null;
    tick: string | null;
    applied: boolean;
    requestedAmt?: string;
    creditedAmt?: string;
  }> = [];
  let source = "";

  try {
    const [addrRes, ovRes] = await Promise.all([
      fetch(`${serverUrl}/api/address/${encodeURIComponent(checksumAddr)}`, {
        signal: AbortSignal.timeout(5000),
      }),
      fetch(`${serverUrl}/api/overview`, { signal: AbortSignal.timeout(5000) }),
    ]);
    if (addrRes.ok) {
      const d = (await addrRes.json()) as {
        balances?: Array<{ tick: string; balance: string }>;
        settlements?: typeof settlements;
      };
      balances = d.balances ?? [];
      settlements = d.settlements ?? [];
      if (ovRes.ok) {
        const ov = (await ovRes.json()) as { tip?: { number: string } | null };
        indexedTip = ov.tip?.number ?? null;
      }
      source = serverUrl;
    }
  } catch {
    /* try local SQLite fallback */
  }

  if (!source) {
    const fallbackDb = opts.dbPath ?? join(process.cwd(), "data", "eqc20-mainnet.sqlite");
    if (existsSync(fallbackDb)) {
      const store = new SqliteStateStore({
        dbPath: fallbackDb,
        chainId: opts.chainId ?? BigInt(process.env.EQC20_CHAIN_ID ?? "1"),
      });
      try {
        indexedTip = store.getTip()?.number.toString() ?? null;
        balances = store.getAddressBalances(checksumAddr).map((b) => ({
          tick: b.tick,
          balance: b.balance.toString(),
        }));
        settlements = store
          .getRecentSettlements({ address: checksumAddr, limit: historyLimit })
          .map((s) => ({
            blockNumber: s.blockNumber.toString(),
            txHash: s.txHash,
            from: s.from,
            to: s.to,
            op: s.op,
            tick: s.tick,
            applied: s.applied,
            requestedAmt: s.requestedAmt,
            creditedAmt: s.creditedAmt,
          }));
        source = `sqlite:${fallbackDb}`;
      } finally {
        store.close();
      }
    }
  }

  const targetBal = balances.find((b) => b.tick === tick)?.balance ?? "0";

  log(`================================================================`);
  log(` EQC-20 Wallet & Inscription Balance`);
  log(` Address       : ${checksumAddr}`);
  if (ethBalanceWei !== null) {
    log(` L1 ETH Balance: ${formatEth(ethBalanceWei)} ETH`);
    log(
      ` Account Nonce : ${confirmedNonce?.toString()} confirmed${
        pendingNonce !== confirmedNonce ? ` (${pendingNonce?.toString()} pending!)` : ""
      }`
    );
    if (baseFeeWei !== null && affordableMints !== null) {
      log(
        ` Gas Capacity  : ~${affordableMints.toLocaleString()} mints affordable (@ ~${formatGwei(
          baseFeeWei + 100_000_000n
        )} gwei)`
      );
    }
  }
  log(`----------------------------------------------------------------`);
  if (!source) {
    log(` [Indexer Offline] Start web server (\`npm run web\`) or pass --server <url> to query $${tick} balances.`);
  } else {
    log(` Indexer Source: ${source}${indexedTip ? ` (Tip Block #${Number(indexedTip).toLocaleString()})` : ""}`);
    log(` $${tick.padEnd(12)}: ${BigInt(targetBal).toLocaleString()} ${tick}`);
    for (const other of balances) {
      if (other.tick !== tick) {
        log(` $${other.tick.padEnd(12)}: ${BigInt(other.balance).toLocaleString()} ${other.tick}`);
      }
    }

    const appliedHistory = settlements
      .filter((s) => s.applied && (s.op === "mint" || s.op === "transfer"))
      .slice(0, historyLimit);

    if (appliedHistory.length > 0) {
      log(`\n Recent Inscription Activity (${appliedHistory.length}):`);
      const lowerMe = checksumAddr.toLowerCase();
      for (const s of appliedHistory) {
        const isMint = s.op === "mint";
        const isIn = isMint || s.to?.toLowerCase() === lowerMe;
        const tag = isMint ? "+ MINT" : isIn ? "+ IN  " : "- OUT ";
        const amt = BigInt((isMint ? s.creditedAmt ?? s.requestedAmt : s.requestedAmt) ?? "0").toLocaleString();
        log(`   #${s.blockNumber.padStart(9)}  ${tag}  ${amt.padStart(10)} ${s.tick ?? tick}  (${s.txHash.slice(0, 14)}…)`);
      }
    }
  }
  log(`================================================================`);

  return {
    address: checksumAddr,
    ethBalanceWei,
    confirmedNonce,
    pendingNonce,
    affordableMints,
    balances,
    settlements,
  };
}

export interface CliHoldersOptions {
  tick?: string;
  page?: number;
  limit?: number;
  serverUrl?: string;
  dbPath?: string;
  chainId?: bigint;
  highlightAddress?: string;
  log?: (line: string) => void;
}

export async function runCliHolders(opts: CliHoldersOptions) {
  const log = opts.log ?? ((line: string) => console.log(line));
  const tick = (opts.tick || "QNTM").toUpperCase();
  const limit = Math.min(100, Math.max(1, Math.trunc(opts.limit ?? 25)));
  const page = Math.max(1, Math.trunc(opts.page ?? 1));
  const offset = (page - 1) * limit;

  const serverUrl = (
    opts.serverUrl ??
    process.env.EQC20_SERVER_URL ??
    DEFAULT_PUBLIC_SERVER_URL
  ).replace(/\/+$/, "");

  let tokenSummary: {
    tick: string;
    minted: string;
    max: string;
    progressPct: number;
  } | null = null;
  let totalHolders = 0;
  let holders: Array<{ rank: number; address: string; balance: string; sharePct: number }> = [];
  let loaded = false;

  try {
    const r = await fetch(
      `${serverUrl}/api/tokens/${encodeURIComponent(tick)}?offset=${offset}&limit=${limit}`,
      { signal: AbortSignal.timeout(5000) }
    );
    if (r.status === 404) {
      log(`$${tick} is not deployed on-chain yet (awaiting deploy).`);
      return { tick, totalHolders: 0, offset, limit, holders: [] };
    }
    if (r.ok) {
      const d = (await r.json()) as {
        token: { tick: string; minted: string; max: string; progressPct: number; holderCount: number };
        totalHolders?: number;
        holders: Array<{ rank: number; address: string; balance: string; sharePct: number }>;
      };
      tokenSummary = d.token;
      totalHolders = d.totalHolders ?? d.token.holderCount ?? d.holders.length;
      holders = d.holders;
      loaded = true;
    }
  } catch {
    /* try local SQLite fallback */
  }

  if (!loaded) {
    const fallbackDb = opts.dbPath ?? join(process.cwd(), "data", "eqc20-mainnet.sqlite");
    if (!existsSync(fallbackDb)) {
      throw new Error(
        `Cannot reach indexer at ${serverUrl} and no local DB at ${fallbackDb}. Start server (\`npm run web\`) or pass --server <url>.`
      );
    }
    const store = new SqliteStateStore({
      dbPath: fallbackDb,
      chainId: opts.chainId ?? BigInt(process.env.EQC20_CHAIN_ID ?? "1"),
    });
    try {
      const tok = store.getToken(tick);
      if (!tok) {
        log(`$${tick} is not deployed in ${fallbackDb} yet.`);
        return { tick, totalHolders: 0, offset, limit, holders: [] };
      }
      const pg = store.getTokenHoldersPage(tick, offset, limit);
      tokenSummary = {
        tick: tok.tick,
        minted: tok.minted.toString(),
        max: tok.max.toString(),
        progressPct: tok.max > 0n ? Number(((tok.minted * 10_000n) / tok.max)) / 100 : 100,
      };
      totalHolders = pg.total;
      holders = pg.holders.map((h, i) => ({
        rank: pg.offset + i + 1,
        address: h.address,
        balance: h.balance.toString(),
        sharePct: tok.minted > 0n ? Number(((h.balance * 10_000n) / tok.minted)) / 100 : 0,
      }));
    } finally {
      store.close();
    }
  }

  const myLower = opts.highlightAddress?.toLowerCase() ?? "";
  const totalPages = Math.max(1, Math.ceil(totalHolders / limit));

  log(`========================================================================`);
  log(
    ` $${tick} Holders Leaderboard · Minted ${BigInt(tokenSummary!.minted).toLocaleString()} / ${BigInt(
      tokenSummary!.max
    ).toLocaleString()} (${tokenSummary!.progressPct.toFixed(2)}%)`
  );
  log(` Total Holders: ${totalHolders.toLocaleString()} · Page ${page} of ${totalPages}`);
  log(`------------------------------------------------------------------------`);
  log(`  RANK    ADDRESS                                       BALANCE    SHARE`);
  log(`------------------------------------------------------------------------`);

  if (holders.length === 0) {
    log(`  (no holders on page ${page})`);
  } else {
    for (const h of holders) {
      const checksum = toChecksumAddress(h.address);
      const isMe = myLower && h.address.toLowerCase() === myLower;
      const rankStr = `#${h.rank}`.padEnd(6);
      const balStr = BigInt(h.balance).toLocaleString().padStart(12);
      const pctStr = `${h.sharePct.toFixed(2)}%`.padStart(8);
      log(`  ${rankStr}  ${checksum}  ${balStr} ${pctStr}${isMe ? "  <-- YOU" : ""}`);
    }
  }

  if (page < totalPages) {
    log(`------------------------------------------------------------------------`);
    log(` Next page: npm run holders -- --page ${page + 1}`);
  }
  log(`========================================================================`);

  return { tick, totalHolders, offset, limit, holders };
}

async function runDemo(): Promise<void> {
  console.log("=== EQC-20 V1.1 End-to-End Lifecycle & Reorg Simulation ===\n");
  const pool = new QuantumWorkerPool();
  const indexer = new Eqc20Indexer({ chainId: 1, pool });

  try {
    const deployer = "0x1111111111111111111111111111111111111111";
    const minerA = "0x2222222222222222222222222222222222222222";
    const minerB = "0x3333333333333333333333333333333333333333";
    const recipientC = "0x4444444444444444444444444444444444444444";

    const deployPayload = encodeDeployCalldata({
      tick: "QNTM",
      max: "2500",
      lim: "1000",
      ppm: 750,
      drift: 16,
      delay: 5,
    });
    const deployTxHash = makeHash32("tx:deploy:100");
    const block100Hash = makeHash32("block:100");

    const block100: ChainBlock = {
      number: 100,
      hash: block100Hash,
      parentHash: makeHash32("block:99"),
      timestamp: 1_700_000_000,
      transactions: [
        {
          hash: deployTxHash,
          transactionIndex: 0,
          type: 2,
          from: deployer,
          to: deployer,
          value: 0n,
          nonce: 0n,
          input: deployPayload.hex,
          receiptStatus: 1,
        },
      ],
    };
    await indexer.ingestConfirmedBlock(block100);
    const tokenInfo = indexer.getToken("QNTM")!;
    console.log(
      `[1] Deployed QNTM at Block #100 | EIP-7623 Gas=${deployPayload.gas.settledGas} | startBlock=#${tokenInfo.startBlock}`
    );

    let prevHash = block100Hash;
    let block105Hash = "";
    for (let h = 101; h <= 105; h++) {
      const bHash = makeHash32(`block:${h}`);
      await indexer.ingestConfirmedBlock({
        number: h,
        hash: bHash,
        parentHash: prevHash,
        timestamp: 1_700_000_000 + (h - 100) * 12,
        transactions: [],
      });
      prevHash = bHash;
      if (h === 105) block105Hash = bHash;
    }
    console.log(`[2] Cooldown complete at Block #105 (${block105Hash.slice(0, 18)}...)`);

    const mineA0 = await mineQuantumProof({
      chainId: 1,
      deployTxHash,
      deployBlockHash: block100Hash,
      minerAddress: minerA,
      anchorBlockHash: block105Hash,
      txNonce: 0,
      tick: "QNTM",
      amt: "1000",
      anchor: 105,
      targetPpm: 750,
      pool,
    });
    const mineA1 = await mineQuantumProof({
      chainId: 1,
      deployTxHash,
      deployBlockHash: block100Hash,
      minerAddress: minerA,
      anchorBlockHash: block105Hash,
      txNonce: 1,
      tick: "QNTM",
      amt: "1000",
      anchor: 105,
      targetPpm: 750,
      pool,
    });
    const mineB0 = await mineQuantumProof({
      chainId: 1,
      deployTxHash,
      deployBlockHash: block100Hash,
      minerAddress: minerB,
      anchorBlockHash: block105Hash,
      txNonce: 0,
      tick: "QNTM",
      amt: "1000",
      anchor: 105,
      targetPpm: 750,
      pool,
    });

    const solA0 = mineA0.solutions[0]!;
    const solA1 = mineA1.solutions[0]!;
    const solB0 = mineB0.solutions[0]!;
    console.log(
      `[3] Mined 3 valid proofs across ${pool.size} CPU threads:\n` +
        `    - MinerA (nonce=0): qnonce=${solA0.qnonce} (~${solA0.approxPeakPpm} ppm, ${mineA0.evalPerSec} eval/s)\n` +
        `    - MinerA (nonce=1): qnonce=${solA1.qnonce} (~${solA1.approxPeakPpm} ppm, ${mineA1.evalPerSec} eval/s)\n` +
        `    - MinerB (nonce=0): qnonce=${solB0.qnonce} (~${solB0.approxPeakPpm} ppm, ${mineB0.evalPerSec} eval/s)`
    );

    const block106AHash = makeHash32("block:106:forkA");
    const res106A = await indexer.ingestConfirmedBlock({
      number: 106,
      hash: block106AHash,
      parentHash: block105Hash,
      timestamp: 1_700_000_072,
      transactions: [
        {
          hash: makeHash32("tx:106A:reverted7702"),
          transactionIndex: 0,
          type: 4,
          from: minerA,
          to: minerA,
          value: 0n,
          nonce: 99n,
          input: solA0.calldataHex,
          receiptStatus: 0,
        },
        {
          hash: makeHash32("tx:106A:mintA0"),
          transactionIndex: 1,
          type: 2,
          from: minerA,
          to: minerA,
          value: 0n,
          nonce: 0n,
          input: solA0.calldataHex,
          receiptStatus: 1,
        },
        {
          hash: makeHash32("tx:106A:mintA1"),
          transactionIndex: 2,
          type: 2,
          from: minerA,
          to: minerA,
          value: 0n,
          nonce: 1n,
          input: solA1.calldataHex,
          receiptStatus: 1,
        },
        {
          hash: makeHash32("tx:106A:mintB0"),
          transactionIndex: 3,
          type: 2,
          from: minerB,
          to: minerB,
          value: 0n,
          nonce: 0n,
          input: solB0.calldataHex,
          receiptStatus: 1,
        },
      ],
    });
    console.log(
      `[4] Indexed Block #106 (Fork A): stage1Rejected=${res106A.metrics.stage1Rejected}, appliedMints=${res106A.metrics.appliedMints} | ` +
        `minted=${indexer.getToken("QNTM")!.minted}/2500 (MinerA=${indexer.getBalance("QNTM", minerA)}, MinerB=${indexer.getBalance("QNTM", minerB)} [CLAMPED])`
    );

    const transferPayload = encodeTransferCalldata({ tick: "QNTM", amt: "600" });
    const block107AHash = makeHash32("block:107:forkA");
    await indexer.ingestConfirmedBlock({
      number: 107,
      hash: block107AHash,
      parentHash: block106AHash,
      timestamp: 1_700_000_084,
      transactions: [
        {
          hash: makeHash32("tx:107A:transfer"),
          transactionIndex: 0,
          type: 2,
          from: minerA,
          to: recipientC,
          value: 0n,
          nonce: 2n,
          input: transferPayload.hex,
          receiptStatus: 1,
        },
      ],
    });
    console.log(
      `[5] Indexed Block #107 (Fork A) Transfer (Gas=${transferPayload.gas.settledGas}): ` +
        `MinerA=${indexer.getBalance("QNTM", minerA)}, MinerB=${indexer.getBalance("QNTM", minerB)}, RecipientC=${indexer.getBalance("QNTM", recipientC)}`
    );

    const block106BHash = makeHash32("block:106:forkB");
    const block107BHash = makeHash32("block:107:forkB");
    const reorgResults = await indexer.syncBlocks([
      {
        number: 106,
        hash: block106BHash,
        parentHash: block105Hash,
        timestamp: 1_700_000_073,
        transactions: [
          {
            hash: makeHash32("tx:106B:mintB0"),
            transactionIndex: 0,
            type: 2,
            from: minerB,
            to: minerB,
            value: 0n,
            nonce: 0n,
            input: solB0.calldataHex,
            receiptStatus: 1,
          },
          {
            hash: makeHash32("tx:106B:mintA0"),
            transactionIndex: 1,
            type: 2,
            from: minerA,
            to: minerA,
            value: 0n,
            nonce: 0n,
            input: solA0.calldataHex,
            receiptStatus: 1,
          },
        ],
      },
      {
        number: 107,
        hash: block107BHash,
        parentHash: block106BHash,
        timestamp: 1_700_000_085,
        transactions: [],
      },
    ]);

    indexer.store.verifyCacheConsistency();
    console.log(
      `[6] Executed Reorg to Fork B (rolled back ${reorgResults[0]!.reorgRolledBackBlocks.length} blocks via UndoLog): ` +
        `minted=${indexer.getToken("QNTM")!.minted}/2500 | MinerA=${indexer.getBalance("QNTM", minerA)}, MinerB=${indexer.getBalance("QNTM", minerB)}, RecipientC=${indexer.getBalance("QNTM", recipientC)}`
    );
    console.log("\nSQLite <-> RAM Cache Consistency Check: PASSED.");
  } finally {
    await indexer.close();
    await pool.close();
  }
}

async function main(): Promise<void> {
  const [cmd, ...rest] = process.argv.slice(2);

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    printHelp();
    return;
  }

  if (cmd === "wallet") {
    const privBytes = randomBytes(32);
    const privHex = "0x" + privBytes.toString("hex");
    const addr = deriveEthAddress(privHex);
    console.log(`Generated fresh offline Ethereum mining wallet:`);
    console.log(`  Address    : ${addr}`);
    console.log(`  Private Key: ${privHex}`);
    console.log(`\nAdd to .env to mine via CLI (fund with a small amount of ETH for L1 gas):`);
    console.log(`  EQC20_PRIVATE_KEY=${privHex}`);
    return;
  }

  if (cmd === "balance" || cmd === "balances") {
    const { values, positionals } = parseArgs({
      args: rest,
      allowPositionals: true,
      options: {
        address: { type: "string" },
        tick: { type: "string", default: "QNTM" },
        limit: { type: "string", default: "10" },
        "rpc-url": { type: "string", default: process.env.EQC20_RPC_URL ?? "" },
        "private-key": { type: "string", default: process.env.EQC20_PRIVATE_KEY ?? "" },
        server: {
          type: "string",
          default: process.env.EQC20_SERVER_URL ?? DEFAULT_PUBLIC_SERVER_URL,
        },
        db: { type: "string" },
      },
    });
    await runCliBalance({
      address: values.address ?? positionals[0],
      privateKey: values["private-key"] || undefined,
      rpcUrl: values["rpc-url"] || undefined,
      serverUrl: values.server,
      dbPath: values.db,
      tick: values.tick,
      limit: Number(values.limit),
    });
    return;
  }

  if (cmd === "holders") {
    const { values } = parseArgs({
      args: rest,
      options: {
        tick: { type: "string", default: "QNTM" },
        page: { type: "string", default: "1" },
        limit: { type: "string", default: "25" },
        address: { type: "string" },
        "private-key": { type: "string", default: process.env.EQC20_PRIVATE_KEY ?? "" },
        server: {
          type: "string",
          default: process.env.EQC20_SERVER_URL ?? DEFAULT_PUBLIC_SERVER_URL,
        },
        db: { type: "string" },
      },
    });
    const validPriv =
      values["private-key"] && !isPlaceholderValue(values["private-key"])
        ? validateCliPrivateKey(values["private-key"])
        : "";
    const highlightAddress = values.address
      ? normalizeAddress20(values.address)
      : validPriv
        ? deriveEthAddress(validPriv)
        : undefined;
    await runCliHolders({
      tick: values.tick,
      page: Number(values.page),
      limit: Number(values.limit),
      serverUrl: values.server,
      dbPath: values.db,
      highlightAddress,
    });
    return;
  }

  if (cmd === "deploy") {
    const { values } = parseArgs({
      args: rest,
      options: {
        tick: { type: "string", default: "QNTM" },
        max: { type: "string", default: "21000000" },
        lim: { type: "string", default: "1000" },
        ppm: { type: "string", default: String(DEFAULT_GENESIS_PPM) },
        drift: { type: "string", default: "32" },
        delay: { type: "string", default: "5" },
        "rpc-url": { type: "string", default: process.env.EQC20_RPC_URL ?? "" },
        "private-key": { type: "string", default: process.env.EQC20_PRIVATE_KEY ?? "" },
        "max-gwei": { type: "string", default: process.env.EQC20_MAX_GWEI ?? "50" },
        "priority-gwei": { type: "string" },
        "dry-run": { type: "boolean", default: false },
      },
    });

    const enc = encodeDeployCalldata({
      tick: values.tick.toUpperCase(),
      max: values.max,
      lim: values.lim,
      ppm: Number(values.ppm),
      drift: Number(values.drift),
      delay: Number(values.delay),
    });

    console.log(`Canonical Deploy Payload (${enc.gas.byteLength}B, ~${enc.gas.settledGas} gas):`);
    console.log(`  ASCII: ${enc.ascii}`);
    console.log(`  Hex  : ${enc.hex}`);

    if (values["dry-run"]) {
      console.log(`\n[--dry-run] Skipping broadcast.`);
      return;
    }

    const validRpc = validateCliRpcUrl(values["rpc-url"]);
    const validKey = validateCliPrivateKey(values["private-key"]);
    const rpcCall = createCliRpcCaller(validRpc);
    const sender = deriveEthAddress(validKey);
    const [chainHex, nonceHex, balHex, fees] = (await Promise.all([
      rpcCall("eth_chainId", []),
      rpcCall("eth_getTransactionCount", [sender, "pending"]),
      rpcCall("eth_getBalance", [sender, "latest"]),
      estimateEip1559Fees(rpcCall, values["max-gwei"], values["priority-gwei"]),
    ])) as [string, string, string, Awaited<ReturnType<typeof estimateEip1559Fees>>];

    const gasLimit = BigInt(Math.max(32_000, enc.gas.settledGas + 5_000));
    if (BigInt(balHex) < gasLimit * fees.maxFeePerGas) {
      throw new Error(`Insufficient ETH on ${sender}: balance=${formatEth(BigInt(balHex))} ETH`);
    }

    const signed = signEip1559Transaction(
      {
        chainId: BigInt(chainHex),
        nonce: BigInt(nonceHex),
        maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
        maxFeePerGas: fees.maxFeePerGas,
        gasLimit,
        to: sender, // EQC-20 deploy MUST be sent to self (to == from)!
        value: 0n,
        dataHex: enc.hex,
      },
      validKey
    );

    const txHash = ((await rpcCall("eth_sendRawTransaction", [signed.rawTransactionHex])) as string) || signed.txHash;
    console.log(`\nBroadcast Deploy Tx: ${txHash} (from ${sender}) — waiting for L1 block...`);
    const rc = await waitForReceipt(rpcCall, txHash);
    if (rc.status !== 1) {
      throw new Error(`Deploy tx ${txHash} reverted in block #${rc.blockNumber}`);
    }
    console.log(`\n[DEPLOYED ✓] $${values.tick.toUpperCase()} confirmed in Block #${rc.blockNumber}!`);
    console.log(`Add this line to your .env:\n  EQC20_DEPLOY_TX=${txHash}`);
    return;
  }

  if (cmd === "transfer") {
    const { values } = parseArgs({
      args: rest,
      options: {
        tick: { type: "string", default: "QNTM" },
        to: { type: "string" },
        amt: { type: "string" },
        "rpc-url": { type: "string", default: process.env.EQC20_RPC_URL ?? "" },
        "private-key": { type: "string", default: process.env.EQC20_PRIVATE_KEY ?? "" },
        "max-gwei": { type: "string", default: process.env.EQC20_MAX_GWEI ?? "50" },
        "priority-gwei": { type: "string" },
        "dry-run": { type: "boolean", default: false },
      },
    });
    if (!values.to || !values.amt) {
      throw new CliSetupError("Missing Transfer Arguments (--to and --amt Required)", [
        "Specify a recipient Ethereum address (`--to`) and a positive integer amount (`--amt`), for example:",
        "  npm run transfer -- --to 0x<recipient_address> --amt 1000",
      ]);
    }
    const recipient = toChecksumAddress(normalizeAddress20(values.to));
    if (recipient === "0x0000000000000000000000000000000000000000") {
      throw new Error("Cannot transfer to zero address");
    }
    const enc = encodeTransferCalldata({ tick: values.tick.toUpperCase(), amt: values.amt });
    console.log(`Transfer ${values.amt} $${values.tick.toUpperCase()} -> ${recipient}: ${enc.ascii}`);
    if (values["dry-run"]) return;

    const validRpc = validateCliRpcUrl(values["rpc-url"]);
    const validKey = validateCliPrivateKey(values["private-key"]);
    const rpcCall = createCliRpcCaller(validRpc);
    const sender = deriveEthAddress(validKey);
    const [chainHex, nonceHex, balHex, fees] = (await Promise.all([
      rpcCall("eth_chainId", []),
      rpcCall("eth_getTransactionCount", [sender, "pending"]),
      rpcCall("eth_getBalance", [sender, "latest"]),
      estimateEip1559Fees(rpcCall, values["max-gwei"], values["priority-gwei"]),
    ])) as [string, string, string, Awaited<ReturnType<typeof estimateEip1559Fees>>];

    const gasLimit = BigInt(Math.max(30_000, enc.gas.settledGas + 4_000));
    if (BigInt(balHex) < gasLimit * fees.maxFeePerGas) {
      throw new Error(`Insufficient ETH on ${sender}: balance=${formatEth(BigInt(balHex))} ETH`);
    }

    const signed = signEip1559Transaction(
      {
        chainId: BigInt(chainHex),
        nonce: BigInt(nonceHex),
        maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
        maxFeePerGas: fees.maxFeePerGas,
        gasLimit,
        to: recipient,
        value: 0n,
        dataHex: enc.hex,
      },
      validKey
    );
    const txHash = ((await rpcCall("eth_sendRawTransaction", [signed.rawTransactionHex])) as string) || signed.txHash;
    console.log(`Broadcast Transfer Tx: ${txHash} — waiting for L1 confirmation...`);
    const rc = await waitForReceipt(rpcCall, txHash);
    if (rc.status !== 1) {
      throw new Error(`Transfer tx ${txHash} reverted in block #${rc.blockNumber}`);
    }
    console.log(`[L1 INCLUDED ✓] Included in Block #${rc.blockNumber} (verify inscription balance via \`npm run balance\`)`);
    return;
  }

  if (cmd === "selftest") {
    const out = buildCanonicalVectors();
    console.log(
      `EQC-20 V1.2 Production Self-Tests PASSED (Appendix C, Appendix D J01-J11, Curve Bounds, Galois Bounds, ${out.cases.length} Canonical Vectors).`
    );
    return;
  }

  if (cmd === "vectors") {
    console.log(JSON.stringify(buildCanonicalVectors(), null, 2));
    return;
  }

  if (cmd === "calibrate") {
    const { values } = parseArgs({
      args: rest,
      options: {
        samples: { type: "string", default: "5000" },
        ppm: { type: "string", default: String(DEFAULT_GENESIS_PPM) },
        threads: { type: "string" },
      },
    });
    const report = await calibrateDifficulty({
      samples: Number(values.samples),
      targetPpm: Number(values.ppm),
      threads: values.threads ? Number(values.threads) : undefined,
    });
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (cmd === "mine") {
    const { values } = parseArgs({
      args: rest,
      options: {
        tick: { type: "string" },
        amt: { type: "string" },
        anchor: { type: "string" },
        ppm: { type: "string", default: String(DEFAULT_GENESIS_PPM) },
        "chain-id": { type: "string", default: process.env.EQC20_CHAIN_ID ?? "1" },
        "rpc-url": { type: "string" },
        "private-key": { type: "string" },
        "deploy-tx": { type: "string" },
        "deploy-block": { type: "string" },
        miner: { type: "string" },
        "anchor-block": { type: "string" },
        "tx-nonce": { type: "string", default: "0" },
        server: { type: "string", default: process.env.EQC20_SERVER_URL },
        threads: { type: "string" },
        "max-nonces": { type: "string" },
        count: { type: "string", default: "1" },
        loop: { type: "boolean", default: false },
        live: { type: "boolean", default: false },
        offline: { type: "boolean", default: false },
        "dry-run": { type: "boolean", default: false },
        "max-gwei": { type: "string", default: process.env.EQC20_MAX_GWEI ?? "50" },
        "priority-gwei": { type: "string" },
      },
    });

    const explicitCliTick = values.tick?.trim() ? values.tick.trim().toUpperCase() : undefined;
    const resolvedRpc = values["rpc-url"] ?? process.env.EQC20_RPC_URL ?? "";
    const resolvedPrivKey = values["private-key"] ?? process.env.EQC20_PRIVATE_KEY ?? "";
    const resolvedDeployTx =
      values["deploy-tx"] ??
      (!explicitCliTick || explicitCliTick === "QNTM"
        ? process.env.EQC20_DEPLOY_TX && !isPlaceholderValue(process.env.EQC20_DEPLOY_TX)
          ? process.env.EQC20_DEPLOY_TX
          : ""
        : "");
    const resolvedServer = values.server || process.env.EQC20_SERVER_URL || DEFAULT_PUBLIC_SERVER_URL;
    const isOfflineBenchmark = Boolean(
      values.offline || (values["anchor-block"] && values["deploy-block"])
    );

    if (!isOfflineBenchmark) {
      const ac = new AbortController();
      const onSigInt = () => {
        console.log("\n[SIGINT] Stopping CLI miner cleanly after current step...");
        ac.abort();
      };
      process.once("SIGINT", onSigInt);
      try {
        await runLiveRpcMiner({
          rpcUrl: resolvedRpc,
          privateKey: resolvedPrivKey || undefined,
          minerAddress: values.miner,
          deployTx: resolvedDeployTx || undefined,
          serverUrl: resolvedServer,
          expectedChainId: BigInt(values["chain-id"]),
          tick: explicitCliTick,
          amt: values.amt,
          threads: values.threads ? Number(values.threads) : undefined,
          count: Number(values.count),
          loop: values.loop,
          dryRun: values["dry-run"],
          maxGwei: values["max-gwei"],
          priorityGwei: values["priority-gwei"],
          signal: ac.signal,
        });
      } finally {
        process.removeListener("SIGINT", onSigInt);
      }
      return;
    }

    // Offline / benchmark mode when manual block hashes are provided or no live RPC/key is configured
    const result = await mineQuantumProof({
      tick: explicitCliTick ?? "QNTM",
      amt: values.amt ?? "1000",
      anchor: values.anchor ?? "21350400",
      targetPpm: Number(values.ppm),
      chainId: BigInt(values["chain-id"]),
      deployTxHash:
        values["deploy-tx"] ?? "0x1111111111111111111111111111111111111111111111111111111111111111",
      deployBlockHash:
        values["deploy-block"] ?? "0x2222222222222222222222222222222222222222222222222222222222222222",
      minerAddress: values.miner ?? "0x3333333333333333333333333333333333333333",
      anchorBlockHash:
        values["anchor-block"] ?? "0x4444444444444444444444444444444444444444444444444444444444444444",
      txNonce: BigInt(values["tx-nonce"]),
      threads: values.threads ? Number(values.threads) : undefined,
      maxNonces: values["max-nonces"] ? Number(values["max-nonces"]) : undefined,
      onProgress: (sample) => process.stderr.write(formatRollingTryLine(sample) + "\n"),
    });
    console.log(JSON.stringify(result, null, 2));
    if (!result.found) process.exitCode = 1;
    return;
  }

  if (cmd === "verify") {
    const { values } = parseArgs({
      args: rest,
      options: {
        data: { type: "string" },
        ppm: { type: "string", default: String(DEFAULT_GENESIS_PPM) },
        minted: { type: "string", default: "0" },
        max: { type: "string", default: "21000000" },
        "chain-id": { type: "string", default: "1" },
        "deploy-tx": { type: "string" },
        "deploy-block": { type: "string" },
        miner: { type: "string" },
        "anchor-block": { type: "string" },
        "tx-nonce": { type: "string", default: "0" },
      },
    });
    if (
      !values.data ||
      !values["deploy-tx"] ||
      !values["deploy-block"] ||
      !values.miner ||
      !values["anchor-block"]
    ) {
      throw new Error(
        "verify requires --data, --deploy-tx, --deploy-block, --miner, and --anchor-block"
      );
    }

    const inputBytes = values.data.startsWith("data:,")
      ? Buffer.from(values.data, "utf8")
      : values.data;
    const parsed = parseCanonicalCalldata(inputBytes);
    if (!parsed.ok || parsed.op !== "mint") {
      console.log(JSON.stringify({ valid: false, reason: "PARSE_FAILED", parsed }, null, 2));
      process.exitCode = 1;
      return;
    }
    const subNonces = parseCompositeQnonce(parsed.qnonce);
    if (!subNonces) {
      console.log(JSON.stringify({ valid: false, reason: "INVALID_COMPOSITE_QNONCE", parsed }, null, 2));
      process.exitCode = 1;
      return;
    }
    const effectivePpm = computeEffectivePpm(
      Number(values.ppm),
      BigInt(values.minted),
      BigInt(values.max)
    );
    const seeds = subNonces.map((u32) =>
      deriveSeed({
        chainId: BigInt(values["chain-id"]),
        deployTxHash: values["deploy-tx"]!,
        deployBlockHash: values["deploy-block"]!,
        minerAddress: values.miner!,
        anchorBlockHash: values["anchor-block"]!,
        txNonce: BigInt(values["tx-nonce"]),
        qnonce: formatUint32Qnonce(u32),
      })
    );
    const subEvaluations = seeds.map((seed, idx) => {
      const ev = evaluateQuantumScore(seed, effectivePpm);
      return {
        subIndex: idx,
        subQnonce: formatUint32Qnonce(subNonces[idx]!),
        seedHex: seed.toString("hex"),
        passed: ev.passed,
        approxPeakPpm: Number(
          approximatePeakPpm(BigInt(ev.bestX), BigInt(ev.bestY)).toFixed(3)
        ),
        bestDetector: ev.bestDetector,
      };
    });
    const compositeRes = evaluateCompositeQuantumProof(seeds, effectivePpm);
    console.log(
      JSON.stringify(
        {
          valid: compositeRes.passed,
          effectivePpm,
          parsed,
          approxPeakPpm: Number(
            approximatePeakPpm(compositeRes.bestX, compositeRes.bestY).toFixed(3)
          ),
          subEvaluations,
        },
        null,
        2
      )
    );
    if (!compositeRes.passed) process.exitCode = 1;
    return;
  }

  if (cmd === "demo") {
    await runDemo();
    return;
  }

  console.error(`Unknown command: ${cmd}\n`);
  printHelp();
  process.exitCode = 1;
}

const isCliMain =
  process.argv[1] !== undefined &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, "/"));

if (isCliMain) {
  main().catch((err) => {
    if (err instanceof CliSetupError) {
      console.error(err.message);
    } else {
      console.error("Error:", err instanceof Error ? err.message : err);
    }
    process.exitCode = 1;
  });
}
