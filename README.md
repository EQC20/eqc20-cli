# EQC-20 V1.2 Protocol & `$QNTM` CLI Miner

Official **EQC-20 V1.2** Proof-of-Interference protocol implementation and multi-core **`$QNTM` CLI Miner** for Ethereum Mainnet (pure Node.js / TypeScript, **zero third-party runtime dependencies**).

- **Web Console & Live Explorer**: [https://eqc20.com](https://eqc20.com)
- **Formal Protocol Specification**: [docs/SPEC-V1.1.md](./docs/SPEC-V1.1.md)

---

## `$QNTM` Genesis Parameters

| Parameter | Value | Description |
| :--- | :--- | :--- |
| **Ticker** | `QNTM` | Genesis EQC-20 V1.2 inscription on Ethereum Mainnet (`chainId = 1`) |
| **Max Supply** | `21,000,000` | Hard-capped total supply (`CLAMP_REMAINING` enforced on final mint) |
| **Per-Mint Limit (`lim`)** | `1,000` | `21,000` full lots in total |
| **Quantum Threshold (`θ`)** | `39,000 -> 56,940 ppm` | Smooth convex supply-curve difficulty (`f(s) = (s + s^2) / 2`, ~4x PoW span from genesis to tail) |
| **Composite Proof** | `4 sub-proofs` | 32-hex strictly ascending `uint32` 4-tuple (`n0 < n1 < n2 < n3`), Erlang-4 low-variance mint pacing |
| **Per-Block Address Limit** | `1 mint / block / address` | Enforced from Mainnet Block `#26,579,170` onward (prevents single-wallet nonce-pipelining bursts) |
| **Anchor Drift (`drift`)** | `32 blocks` | Proof validity window (`1 ≤ inclusionBlock - anchor ≤ 32`, ~6.4 min) |
| **Mint Gas Cost** | `25,840 gas` | Fixed EIP-7623 self-addressed calldata cost (121 ASCII bytes, zero contract storage) |
| **Marketplace Contract** | `0xC735FDbd0B0452318F3f2AD30CEcB02CAFB5CBD1` | On-chain atomic `list` / `unlist` / `buy` settlement guard (Mainnet Block `#26,579,308`) |
| **Hardware Profile** | **CPU-Friendly** | 256 KB per-thread quantum state (`16,384 × 4 × Int32`) fits inside per-core CPU L2 cache |

---

## 1. Prerequisites

Install **Node.js `v22.21+` or `v24+` (Node 24 LTS recommended)**:
- Download: [https://nodejs.org](https://nodejs.org)
- Verify version:
  ```bash
  node -v
  ```
> The CLI miner, offline wallet generator, EIP-1559 transaction signer, and query tools use **zero external npm runtime dependencies** — you can run every CLI command immediately after `git clone` without even running `npm install`.

---

## 2. Quick Start (3-Minute CLI Miner Setup)

### Step 1: Clone the Repository & Create `.env`

```bash
git clone https://github.com/EQC20/eqc20-cli.git
cd eqc20-cli
```

Copy `.env.example` to `.env`:
- **Windows (PowerShell)**:
  ```powershell
  copy .env.example .env
  ```
- **macOS / Linux**:
  ```bash
  cp .env.example .env
  ```

### Step 2: Generate a Dedicated Hot Mining Wallet

> **Security Best Practice**: Always mine with a fresh dedicated hot wallet. **NEVER** paste your primary cold-vault private key into `.env`.

```bash
npm run wallet:new
```
1. Copy the generated `Private Key (0x...)` into `.env` under `EQC20_PRIVATE_KEY=`.
2. Send a small amount of **Ethereum Mainnet ETH** to the generated `Address (0x...)` to cover L1 minting gas (`25,840 gas` per mint — at `1 gwei`, each mint costs `~0.000026 ETH`, so `0.003 - 0.01 ETH` covers hundreds of mints).

### Step 3: Configure Your Ethereum Mainnet RPC Endpoint

Open `.env` and set `EQC20_RPC_URL=` to any **Ethereum Mainnet HTTP(S) JSON-RPC** endpoint (use `https://`, not `wss://`):

- **Option A (Recommended — free dedicated endpoint, reliable & no shared throttling)**:
  - [Alchemy](https://www.alchemy.com) / [Infura](https://www.infura.io) / [QuickNode](https://www.quicknode.com) (create an **Ethereum -> Mainnet** app and copy the HTTPS URL)
- **Option B (Free public Mainnet RPCs — may throttle during peak network traffic)**:
  - `https://ethereum-rpc.publicnode.com`
  - `https://eth.llamarpc.com`

Example `.env`:
```env
EQC20_RPC_URL=https://ethereum-rpc.publicnode.com
EQC20_PRIVATE_KEY=0x<your_64_hex_dedicated_mining_private_key>
EQC20_MAX_GWEI=30
EQC20_SERVER_URL=https://eqc20.com
```

### Step 4: Check Balance & Start Multi-Core Mining

```bash
# 1. Check mining wallet ETH balance, estimated affordable mints & $QNTM holdings
npm run balance

# 2. Mine and auto-broadcast 1 lot (1,000 QNTM)
npm run mine

# 3. Continuously mine & auto-broadcast in a loop (press Ctrl + C to stop cleanly)
npm run mine:loop
```

While running, the CLI streams rolling multi-core sub-nonce attempts, sub-proof locks (`0/4` -> `4/4`), and measured interference peaks in real time, then automatically performs pre-broadcast reorg/drift/nonce checks, signs an EIP-1559 transaction locally, broadcasts it, and waits for L1 confirmation:
```text
[Round 1] Mining 1000 $QNTM | θ=39,000 ppm | anchor=#26578500 (0x92a4f109c3b1…) | nonce=0 | bal=0.008 ETH
  [TRY #   68,160 | 1/4] sub=0x7f3a1ec2 | peak= 14290.1 / 39,000 ppm | best= 44685.2 ppm | 9,640/s
  [TRY #  214,720 | 3/4] sub=0x7f3a23c2 | peak=  5931.4 / 39,000 ppm | best= 54244.2 ppm | 9,690/s
[HIT! 4/4] qnonce=00001862000049760000dcc700010c9d | minPeak=39438.971 ppm | 285,232 tries in 29.4s (9,701 eval/s)
[TX SENT] 0x... — awaiting L1 confirmation...
[CONFIRMED ✓] Minted 1000 $QNTM in Block #26578503 (gasUsed=25840)
```

---

## 3. CLI Command Reference

| Command | Description |
| :--- | :--- |
| `npm run wallet:new` | Generate a fresh Ethereum mining wallet offline (`address` + `private key`) |
| `npm run balance` | Check `.env` wallet ETH balance, gas capacity, `$QNTM` balance, and recent activity |
| `npm run balance -- 0xAddress` | Check any Ethereum address balance and inscription history |
| `npm run holders` | View `$QNTM` minting progress and top 25 holders leaderboard |
| `npm run holders -- --page 2` | View page 2 of the paginated holders leaderboard |
| `npm run mine` | Multi-core mine and broadcast **1 lot** (`1,000 QNTM`) |
| `npm run mine:loop` | Continuously mine and broadcast until stopped (`Ctrl+C`) or supply is 100% minted out |
| `npm run mine -- --threads 6` | Cap CPU usage to `6` worker threads |
| `npm run mine:loop -- --max-gwei 15` | Set maximum gas price safety ceiling to `15 gwei` |
| `npm run mine -- --dry-run` | Mine 1 valid proof against live Mainnet anchor blocks **without** broadcasting or spending ETH |
| `npm run mine -- --offline` | Run a local offline multi-core CPU benchmark (no RPC or wallet required) |
| `npm run transfer -- --to 0xRecipient --amt 1000` | Sign and broadcast an on-chain EQC-20 transfer of `1,000 QNTM` |
| `npm run selftest` | Run canonical protocol self-tests (Appendix C, Appendix D `J01-J11`, Curve & Galois bounds) |

---

## 4. Troubleshooting

1. **`Missing Ethereum Mainnet RPC Endpoint` or `Missing Hot Mining Wallet Private Key`?**
   - Ensure you copied `.env.example` to `.env` in the root folder (on Windows, make sure Notepad did not save it as `.env.txt`).
2. **Running behind an HTTP/HTTPS proxy or VPN?**
   - All `npm run` scripts automatically pass Node's native `--use-env-proxy` flag. Export your local proxy before running if needed:
     - PowerShell: `$env:HTTPS_PROXY="http://127.0.0.1:7890"`
     - macOS / Linux: `export HTTPS_PROXY="http://127.0.0.1:7890"`
3. **Public RPC returning `HTTP 429` or timeouts?**
   - Free public endpoints share global rate limits. Create a free personal Mainnet key on [Alchemy](https://www.alchemy.com) or [Infura](https://www.infura.io) and set `EQC20_RPC_URL` in `.env`.
4. **Prefer browser mining with MetaMask / Rabby / OKX Wallet?**
   - Visit [https://eqc20.com](https://eqc20.com) to mine directly in your browser via multi-threaded Web Workers.
