# EQC-20 V1.2 Formal Protocol Specification & Audit Closure Matrix

---

## 1. V1.0 Red-Team Audit Closure Matrix

| Audit ID | Severity | V1.0 Finding | V1.1 Protocol Resolution | Section & Verification |
| --- | --- | --- | --- | --- |
| **EQC-01** | **P1** | 16 single-qubit $H$ gates permitted $2^{16}$ backward path traversal bypassing the 256 KB state vector | Upgraded to **3-stage full-register butterfly layers $H^{\otimes 14}$ (42 internal $H$ gates) + 32-detector joint peak threshold**, expanding backward paths to $2^{42}$ and making last-layer inner-product shortcuts ~22x slower than full FWHT | Section 2.3 + `--calibrate` benchmark |
| **EQC-02** | **P1** | Adjacent $T$ powers could collapse into Clifford gates and distort Porter-Thomas statistics | Restricted all phase exponents to odd powers $\{\omega^1, \omega^3, \omega^5, \omega^7\}$ (42 pure non-Clifford gates) separated by collision-free `CNOT` matchings and full $H^{\otimes 14}$ layers; added Monte Carlo Wilson 95% CI calibrator | Section 2.3 + `calibrate` CLI |
| **EQC-03** | **P1** | Pre-mining on block `b-1` or offline pre-signed deploy transactions allowed pre-launch grinding | Enforced mandatory launch cooldown $\text{anchor} \ge B_{\text{deploy}} + \text{delay}$ ($\text{delay} \ge 5$) and bound binary `Seed` to both `deployTxHash` and post-inclusion `deployBlockHash` | Sections 2.2 & 2.5 |
| **EQC-04** | **P0** | String concatenation ambiguity, modulo bias, duplicate JSON keys, and Unicode escapes caused parser divergence | Adopted **148-byte fixed binary `Seed`**, rejection-sampled Fisher-Yates CNOT shuffling, and whitespace-free, backslash-free (`0x5C` forbidden) fixed-key-order canonical ASCII JSON (`J01`-`J09`) | Sections 2.1 & 2.2 + `J01`-`J09` self-tests |
| **EQC-05** | **P0** | Reverted EIP-7702 transactions, duplicate ticker deploys, supply exhaustion clamping, transfers, and L1 reorgs lacked formal rules | Required top-level transactions with `receipt.status == 1`; formalized deterministic `deploy` / `mint` / `transfer` state machine, `CLAMP_REMAINING` final-lot rule, and reverse `UndoLog` reorg rollback | Section 2.5 |
| **EQC-06** | **P1** | Canonical Mint JSON settles under EIP-7623 calldata floor rather than legacy 16-gas/byte formula | Updated gas accounting table to exact EIP-7623 calldata floor formula $21000 + 40B$ (**25,840 gas** for standard 121-byte 4-part Mint) | Section 2.1.3 |
| **EQC-07** | **P1** | Invalid payloads could trigger expensive quantum evaluations without cheap pre-filtering | Prohibited mempool quantum simulation; specified a 5-stage short-circuit indexer pipeline with hardcoded `qubits = 14, stages = 3` protocol constants | Section 2.5.4 |
| **EQC-08** | **P2** | Imprecise terminology ("quantum coherence" / "100% MEV immunity") | Renamed metric to **Target Basis Peak Probability** and scoped security guarantee precisely to **sender-bound proof non-copyability (`tx.from` binding)** | Section 2.6 |

---

## 2. EQC-20 V1.2 Formal Specification

### 2.1 On-Chain Calldata Envelope & Strict Canonical ASCII JSON

1. **Byte-Level Envelope Constraints:**
   - Only top-level Ethereum transaction calldata `tx.input` is evaluated; total byte length $B$ MUST satisfy $7 \le B \le 192$.
   - Bytes `0..6` MUST equal `0x646174613a2c` (ASCII `data:,`).
   - Every byte $b$ in `body = tx.input[6..B]` MUST lie in the printable non-whitespace ASCII range `[0x21, 0x7E]` and **MUST NOT equal backslash `0x5C` (`\`)**.
   - **Consequence:** Any whitespace, trailing `NUL` (`J05`), non-ASCII/overlong UTF-8 (`J06`), or `\uXXXX` escape sequence (`J03`, `J04`) is deterministically rejected at the lexical stage, guaranteeing a unique byte representation for every valid EQC-20 payload.

2. **Fixed Key-Order Canonical Schemas (no unknown fields, duplicate keys, leading zeros, or scientific notation):**
   - **Deploy:**
     ```text
     data:,{"p":"eqc-20","op":"deploy","tick":"<TICK>","max":"<MAX>","lim":"<LIM>","ppm":<PPM>,"drift":<DRIFT>,"delay":<DELAY>}
     ```
     - `TICK`: `[A-Z0-9]{4,8}` (uppercase ASCII letters and digits only).
     - `MAX`, `LIM`: `[1-9][0-9]{0,38}` satisfying $1 \le \text{LIM} \le \text{MAX} \le 2^{128}-1$.
     - `PPM`: unquoted integer `[1-9][0-9]{0,5}` satisfying $1 \le \text{PPM} \le 999999$.
     - `DRIFT`: unquoted integer satisfying $1 \le \text{DRIFT} \le 64$.
     - `DELAY`: unquoted integer satisfying $5 \le \text{DELAY} \le 64$ (minimum 5-block launch cooldown).
     - `qubits = 14` and `stages = 3` are protocol-level constants and cannot be overridden.

   - **Mint:**
     ```text
     data:,{"p":"eqc-20","op":"mint","tick":"<TICK>","amt":"<AMT>","anchor":<ANCHOR>,"qnonce":"<QNONCE>"}
     ```
     - `AMT`: `[1-9][0-9]{0,38}` satisfying $1 \le \text{AMT} \le 2^{128}-1$ (and $\text{AMT} \le \text{token.lim}$ at Stage 3).
     - `ANCHOR`: unquoted integer `0|[1-9][0-9]{0,19}` satisfying $0 \le \text{ANCHOR} \le 2^{64}-1$.
     - `QNONCE`: 32 lowercase hex characters `[0-9a-f]{32}` encoding 4 strictly ascending `uint32` big-endian sub-nonces $0 \le n_0 < n_1 < n_2 < n_3 \le 2^{32}-1$ (`J08`, `J10`, `J11`).

   - **Transfer:**
     ```text
     data:,{"p":"eqc-20","op":"transfer","tick":"<TICK>","amt":"<AMT>"}
     ```

   - **Marketplace (`list` / `unlist` / `buy` — `tx.to == 0xC735FDbd0B0452318F3f2AD30CEcB02CAFB5CBD1` from Block `#26,579,308`):**
     ```text
     data:,{"p":"eqc-20","op":"list","id":"<ORDER_ID>","tick":"<TICK>","amt":"<AMT>","price":"<PRICE_WEI>"}
     data:,{"p":"eqc-20","op":"unlist","id":"<ORDER_ID>"}
     data:,{"p":"eqc-20","op":"buy","id":"<ORDER_ID>"}
     ```
     - `ORDER_ID`: 32 lowercase hex characters `[0-9a-f]{32}` (`bytes16` unique order identifier).
     - `PRICE_WEI`: `[1-9][0-9]{0,26}` satisfying $100 \le \text{PRICE\_WEI} \le 2^{88}-1$.
     - `list` and `unlist` require `tx.value == 0`; `buy` requires `tx.value == PRICE_WEI` and atomically settles ETH on-chain via `Eqc20Market` (reverting on simultaneous double-buy or cancelled orders so losing buyers retain 100% of their ETH).
     - **Off-Chain Inscription Backing & Buyer Integration Rule:** Because `Eqc20Market` is an immutable L1 ETH settlement guard and cannot inspect off-chain EQC-20 inscription balances inside the EVM, an order becomes a valid EQC-20 listing **iff** its top-level `list` transaction (`tx.to == Eqc20Market`, `tx.value == 0`, `receipt.status == 1`) also passes Stage 5 balance locking (`sellerUnlockedBalance >= amt`) in the canonical EQC-20 indexer. Unbacked L1 `OrderListed` calls are deterministically rejected with `REJECT_INSUFFICIENT_BALANCE`; buyers, wallets, and third-party frontends MUST query validated `OPEN` orders from an EQC-20 indexer rather than unverified L1 `OrderListed` events.
     - **Smart-Account / Internal Fill & Cancel Parity:** While `list` strictly requires top-level EOA calldata (`tx.to == Eqc20Market`) carrying canonical `tick` and `amt`, `buy` and `unlist` closures are settled from both top-level `Eqc20Market` calldata (`receipt.status == 1`) and verified `OrderFilled(bytes16,address,address,uint256,uint256)` / `OrderCancelled(bytes16,address)` receipt logs emitted by `Eqc20Market` in non-reverted transactions (supporting EIP-7702 and ERC-4337 smart-account purchases/cancellations).

3. **EIP-7623 Mainnet Gas Accounting (Type-2 EOA Transaction, Empty AccessList):**
   All payload bytes are non-zero ASCII (4 tokens/byte), settling at the EIP-7623 floor $\text{Gas} = 21000 + 10 \times 4B = 21000 + 40B$:

   | Operation | Typical Bytes ($B$) | Standard Execution Gas ($21000+16B$) | EIP-7623 Settled Gas ($21000+40B$) | Notes |
   | --- | --- | --- | --- | --- |
   | **Deploy** | 112 Bytes | 22,792 Gas | **25,480 Gas** | One-time genesis deployment |
   | **Mint** | 121 Bytes | 22,936 Gas | **25,840 Gas** | 4-part composite proof ($\pm 40\text{ Gas}$ per digit difference) |
   | **Transfer** | 63 Bytes | 22,008 Gas | **23,520 Gas** | ~40%-50% of typical ERC-20 `transfer()` gas |

---

### 2.2 Fixed 148-Byte Binary `Seed` & Unbiased Stream Expansion

The 32-byte `Seed` is computed via a single `SHA-256` digest over a fixed **148-byte binary preimage**:

| Byte Offset | Length | Field | Binary Encoding | Security Role |
| --- | --- | --- | --- | --- |
| `0..12` | 12 B | `domainTag` | ASCII `eqc-20:v1.2\x00` | Protocol and version domain separation |
| `12..20` | 8 B | `chainId` | `uint64` big-endian | Cross-chain replay protection |
| `20..52` | 32 B | `deployTxHash` | Raw 32-byte hash of the winning `deploy` tx | Commits to all frozen token parameters |
| `52..84` | 32 B | `deployBlockHash` | Raw 32-byte block hash containing `deployTxHash` | **Prevents pre-deployment offline grinding (EQC-03)** |
| `84..104` | 20 B | `minerAddress` | Raw 20-byte `tx.from` address | Binds proof to solver; prevents mempool calldata copying |
| `104..136` | 32 B | `anchorBlockHash` | Canonical 32-byte block hash at height `anchor` | Enforces bounded live L1 time window |
| `136..144` | 8 B | `txNonce` | `tx.nonce` encoded as `uint64` big-endian | Distinct puzzle per sequential tx in the same anchor window |
| `144..148` | 4 B | `subQnonce` | 4 raw bytes of sub-nonce $n_k$ (`uint32` BE, $k \in \{0..3\}$) | Evaluated across all 4 strictly ascending sub-nonces (bytes `0..144` pre-hashed once) |

**Deterministic Byte Stream `ByteStream(Seed)`:**
Maintains counter $\text{ctr} \in \{0, 1, 2, \dots\}$ (`uint32` big-endian). Whenever the current 32-byte block is exhausted, computes $\text{Block}_{\text{ctr}} = \text{SHA256}(\text{Seed} \parallel \text{u32\_be}(\text{ctr}))$, increments $\text{ctr}$, and yields bytes `0..31` sequentially via `nextByte()`.

---

### 2.3 Three-Stage Full-Register Butterfly Interference Circuit & 32-Detector Scoring

With $N = 14$ qubits ($D = 2^{14} = 16,384$ basis states, qubit $q \in [0, 13]$ mapped to bit mask `1 << q`) over the cyclotomic integer ring $\mathbb{Z}[\omega]$ ($\omega = e^{i\pi/4}$, $\omega^4 = -1$):

1. **Uniform Superposition Initialization (14 $H$ gates):**
   Initialize four `Int32` arrays of length $16,384$ to $a_j = 1,\ b_j = 0,\ c_j = 0,\ d_j = 0$ ($\forall j \in [0, 16383]$), representing $\sqrt{2}^{14} H^{\otimes 14}\lvert 0^{14}\rangle$.
2. **Three Entanglement & Interference Stages (`stage = 0, 1, 2`):**
   - **Step A (14 odd non-Clifford phase gates):** For $q = 0 \to 13$, draw `u = nextByte() & 0x03`, set odd exponent $e = 2u + 1 \in \{1, 3, 5, 7\}$, and multiply basis amplitudes where `(idx & (1 << q)) != 0` by $\omega^e$.
   - **Step B (7 disjoint full-register `CNOT` pairs):** Initialize `perm = [0..13]`, run rejection-sampled Fisher-Yates for $i = 13 \to 1$, and apply `applyCNOT(perm[2m], perm[2m + 1])` for $m = 0 \to 6$.
   - **Step C (Full Walsh-Hadamard layer $H^{\otimes 14}$):** For $q = 0 \to 13$, apply $(z_{i_0}, z_{i_1}) \mapsto (z_{i_0} + z_{i_1}, z_{i_0} - z_{i_1})$.
3. **32-Detector Sampling, 4-Part Composite Proof & Smooth Supply-Curve Threshold:**
   Repeatedly draw `hi = nextByte()`, `lo = nextByte()`, compute $\text{idx} = ((\text{hi} \ll 8) \mid \text{lo}) \mathbin{\&} \text{0x3FFF}$, and collect $M = 32$ distinct basis indices.
   Given pre-block minted supply $m = \min(\text{minted}, \text{max})$ and genesis base threshold $\theta_0 = \text{ppm}$, the effective block consensus threshold $\theta_{\text{eff}}$ follows the exact integer convex supply curve:
   $$\Delta_{\max} = \left\lfloor \frac{4600 \cdot \theta_0}{10000} \right\rfloor, \qquad \theta_{\text{eff}}(m) = \min\!\left(999999,\ \theta_0 + \left\lfloor \frac{\Delta_{\max} \cdot (m \cdot \text{max} + m^2)}{2 \cdot \text{max}^2} \right\rfloor\right)$$
   A Mint transaction passes Stage 4 iff **all four** strictly ascending sub-nonces $n_0 < n_1 < n_2 < n_3$ independently yield at least one sampled detector satisfying $P(\text{idx}) \ge \theta_{\text{eff}} / 10^6$ (Erlang-4 composite work).

---

### 2.4 Galois Conjugate Norm Bound & Exact `i256` Comparator

$$X_j = a_j^2 + b_j^2 + c_j^2 + d_j^2 \le 2^{56}, \qquad \max(|a_j|, |b_j|, |c_j|, |d_j|) \le 2^{28} = 268,435,456 < 2^{31}-1$$

With $Y_j = a_j(b_j - d_j) + c_j(b_j + d_j)$, define:
$$L = 10^6 \cdot Y_j, \qquad R = \text{ppm} \cdot 2^{56} - 10^6 \cdot X_j$$

Evaluate $L\sqrt{2} \ge R$ using exact arbitrary-precision integers across five exhaustive sign branches:
- If $L = 0$: true iff $R \le 0$;
- If $L > 0$ and $R \le 0$: true;
- If $L > 0$ and $R > 0$: true iff $2L^2 \ge R^2$;
- If $L < 0$ and $R \ge 0$: false;
- If $L < 0$ and $R < 0$: true iff $2L^2 \le R^2$.

---

### 2.5 On-Chain Admission, State Machine, Reorg Rollback & DoS Capacity Model

1. **Transaction Admission (Stage 1 & Stage 2):**
   - Top-level confirmed block transactions only (internal contract calls ignored).
   - Transaction types `0x0`..`0x4` (including EIP-7702) supported; MUST have `receipt.status == 1`, `tx.value == 0`, and `tx.to != null`.
   - `deploy` and `mint`: MUST satisfy `tx.to == tx.from`.
   - `transfer`: MUST satisfy `tx.to != 0x0000000000000000000000000000000000000000`.
2. **Deterministic Serial Execution (Stage 5):**
   - Ordered strictly by `(block.number, tx.transactionIndex)` ascending.
   - `Deploy`: First valid deployment registers `tick` (`startBlock = block.number + delay`); subsequent duplicates are rejected.
   - `Mint`: Requires `tick` exists, `minted < max`, `amt <= lim`, `anchor >= startBlock`, and `1 <= block.number - anchor <= drift`. From Mainnet Block `#26,579,170` onward (`SINGLE_MINT_PER_ADDR_PER_BLOCK_HEIGHT`), at most **one** `mint` per `(tick, tx.from)` may settle per block (subsequent mints from the same sender in the same block are rejected with `REJECT_ONE_MINT_PER_BLOCK`). Valid proofs settle via `CLAMP_REMAINING`: $\text{credited} = \min(\text{amt},\ \text{max} - \text{minted})$.
   - `Transfer`: Atomic full-amount debit/credit if sender balance $\ge \text{amt}$; otherwise rejected.
3. **L1 Reorg Rollback:**
   - Every committed block persists parent hash linkage and reverse `UndoLog` entries; upon `parentHash` divergence, state rolls back in exact reverse execution order to the common ancestor before replaying the new canonical branch.
4. **5-Stage Short-Circuit Pipeline:**
   - Stage 1 (Receipt & Envelope) -> Stage 2 (Strict ASCII JSON) -> Stage 3 (Token & Drift Window) -> Stage 4 (Parallel Worker Quantum Verification) -> Stage 5 (Serial Commit & `UndoLog`).

---

### 2.6 Terminology & Security Scope

- **Target Basis Peak Probability**: Measures constructive multi-path interference amplitude concentration on sampled computational basis states.
- **Sender-Bound Proof Non-Copyability**: Binding `tx.from` inside the 148-byte `Seed` prevents mempool observers from copying another miner's `calldata` and broadcasting it from their own address; standard L1 block-builder ordering rules continue to apply.
