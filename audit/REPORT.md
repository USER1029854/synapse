# Security Audit — Synapse Bridge (Ethereum) + LayerZero Adapter

**Target (as handed):** `SynapseBridge` proxy `0x2796317b0fF8538F253012862c06787Adfb8cEb6` (Ethereum mainnet), implementation upgraded to `0x5b0000258c622551a1c7c45b9f860ef90200005b`.
**Scope of concern:** ways an *unprivileged* attacker can take value or seize control not entitled to them.
**Date:** 2026‑08‑20.

---

## 0. Verdict

**No exploitable unprivileged vulnerability was found in the Ethereum‑side deployment.** The upgraded bridge implementation is behaviorally the standard Synapse Bridge v8 (deployed bytecode matches the verified source and is correctly gated), and the "authority move" that the task flagged — granting `NODEGROUP_ROLE` to a newly deployed **LayerZero OApp adapter** — is a *legitimate, Gnosis‑Safe‑authorized* architecture change whose money‑moving path (`adapter._lzReceive → bridge.mint/withdraw`) is protected by (a) the LayerZero endpoint gate, (b) a per‑source‑chain peer check, and (c) a strong 2‑of‑2 DVN receive configuration using the real LayerZero Labs and Nethermind DVNs.

The audit's substantive result is therefore a **trust‑model analysis**: the authority move materially *expands* the bridge's trust surface from "off‑chain Synapse node group" to "LayerZero (LZ Labs + Nethermind) + the correctness of 17 source‑chain adapter deployments." The bridge's live holdings (≈ 2.25M nUSD, 375 WETH, 120k USDC, ~1000 gOHM, 20k USDT, plus large alt balances — see §3) are now reachable through that path. Residual risks and the one component I could **not** verify from this environment (the Cronos peer) are enumerated in §7–§9. None of them is a demonstrated on‑chain Ethereum bug; each is a trust dependency that would require an off‑chain/cross‑chain compromise to realize.

---

## 1. Resolved system (trust graph)

### 1.1 Downstream (what the target leans on)

| Role | Address | What it is | How resolved |
|---|---|---|---|
| Bridge proxy (MONEY) | `0x2796317b0fF8538F253012862c06787Adfb8cEb6` | `TransparentUpgradeableProxy` (verified, solc 0.7.6) | EIP‑1967 slots read on‑chain |
| Bridge implementation (LOGIC) | `0x5b0000258c622551a1c7c45b9f860ef90200005b` | `SynapseBridge` v8 (verified, solc 0.6.12) | EIP‑1967 impl slot; source + deployed bytecode (Etherscan+Blockscout, identical keccak `bb56b826…`) |
| ProxyAdmin | `0x7b3c1f09088bdc9f136178e170ac668c8ed095f2` | `ProxyAdmin` (verified, 0.7.6) | EIP‑1967 admin slot |
| ProxyAdmin owner (UPGRADE AUTH) | `0x647489df0673e17db3163c47d5233ebb6f5cac70` | **OZ `TimelockController`** (11,515‑byte contract; "TimelockController:" revert strings + schedule/execute) | `owner()` + bytecode inspection |
| WETH | `0xC02aaa39b223FE8D0A0e5C4F27eAD9083C756Cc2` | canonical WETH9 | `WETH_ADDRESS()` (storage slot 204) |
| LayerZero EndpointV2 | `0x1a44076050125825900e736c501f859c50fe728c` | canonical LZ EndpointV2 | adapter `endpoint()` + constructor arg |
| Receive library | `0xc02ab410f0734efa3f14628780e6e695156024c2` | canonical **ReceiveUln302** | `endpoint.getReceiveLibrary()` (explicit, isDefault=0) for all 17 peer EIDs |
| Required DVNs | `0x589dedbd…` (**LayerZero Labs**), `0xa59ba433…` (**Nethermind**) | real, independent DVNs | cross‑checked against LayerZero metadata |

### 1.2 The authority‑bearing separate contract (what holds power over the target)

| Role | Address | What it is |
|---|---|---|
| `NODEGROUP_ROLE` holder #1 | `0x230a1ac45690b9ae1176389434610b9526d2f21b` | legacy Synapse node‑group **EOA** (0 code) — original off‑chain authorizer |
| `NODEGROUP_ROLE` holder #2 | `0x5ba000bb06230e0582e111f08e1f2f2f200005ba` | **`SynapseBridgeAdapter`** — a LayerZero OApp (verified, solc 0.8.24). *This is the "separate contract that holds authority over the money."* |
| Bridge `DEFAULT_ADMIN_ROLE` + `GOVERNANCE_ROLE`; adapter `owner` + LZ `delegate` | `0x67f60b0891ebd842ebe55e4ccca1098d7aac1a55` | **Gnosis Safe** (proxy → singleton `0xd9db270c…` = Safe v1.3.0) |
| Bridge `GOVERNANCE_ROLE` #2 | `0xa31c04bfd3545e6d00a80573a0b009f7557d958d` | EOA (fee/gas ops), granted by the Safe in 2024 |
| Deployer of impl + adapter | `0x0fea3e5840334fc758a3decf14546bfdfbef5cd3` | EOA; deployed both vanity contracts, then **transferred ownership to the Safe** (no residual on‑chain power — `owner()`/`delegate` now = Safe) |

### 1.3 Recovered behavior (unverified / bytecode work)

Both money‑path contracts are **verified**, but per the audit obligation I confirmed *deployed bytecode == behavior*, not just "Etherscan says verified":

- **Impl `0x5b0000…005b`:** disassembled `withdraw`/`mint`; the auth helper computes `SHA3(role, slot 0x33)` and reads the on‑chain AccessControl `_roles` mapping (a genuine `hasRole`, no external‑call delegation). Storage slots observed in bytecode (`_roles`@0x33, ReentrancyGuard `_status`@0x65) match the source's inheritance layout. Behavior confirmed by simulation (§4). *(Note: several revert strings are stored as nibble‑shifted `PUSH` immediates — e.g. `PUSH26 0x0436…7576` + `SHL 0x34` → "Caller is not a node group" — a compiler encoding quirk, not a modification.)*
- **Adapter `0x5ba000bb…005ba`:** extracted the true dispatcher entry points (21 selectors) — they match the `SynapseBridgeAdapter` + OApp ABI exactly, with **no hidden function** that touches the bridge. The `withdraw`/`mint`/`burnFrom` selectors appear only as *outbound* call encodings. Scanned for hardcoded backdoor addresses: none (only the `uint160` mask).

Evidence artifacts: `audit/evidence/`.

---

## 2. What the system does with value (invariants)

**Lock/mint bridge.** Value leaves the Ethereum bridge only via `withdraw` / `mint` / `mintAndSwap` / `withdrawAndRemove`, each gated by `NODEGROUP_ROLE`, `require(amount > fee)`, and `require(!kappaMap[kappa])` (replay). Two authorizers now hold that role: the legacy node‑group EOA, and the LayerZero adapter.

The adapter's `_lzReceive` decodes a 96‑byte `abi.encode(to, srcToken, amount)` message and calls `bridge.mint(to, localToken, amount, 0, guid)` (MintBurn tokens) or `bridge.withdraw(to, localToken, amount, 0, guid)` (WithdrawDeposit tokens), with **fee = 0 and `kappa = guid`** ("1:1 bridging").

**Invariants that must hold for honest users not to be robbed:**
1. **I1 — Authorization:** `withdraw`/`mint` execute only for a caller holding `NODEGROUP_ROLE`. *(Held — §4.)*
2. **I2 — Message authenticity:** `_lzReceive` runs only for a message delivered by the LZ endpoint whose `(srcEid, sender)` equals a configured peer. *(Held — §4/§5.)*
3. **I3 — Message unforgeability:** a delivered message required attestation by the configured DVNs. *(Held under LZ trust — 2‑of‑2 LZ Labs + Nethermind, §5.)*
4. **I4 — Conservation:** `amount` released on Ethereum == `amount` locked/burned on the source chain, in the *same asset at the same decimals*. *(Held for the mappings I could reach: 0 decimal mismatches across 9 chains, §6; depends on source‑chain adapters for the rest, §8.)*
5. **I5 — Replay safety:** each `guid` credits at most once. *(Held — bridge `kappaMap` + LZ nonce/executor dedupe; guid vs legacy‑kappa domains disjoint.)*
6. **I6 — No re‑seizing of authority:** `initialize()` cannot be re‑called; no self‑grant path. *(Held — §4.)*

---

## 3. Live state recorded

**Authority (live, read on‑chain):**
- `DEFAULT_ADMIN_ROLE` (count 1): Safe `0x67f60b08…`
- `NODEGROUP_ROLE` (count 2): `0x230a1ac4…` (EOA), `0x5ba000bb…` (adapter)
- `GOVERNANCE_ROLE` (count 2): Safe `0x67f60b08…`, EOA `0xa31c04bf…`
- `paused = false`, `isLegacySendDisabled = false`, `WETH_ADDRESS = 0xC02a…Cc2`, `bridgeVersion = 8`

**Bridge balances (value at risk):** nUSD 2,253,157 · WETH 375.21 · USDC 120,364 · USDT 20,285 · DAI 9,797 · FRAX 14,079 · gOHM 999.6 · WBTC 0.149 · SYN 3,974 · ETH 5.61 · plus large alt balances (PEPE 4.9B, DOG 164M, NEWO 19.9M, HIGH 3.3M, SPEC 4.1M, UNIDX 1.9M).

**Adapter config (live):** `bridge = 0x2796…` (the proxy); 17 peers set (block ~23.60M) — all the vanity adapter address `0x5ba000bb…` **except eid 30359 (Cronos) → `0xcdc0d28329e5e0b75cfe4e527a4082152c59eeb5`**; 26 tokens mapped; receive config uniform (below). The adapter is **live and heavily used**: 1000+ `TokenReceived` (inbound) events across 11 chains (BSC 392, Avalanche 206, Arbitrum 184, Polygon 80, Base 52, …) and 735 `TokenSent`. **Cronos (30359) is absent from all 735 `TokenSent` (complete) and from the most‑recent 1000 `TokenReceived` — the peer appears dormant.**

**LayerZero receive/DVN config (all 17 EIDs):** ReceiveUln302, `requiredDVNCount = 2` = [LZ Labs `0x589dedbd…`, Nethermind `0xa59ba433…`], `optionalDVNCount = 0`, `optionalDVNThreshold = 0`, confirmations 100 (200 for Polygon). No weak/forgeable path.

---

## 4. Entry‑point ledger

### Bridge implementation (proxy‑exposed)

| Function | Guard | Assessment |
|---|---|---|
| `withdraw`, `mint`, `mintAndSwap`, `withdrawAndRemove` | `NODEGROUP_ROLE` + `amount>fee` + `!kappaMap[kappa]` + `nonReentrant` + `whenNotPaused` | **Simulated from unprivileged & `0x0`: reverts `Caller is not a node group`.** Safe. |
| `deposit`, `depositAndSwap`, `redeem`, `redeemAndSwap`, `redeemAndRemove`, `redeemV2` | user self‑service; pulls only from `msg.sender` (`transferFrom`/`burnFrom`) | no value extraction |
| `withdrawFees`, `pause`, `unpause`, `setLegacySendDisabled`, `addKappas`, `withdrawChainGas` | `GOVERNANCE_ROLE` | privileged (Safe / ops EOA); `withdrawChainGas` sweeps ETH to a governance caller — legit fee mechanism, out of scope |
| `setWethAddress` | `DEFAULT_ADMIN_ROLE` | privileged (Safe) |
| `setChainGasAmount` | — | reverts ("Gas airdrop is disabled") |
| `initialize` | `initializer` | **Simulated: reverts "already initialized"; `_initialized=1` on both proxy and impl.** No re‑seize. |
| `receive()` | — | accepts ETH (WETH unwrap path) |

### Adapter (LayerZero OApp)

| Function | Guard | Assessment |
|---|---|---|
| `lzReceive` → `_lzReceive` | `msg.sender == endpoint` **and** `origin.sender == peers[srcEid]` | **Simulated from random addr: reverts `OnlyEndpoint(0x1111…)`.** Then releases exactly `amount` of the mapped local token. Safe under I2/I3. |
| `bridgeERC20` | user self‑service; burns/locks from `msg.sender` before `_lzSend` | no value extraction (send side; cannot drain Ethereum) |
| `addToken`, `setBridge`, `setPeer`, `setDelegate`, `transferOwnership`, `renounceOwnership` | `onlyOwner` (Safe) | privileged config; `setBridge` one‑shot |
| `getNativeFee`, `peers`, `bridge`, `endpoint`, `owner`, `getLocalAddress`, `getRemoteAddress`, `getTokenType`, `allowInitializePath`, `nextNonce`, `oAppVersion`, `isComposeMsgSender`, `MIN_GAS_LIMIT` | view/pure | no state risk |

No hidden entry point; deployed dispatcher == ABI.

---

## 5. Message‑forgery analysis (the crux for I3)

To trigger a bridge withdrawal via the adapter, an attacker needs the LZ endpoint to deliver a message where `origin.sender == peers[srcEid]` for one of the 17 configured EIDs. Delivery through ReceiveUln302 requires the payload to be verified by the configured DVNs. The config is `requiredDVNs = [LayerZero Labs, Nethermind]` with no optional/threshold escape — a **2‑of‑2** of independent, reputable DVNs (both confirmed against LayerZero's published metadata, so this is not a look‑alike facade). An unprivileged attacker cannot produce such a message without either (a) compromising **both** DVNs, or (b) causing the genuine source‑chain peer to emit the message — which, for a faithful `SynapseBridgeAdapter`, requires locking/burning the equivalent amount on the source chain (conservation, I4). **No unprivileged forgery path exists on the Ethereum side.**

---

## 6. Composition / dependency analysis

- **Send↔receive loop:** `bridgeERC20` (source) locks/burns `amount`; `_lzReceive` (dest) releases `amount`. Conservation holds iff same asset & decimals. **Decimals verified matching for every mapping reachable — 57 mappings across 9 chains (OP, BSC, Avalanche, Blast, Mantle, Canto, Harmony, Klaytn + Ethereum locals): 0 mismatches.** The non‑18‑decimal locals (USDC 6, USDT 6, WBTC 8) map only to Klaytn, where the remotes are 6/6/8 — matched.
- **Token‑mapping integrity:** `addToken` enforces a *bijection* per EID (`getLocalAddress[eid][remote]` and `getRemoteAddress[eid][local]` each single‑valued, non‑zero). An attacker cannot alias a cheap token onto a valuable local token.
- **Reentrancy:** bridge `withdraw`/`mint` are `nonReentrant`; a malicious token callback during a transfer cannot re‑enter a fund‑moving path unaided (and the mapped tokens are standard). `_lzReceive` is only endpoint‑invoked.
- **Fee‑on‑transfer:** would *cost* the attacker on the send side, not profit them; the mapped tokens are non‑deflationary regardless.
- **Splitting / rounding:** `fee = 0`, 1:1 pass‑through — no per‑call rounding edge to farm.
- **Halfway failure:** `bridge.withdraw` uses `safeTransfer` (reverts on failure); `_lzReceive` commits no state before the bridge call, so a failed message reverts atomically (LZ‑retryable), no partial credit.

---

## 7. Rebuttal register (candidates killed)

| Candidate | Why it dies (citation) |
|---|---|
| Malicious/modified implementation hides a backdoor | Deployed bytecode identical on Etherscan **and** Blockscout (keccak `bb56b826…`); disassembly shows real `hasRole` storage read; **simulated `withdraw`/`mint` from unprivileged revert `Caller is not a node group`**. |
| `withdraw`/`mint` guard removed (missing revert strings in bytecode) | False alarm — strings are nibble‑shifted `PUSH` immediates (`PUSH26 0x0436…7576` + `SHL 0x34`); behavior confirms the guard fires. |
| Adapter exposes a hidden drain function | True dispatcher = 21 selectors == `SynapseBridgeAdapter`+OApp ABI; bridge selectors are outbound‑only; no hardcoded backdoor address. |
| Forgeable LZ messages (weak/no DVN) | All 17 EIDs: ReceiveUln302, 2 required DVNs (LZ Labs + Nethermind, verified real), no optional escape. |
| DVN config is a look‑alike facade | Both DVN addresses match LayerZero's published metadata (canonicalName "LayerZero Labs" / "Nethermind"). |
| Decimals mismatch → 1:1 inflation (e.g., 6‑dec USDC ↔ 18‑dec BSC stable) | USDC/USDT/WBTC map only to Klaytn (6/6/8 — matched); 0 mismatches across 57 mappings / 9 chains. |
| Re‑initialization to seize `DEFAULT_ADMIN_ROLE` | `_initialized = 1` on proxy and impl; `initialize()` simulated → "already initialized". |
| Owner/deployer retains hidden power | Ownership + LZ delegate transferred to the Gnosis Safe; deployer EOA holds no live role. |
| Governance/upgrade is attacker‑controlled | `DEFAULT_ADMIN`/`GOVERNANCE` = Gnosis Safe v1.3.0; upgrades behind an OZ TimelockController. Out of scope (privileged, legitimate). |

---

## 8. Off‑chain / cross‑chain trust (named, not fully verifiable from Ethereum)

The authority move makes Ethereum's holdings withdrawable through components that cannot be judged from Ethereum bytecode:

1. **DVN honesty (LZ Labs + Nethermind).** I3 rests on a 2‑of‑2 of these DVNs. If *both* were compromised/colluding, any message could be forged and the bridge fully drained. Standard LayerZero trust; sized as: **entire bridge balance at risk** under that (strong) assumption.
2. **17 source‑chain adapter deployments.** I4 (conservation) is enforced on the *source* chain, not Ethereum. If any source‑chain adapter (a) maps a cheaply‑obtainable / attacker‑mintable token onto a valuable Ethereum local token, (b) mismatches decimals, or (c) emits a message without locking/burning equivalent value, then a genuine (DVN‑attested) message drains the corresponding Ethereum token. I verified Ethereum‑side decimals on 9 chains; **the source‑chain adapters themselves are out of this scope and are assumed correctly configured.**
3. **Legacy node‑group EOA `0x230a1ac4…`** still holds `NODEGROUP_ROLE`. Its off‑chain key can authorize any `withdraw`/`mint` directly (the original bridge trust). Compromise ⇒ full drain. Standing authority, not a new bug.

---

## 9. Unresolved items (could not read from this environment)

- **Cronos peer `0xcdc0d28329e5e0b75cfe4e527a4082152c59eeb5` (eid 30359).** The *only* peer whose address differs from the standard vanity adapter. All Cronos RPCs and explorers were blocked by the environment's egress proxy, and Etherscan V2 does not cover Cronos, so I **could not fetch or verify its bytecode**. Per the no‑silent‑dismissal rule, I am not closing it: *if* it is not a faithful `SynapseBridgeAdapter` (e.g., a contract that can be made to emit a bridge message without locking/burning equivalent value, or one under the deployer's control), then the Cronos‑mapped Ethereum tokens are at risk — **nUSD (≈2.25M), gOHM (≈1,000), SYN** — via a genuine, DVN‑attested message. Mitigating context (not a guarantee): the peer was set by the Gnosis Safe, and the Cronos path appears **dormant** (0 of 735 `TokenSent`; none in the most‑recent 1000 `TokenReceived`). **Recommended action: verify `0xcdc0d28329…` on Cronos is byte‑identical to the audited `SynapseBridgeAdapter`, or remove the peer until confirmed.**
- **Decimals on 8 unreachable chains** (Arbitrum, Polygon, Base, Fantom, Metis, Moonriver, DFK, Aurora — blocked egress / paid‑tier API): not directly verified, but consistent on the 9 chains checked and these are standard EVM token deployments.

---

## 10. What would change the verdict

- If the **Cronos peer** is not a faithful adapter → potential **critical** drain of nUSD/gOHM/SYN (§9). This is the single highest‑value item to close.
- If any **source‑chain adapter** is misconfigured (mintable/cheap source token, decimal mismatch) → drain of the corresponding token (§8.2).
- If **both required DVNs** are compromised → full drain (§8.1).
- If the **Gnosis Safe** signer set or the **TimelockController** proposer set is attacker‑controlled → full drain/upgrade (privileged; not assessed here).

Absent those, the Ethereum‑side contracts are correctly implemented and gated, and no unprivileged on‑chain attacker path was found.
