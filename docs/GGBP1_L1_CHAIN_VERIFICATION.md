# GGBP-1 L1 Chain Verification — Architecture, Trust Model and Roadmap

**Branch:** `staging/non-authorizing-labs`
**Date:** 2026-12-04
**Status:** Experimental, non-authorizing. Every verdict returns `authorized=false` and `session=null`.

---

## 1. Architecture and actual Tari interfaces found

### 1.1 Public infrastructure surveyed

| Endpoint | Status | Protocol | Notes |
|---|---|---|---|
| `https://grpc.esmeralda.tari.com` | **Live** | gRPC over HTTPS | Returns `application/grpc`; no reflection listing |
| `https://rpc.esmeralda.tari.com` | 404 | — | Not a valid base path |
| `https://explore.tari.com` | Live | HTTPS | Client-side SPA, no REST API surface |
| `https://esmeralda.tari.com` | DNS fail | — | Not registered |
| `https://api.tari.com` | DNS fail | — | Not registered |

The only functional public interface is the gRPC endpoint at `grpc.esmeralda.tari.com:443`.

### 1.2 gRPC methods available (pinned proto: minotari_app_grpc 6.0.1-pre.2)

| RPC | Input | Output | Use |
|---|---|---|---|
| `GetTipInfo` | `Empty` | `TipInfoResponse` | Tip height, hash, timestamp, sync state |
| `GetVersion` | `Empty` | `BaseNodeGetVersionResponse` | Network byte (u32), software version |
| `GetBlocks` | `GetBlocksRequest` (heights) | stream `HistoricalBlock` | Block by height; used for genesis hash |
| `SearchUtxos` | `SearchUtxosRequest` (commitments) | stream `HistoricalBlock` | Find the block containing a commitment |
| `FetchMatchingUtxos` | `FetchMatchingUtxosRequest` (hashes) | stream `FetchMatchingUtxosResponse` | Check if hash is in the current UTXO set (unspent) |
| `ListHeaders` | `ListHeadersRequest` (from_height, num_headers, sorting) | stream `BlockHeaderResponse` | Header by height; used for reorganization detection |
| `GetHeaderByHash` | `GetHeaderByHashRequest` (hash) | `BlockHeaderResponse` | Header by hash |
| `Identify` | `Empty` | `NodeIdentity` (public_key, public_addresses, node_id) | Node identity; used for operator pin |

**Not available:** No JMT/SMT inclusion proof RPC, no `GetHeaderByHeight` shortcut, no UTXO set root proof.

### 1.3 Key consensus data in `BlockHeader`

`BlockHeader.output_mr` is the Jellyfish sparse Merkle tree (JMT) root, keyed by output commitment, as of the block containing each output. No RPC supplies proofs against this root. It is returned in every block header but is useless without a proof.

---

## 2. Whether we can verify existence and unspent state without operating a node

**Short answer: No, without independent cryptographic proof.**

A remote node's answers via gRPC can only be trusted as much as the node itself is trusted. The two operations we rely on:

- `SearchUtxos(commitment)` → returns the block that contains the output. This is a best-chain query but carries no proof.
- `FetchMatchingUtxos(hash)` → returns whether the hash is currently in the UTXO set. Also best-chain, no proof.

We also check that the output's mined block hash matches `header_hash_at(mined_height)`, which catches fork outputs even when a compromised node labels them `is_in_best_chain: true`. But this header lookup also comes from the same node.

**Without a trusted node, the evidence source is `UntrustedBaseNodeRpc` and the verdict caps at `CHAIN_STATE_REPORTED_UNTRUSTED`.**

---

## 3. Whether cryptographic JMT proofs are obtainable

**Currently: No.** The JMT/output_mr commitment is computed by the node but no inclusion proof is served by any public RPC. Producing one would require:

1. A new gRPC method (e.g., `GetUtxoInclusionProof(commitment) → (block_hash, proof_path, siblings)`) in the Tari node software, **or**
2. A local JMT instance that can be fed block data and queried for proofs.

Option 2 requires running (or proxying) a full node. Option 1 is an upstream feature request.

**A light client route** exists in theory: download and validate block headers using PoW rules, then accept inclusion proofs against the validated `output_mr` root. This would be genuinely trustless but requires:
- Implementing Tari's RandomX/SHA3X PoW difficulty validation.
- Downloading all block headers since genesis (currently ~hundreds of thousands).
- A maintenance burden as consensus rules change.

This is documented in §9 of this file as the "light-client" track.

---

## 4. Remote-provider trust assumptions

| Source | When emitted | Trust | Can earn `CHAIN_STATE_VERIFIED`? |
|---|---|---|---|
| `SyntheticFixture` | Tests only; `synthetic_test_fixture` policy | Test data | Yes (tests only) |
| `UntrustedBaseNodeRpc` | Any gRPC endpoint not on loopback or not identity-pinned | Unauthenticated node assertion | No, caps at `CHAIN_STATE_REPORTED_UNTRUSTED` |
| `ThirdPartyServiceAssertion` | Explorer or hosted API | Third-party service claim | No |
| `OperatorPinnedAuthenticatedBaseNode` | Loopback endpoint + `Identify()` matches configured `expected_peer_key` | Operator's own self-validating node; operator-trusted | Yes |

The operator-pinned trust is a *delegation* of trust to the operator's own infrastructure, not a proof. The operator's node validates the Esmeralda chain from genesis, but the relying party trusts the operator, not an independent consensus proof.

**HTTPS connection to `grpc.esmeralda.tari.com` from the VPS does not upgrade trust.** HTTPS authenticates the host (Tari Labs), not the UTXO membership. A compromised or misconfigured Tari Labs node could return false UTXO data. Use `UntrustedBaseNodeRpc` for any non-loopback endpoint.

---

## 5. Infrastructure and hosting requirements

### 5.1 Current VPS (staging, Ghost Gate)
- 2 vCPU, ~3.7 GiB RAM, ~26 GB free disk
- Hosts: nginx, ghost-gate-bridge (Rust binary), static JS/HTML assets

### 5.2 Lightweight remote adapter (Phase 3 implementation)
- **CPU/RAM at rest:** <1 MiB RAM, negligible CPU (a tonic gRPC client, no local state).
- **Per-request:** 2–4 gRPC round trips, each bounded to 15 s. No disk writes.
- **Disk:** None.
- **Conclusion:** The adapter itself fits on the existing VPS without any resource concern.

### 5.3 Operator-pinned node (required for `CHAIN_STATE_VERIFIED`)
Running a Tari Esmeralda base node in the same environment as the bridge would enable `OperatorPinnedAuthenticatedBaseNode` trust.

**Minimum viable node requirements (Esmeralda testnet as of 2026-12):**
- RAM: 2–4 GiB (node alone, with the full chain loaded). The existing VPS is at the low end.
- Disk: 5–20 GiB for the testnet chain. The VPS has 26 GiB free — marginally sufficient today, growing.
- CPU: single core adequate for a non-mining node.
- **Conflict risk:** running both the bridge and a full node on a 2-vCPU, 3.7 GiB machine is risky. Memory contention could cause the bridge to OOM.

**Decision: a separate VPS is needed for a pinned node, unless the current VPS is upgraded.**

### 5.4 Public endpoint for diagnostics
`grpc.esmeralda.tari.com` is reachable with `UntrustedBaseNodeRpc`. It can be used today for the diagnostic policy without any new infrastructure.

---

## 6. Security findings

### 6.1 No cross-network or cross-genesis substitution
The adapter verifies the node's network byte and genesis hash at construction time. A proof from a different network byte fails at the chain checker's binding check.

### 6.2 No inclusion proof means trust reduction is permanent for public node
Using `grpc.esmeralda.tari.com` as the chain view is strictly less safe than a pinned node. A compromised public endpoint could:
- Return a fake UTXO claiming an output is unspent when it is not.
- Return a fake block header to pass the reorganization check.
Both attacks are mitigated by the `OperatorPinned` path but not by the `Untrusted` path.

### 6.3 Double-count prevention
The server checks that the proof's output table contains no duplicate Pedersen commitments. This closes the gap in the upstream verifier that allows two distinct output hashes mapping to the same commitment.

### 6.4 Subject-bound output claims (reload regression fix)
Output claims are keyed by commitment→subject key with a 24-hour TTL. The same subject can re-prove; a different subject cannot claim an output held by another subject.

### 6.5 Cross-gate substitution prevention
The bridge enforces `gate_id`, `gate_configuration_version`, and `threshold_micro_xtm` on every submission. A proof minted for one gate cannot be submitted to another.

### 6.6 TOCTOU: before/after tip check
The chain checker takes a snapshot before and after checking all outputs. If the tip changes, the verdict fails with `CHAIN_EVIDENCE_STALE`. The `revalidate` path also checks that the prior tip is still in the best chain.

---

## 7. Git commits and deployment state

| Commit | Description |
|---|---|
| `d3dffd0` | fix(labs): compare the GGBP1R v3 echo against the canonical challenge body |
| `79b4d0f` | chore(staging): add a staging-only installer for the GGBP-1 Lab asset |
| `4ab0bd1` | fix(labs): require explicit connect before GGBP-1 proof |
| `8082805` | fix(labs): isolate GGBP-1 from the L2 credential path |
| `5001472` | feat(labs): explicit GGBP-1 L1 chain-evidence states, subject-bound claims |
| *(this branch)* | feat(labs): remote Esmeralda gRPC adapter, Phase 1–5 docs |

**Deployed:** `d3dffd0`..`79b4d0f` are live on staging (SHA-256 `8c3a0b98…19ba` for ggbp1-routing.js, confirmed by user). Commits `5001472` and later are built but **not yet deployed**.

**Deployment order when authorized:**
1. Deploy `ggbp1-routing.js` first (it accepts both old and new state names).
2. Restart the bridge binary after the JS is live.
3. Never restart production. Never merge to `main` automatically.

---

## 8. Real-wallet testing procedure (Phase 9)

Pre-conditions: the new bridge binary is deployed to staging and the Lab JS is live.

1. Open Tari Universe Web and connect to the Esmeralda network.
2. Navigate to the hosted GGBP-1 Lab page on staging.
3. Click **Connect wallet** and confirm the connection in Tari Universe.
4. Click **Request new L1 balance proof**; approve the balance-proof disclosures in Tari Universe.
5. The Lab submits the signed GGBP1R response to `POST /ggbp1/verify`.
6. The Lab displays the verdict. Expected fields to verify:
   - `authorized: false` and `session: null` (always, non-negotiable).
   - `evidenceState`: `CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED` when no chain adapter is configured; `CHAIN_STATE_REPORTED_UNTRUSTED` when the public endpoint adapter is configured; `CHAIN_STATE_VERIFIED` only with an operator-pinned node.
   - `cryptographyValid: true` for a genuine wallet proof.
   - `outputCount`: the number of outputs in the proof.
   - `bindingDigest`: non-zero.
7. Reload the Lab page and repeat from step 4. The same subject must be accepted (no "output already used" error).
8. **Do not** request shielding, sending, locking, or burning XTM. Do not test with the main network. Do not modify the wallet private key or seed.
9. If `evidenceState` is `CHAIN_EVIDENCE_UNAVAILABLE`, the chain adapter is not configured; this is expected until the gRPC adapter is wired into the bridge's configuration.

---

## 9. Remaining blockers before production authorization

None of these allow `authorized=true` during this phase. This section is the roadmap.

### 9.1 Immediate blockers (must resolve before any authorization)
1. **Legal and policy review.** The gate policy, threshold, and admission rules have not been reviewed for the production network.
2. **Mainnet consensus parameters.** GGBP-1 is pinned to Esmeralda (network byte `0x26`). Mainnet uses a different genesis hash and network byte. The challenge format and adapter must be re-parameterized.
3. **Full security audit.** The cryptographic layer, the chain-evidence layer, and the bridge wiring need an independent security review before production authorization.
4. **Operator node.** `CHAIN_STATE_VERIFIED` requires a loopback-connected, pinned node. The existing VPS is too small to co-host it safely; a separate VPS or VPS upgrade is required.

### 9.2 Near-term (next implementation sprint)
5. **Wire the gRPC adapter into the bridge config.** The `RemoteBaseNodeGgbp1ChainView` exists but is not yet exposed as a bridge configuration option.
6. **Deploy the updated binary to staging.** Currently blocked on SSH access; use the hash-verified installer (`scripts/deploy-labs-ggbp1-asset.sh`-pattern command).
7. **Run the Edge harness against live staging.** Confirm the new state names pass through the Lab correctly.
8. **Real-wallet test.** Execute the procedure in §8 above.

### 9.3 Medium-term (before mainnet)
9. **Mainnet network byte and genesis hash.** Parameterize the challenge and adapter.
10. **Operator-pinned node provisioning.** A second VPS or cloud instance running `minotari_node` on mainnet, reachable from the bridge on loopback (or over a private network with a configured `expected_peer_key`).
11. **Upstream inclusion-proof RPC.** File a Tari upstream issue/RFC requesting a `GetUtxoInclusionProof` method. This would enable cryptographically authenticated chain verification without a co-hosted node.
12. **Light-client PoW header validation.** Optionally implement RandomX/SHA3X header validation to allow trustless header verification. This is a substantial engineering effort.

---

## 10. Prioritized roadmap: verified Esmeralda L1 proof → mainnet XTM support

| Priority | Item | Effort | Unlocks |
|---|---|---|---|
| P0 | Deploy updated bridge binary to staging | Hours | Real-wallet test with new evidence states |
| P0 | Real-wallet test on staging (§8) | Hours | Confirm CHAIN_STATE_REPORTED_UNTRUSTED end-to-end |
| P1 | Wire gRPC adapter into bridge config (public endpoint, untrusted) | 1 day | Staging shows CHAIN_STATE_REPORTED_UNTRUSTED |
| P1 | Provision operator node on separate VPS | 1–2 days | Staging can earn CHAIN_STATE_VERIFIED |
| P2 | Security audit (chain + bridge + policy) | Weeks | Prerequisite for production authorization |
| P2 | Legal/policy review | Weeks | Prerequisite for production authorization |
| P3 | Mainnet parameterization (network byte, genesis, threshold) | Days | Mainnet support |
| P3 | Mainnet operator node | 1–2 days | Mainnet CHAIN_STATE_VERIFIED |
| P4 | Upstream JMT inclusion proof RFC | Months (upstream) | Removes operator-node dependency |
| P4 | Light-client PoW validation | Weeks–months | Trustless header verification |

**The shortest path to safe production authorization is P0 → P1 → P2 → P3.** A parallel upstream inclusion proof (P4) would eventually allow trustless verification without a co-hosted node, but it requires upstream cooperation and is not on a known timeline.
