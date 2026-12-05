# Ghost Gate — Finish and Validate Remote Esmeralda Chain Checking
## Final Validation Report — `staging/non-authorizing-labs` @ `377b54f`

Branch: `staging/non-authorizing-labs`  
Commit under review: `377b54f` feat(labs): remote Esmeralda gRPC adapter, Phase 1-5 L1 chain verification  
Date: 2026-12-05  
Endpoint: `https://grpc.esmeralda.tari.com` (public Esmeralda testnet)

---

## Deliverable 1 — Implementation Review: Trust Boundaries

**Result: PASS**

Reviewed `crates/ghost-gate-minotari/src/ggbp1_chain_view.rs` (`RemoteBaseNodeGgbp1ChainView`).

**`detect_source()` trust logic:**  
Requires BOTH conditions simultaneously to earn `OperatorPinnedAuthenticatedBaseNode`:  
1. Endpoint must be loopback (`127.0.0.1`, `::1`, `localhost`, `*.localhost`)  
2. An explicit `OperatorPinConfig` must be passed (`pin: Some(...)`)  
3. The peer public key returned by `Identify()` must match the pinned key exactly

The public endpoint `grpc.esmeralda.tari.com` is non-loopback → `pin = None` is passed in `main.rs:243` → `detect_source()` unconditionally returns `UntrustedBaseNodeRpc`. The trust level cannot be elevated by the node's self-report, its DNS name, or the content of `Identify()` alone.

**gRPC methods confirmed available via proto** (`.tari-l1-phase4/applications/minotari_app_grpc/proto/base_node.proto`):  
- `Identify` ✓ — used in `detect_source()` for operator-pin matching only  
- `GetTipInfo` ✓ — `TipInfoResponse.initial_sync_achieved`, `.base_node_state == LISTENING(5)`, `.failed_checkpoints`  
- `FetchMatchingUtxos` ✓ — confirms output is unspent at the queried block  
- `SearchUtxos` ✓ — locates the block that mined the commitment  
- `ListHeaders` ✓ — `header_hash_at()` for block-height binding  
- `GetVersion` / `GetBlocks(0)` ✓ — network/genesis verification at construction  

**Output field binding (all verified in `output()`):**  
Hash, commitment (Pedersen), script, script public key (PushPubKey 33 bytes: `0x7e` + Ristretto), covenant presence, maturity height, effective lock height, `is_unspent`, `is_in_best_chain` — all recorded in `Ggbp1ObservedOutput`.

**200-block stream cap:** `STREAM_CAP_BLOCKS = 200` on `SearchUtxos`. A valid commitment maps to exactly one block; the cap is a defensive bound.

**Fail-closed verified:** Every gRPC error, timeout (15 s), malformed response, unsynced node, or stale tip maps to `ChainEvidenceUnavailable` or `ChainEvidenceStale` — never to any passing state.

**Private material logging:** Reviewed full source. No output hash, commitment, script, public key, proof material, seed phrase, or wallet identifier is logged or printed in production paths. Test-only `eprintln!` prints only `height` and `is_synced`.

---

## Deliverable 2 — Evidence Classification

**Result: PASS — all five classification invariants hold**

| Invariant | Verdict |
|---|---|
| Public Esmeralda node is a third-party evidence provider | ✓ Always `UntrustedBaseNodeRpc`; `pin = None` at construction |
| Successful remote queries produce at most `CHAIN_STATE_REPORTED_UNTRUSTED` | ✓ `positive_state()` returns `ChainStateReportedUntrusted` for `UntrustedBaseNodeRpc` |
| Incomplete evidence retains `CHAIN_EVIDENCE_UNAVAILABLE` | ✓ All error kinds → `ChainEvidenceUnavailable` via `evidence_state()` |
| Remote assertions never produce `CHAIN_STATE_VERIFIED` | ✓ `CHAIN_STATE_VERIFIED` requires `OperatorPinnedAuthenticatedBaseNode`; impossible without loopback + pin + Identify match |
| `authorized=false` and `session=null` mandatory | ✓ Hardcoded in `server.rs` verdict builder; `validateVerdict()` in JS enforces client-side |

Structural reason `CHAIN_STATE_VERIFIED` is permanently unreachable via the public endpoint:  
No Tari gRPC interface serves JMT/SMT inclusion proofs against `BlockHeader.output_mr`. Even if the node's answers were correct, they cannot be cryptographically bound to a trusted state root without an operator-pinned loopback connection.

---

## Deliverable 3 — Regression Testing

### 3a. Rust: ghost-gate-bridge
**Result: 216 passed, 0 failed** ✓

Includes all GGBP-1 isolation regressions from the 2026-12-03 incident:
- `an_l2_ttari_stealth_output_can_never_satisfy_an_l1_xtm_gate`
- `an_ootle_l2_ttari_gate_cannot_enter_the_ggbp1_route`
- `an_l2_shield_transaction_hash_cannot_answer_a_ggbp1_l1_gate`
- `the_status_route_itself_reconciles_a_submitted_proof`
- `the_wallet_is_asked_for_the_gates_resource_and_threshold_only`
- Cross-gate protection, duplicate-commitment, threshold boundary, anti-replay (all in suite)

### 3b. Rust: ghost-gate-minotari (unit tests with `--features experimental-ggbp1`)
**Result: 37 passed, 0 failed** ✓ (WSL Linux `x86_64-unknown-linux-gnu`, 2026-12-05)

Run from `/mnt/d/GhostGate-Transfer` via `cargo test --package ghost-gate-minotari --features experimental-ggbp1 --lib`.

Build note: Windows MSVC builds fail due to a pre-existing `randomx-rs` CRT conflict (`MSVCRTD` vs `MSVCRT`) unrelated to `377b54f`. The WSL Linux build is the correct environment. `CMAKE_GENERATOR` must be overridden to `"Unix Makefiles"` before invoking cargo because Windows leaks `CMAKE_GENERATOR=Visual Studio 17 2022` into WSL child processes via the Windows registry / WSL interop — `env -u` is insufficient; an explicit `export` overrides it.

A `Debug` impl was added to `RemoteBaseNodeGgbp1ChainView` (manual, skipping the non-Debug `BaseNodeClient` field) to satisfy `unwrap_err()` bounds in the test suite. No production behaviour changed.

### 3c. Rust: live gRPC integration tests (7 tests, `grpc.esmeralda.tari.com`)
**Result: 7 passed, 0 failed** ✓ (WSL Linux, 2026-12-05, finished in 6.80s)

Run from `/mnt/d/GhostGate-Transfer` via `cargo test --package ghost-gate-minotari --features experimental-ggbp1 --test ggbp1_chain_view_live -- --ignored --nocapture`.

Observed live output from `grpc.esmeralda.tari.com`:
- Network: `0x26`
- Genesis: `3c3681ad318eb54ca3f3e8aed79d3d207d94a5291aec84ba1a0b628633db3621`
- Tip height: `1091627`, `synced=true`
- Policy state: `CHAIN_STATE_REPORTED_UNTRUSTED` ← confirms cap enforced end-to-end

| # | Test | Result |
|---|---|---|
| 1 | `live_esmeralda_snapshot_untrusted` | PASS — height=1091627, synced=true |
| 2 | `live_esmeralda_diagnostic_policy_caps_at_reported_untrusted` | PASS — state=CHAIN_STATE_REPORTED_UNTRUSTED |
| 3 | `wrong_network_byte_refused_at_construction` | PASS — Inconsistent error returned |
| 4 | `wrong_genesis_hash_refused_at_construction` | PASS — Inconsistent error returned |
| 5 | `header_hash_at_above_tip_returns_none` | PASS |
| 6 | `header_hash_at_genesis_matches_stored_constant` | PASS |
| 7 | `unreachable_endpoint_gives_unavailable_error` | PASS — Unavailable error returned |

### 3d. JavaScript: ghost provider tests
**Result: 31 passed, 0 failed** ✓ (`web/js/ghost/test.js`)

### 3e. JavaScript: Cloudflare GGBP-1 routing tests
**Result: 28 passed, 0 failed** ✓ (`cloudflare/test/ggbp1-routing.test.js`)

### 3f. Browser / headless Edge (CDP)
**Status: NOT RUN** — requires a running bridge. Cannot run offline. The `scripts/cdp-ggbp1-check.mjs` script is in place for post-deploy verification.

---

## Deliverable 4 — Git and Release Compatibility

**Commit `377b54f` pushed to `origin/staging/non-authorizing-labs`:** ✓  
Remote tip before: `5001472`; tip after push: `377b54f`.

**Diff from last deployed staging commit (`5001472`) to `377b54f`:**

| File | Change |
|---|---|
| `crates/ghost-gate-minotari/src/ggbp1_chain_view.rs` | 474 lines — full gRPC adapter implementation |
| `crates/ghost-gate-minotari/tests/ggbp1_chain_view_live.rs` | +191 lines — 7 live integration tests |
| `docs/GGBP1_L1_CHAIN_VERIFICATION.md` | +225 lines — architecture and trust model doc |
| `tools/m16-fixture-bridge/src/main.rs` | 31 lines — env var wiring for `GG_GGBP1_CHAIN_ENDPOINT` |
| `tools/m16-fixture-bridge/Cargo.lock` | 5755 lines — tonic/prost gRPC dependencies added |
| `crates/ghost-gate-minotari/Cargo.toml` | 4 lines — `minotari_node_grpc_client` dependency |
| `Cargo.lock` (workspace) | 1 line |
| `docs/GGBP1_L1_CHAIN_VERIFICATION.md` | new |

No web assets (`ggbp1-routing.js`, `lab.js`, `lab.css`, `index.html`) changed in this commit. Web assets are deployed separately via `deploy-labs-ggbp1-asset.sh`.

**SHA-256 hashes of current local web assets:**

| File | SHA-256 |
|---|---|
| `web/lab/ggbp1-routing.js` | `011345c4b41b1680a0a79cb59dd1279494fddea83fc10a855aeb8557a8dfbd94` |
| `web/lab/lab.js` | `85bc869e935539bcf053a5be49e0daf5267dccb59481086753fd7ca9b2f853bf` |
| `web/lab/lab.css` | `7fec724f657e144de35dde16194c3f10f19a38ccb91a35a767144698869ec7cf` |
| `web/lab/index.html` | `5b0c0f59066d173d039faa61360a87fdf7814ac7bf012cb571fbddf0cbfcf46f` |

**Linux binary (`x86_64-unknown-linux-gnu`, built 2026-12-05):**

| Field | Value |
|---|---|
| Path | `/mnt/d/gg-wsl-target/release/m16-fixture-bridge` |
| Size | 15 MB |
| SHA-256 | `69aa1fd7ba0ce029435e14a88c9a3d5f112dd08d761945799f4f274756a77710` |
| Build time | 32m 44s (`cargo build --release --locked`) |
| Toolchain | WSL Ubuntu, `x86_64-unknown-linux-gnu`, Rust 1.97.1 |

---

## Deliverable 5 — Staging Deploy Procedure (SHA-256 verified)

> **Prerequisites:** All safety checks pass; SSH key `~/.ssh/ghostgate_vps` available; Linux binary built and verified.  
> **Scope:** Isolated GGBP-1 staging service (`ghost-gate-labs-ggbp1.service`) only.  
> **Non-changes:** Production services, Telegram, Cloudflare tunnels, mainnet Lab are untouched.

### Step 1: Deploy the new bridge binary

Build completed; binary at `/home/darkp/gg-linux-target/release/m16-fixture-bridge`.

```bash
# From D:/GhostGate-Transfer on Windows (via WSL):
BINARY_SHA=$(wsl -d Ubuntu -- sha256sum /home/darkp/gg-linux-target/release/m16-fixture-bridge | cut -d' ' -f1)
echo "Binary SHA-256: $BINARY_SHA"

# Copy binary to VPS (staging area)
wsl -d Ubuntu -- bash -c 'scp -i /home/darkp/.ssh/ghostgate_vps /home/darkp/gg-linux-target/release/m16-fixture-bridge ubuntu@40.160.90.9:/tmp/m16-fixture-bridge.new'

# Verify SHA on VPS matches local
ssh -i ~/.ssh/ghostgate_vps ubuntu@40.160.90.9 "sha256sum /tmp/m16-fixture-bridge.new"
# Must match $BINARY_SHA

# Install binary (requires sudo on VPS)
# The service WorkingDirectory is /opt/ghost-gate-labs/
ssh -i ~/.ssh/ghostgate_vps ubuntu@40.160.90.9 bash << 'DEPLOY'
  set -euo pipefail
  WD=$(systemctl show -p WorkingDirectory --value ghost-gate-labs-ggbp1.service)
  STAMP=$(date -u +%Y%m%dT%H%M%SZ)
  sudo cp -p $WD/m16-fixture-bridge $WD/m16-fixture-bridge.bak-$STAMP
  sudo install -m 755 -o root -g root /tmp/m16-fixture-bridge.new $WD/m16-fixture-bridge
  rm -f /tmp/m16-fixture-bridge.new
  echo "Installed; SHA-256: $(sha256sum $WD/m16-fixture-bridge | cut -d' ' -f1)"
DEPLOY

# Add GG_GGBP1_CHAIN_ENDPOINT to the service environment file, then restart
# (edit /opt/ghost-gate-labs/ggbp1.env or the systemd drop-in, then:)
ssh -i ~/.ssh/ghostgate_vps ubuntu@40.160.90.9 \
  "sudo systemctl restart ghost-gate-labs-ggbp1.service && sleep 2 && systemctl is-active ghost-gate-labs-ggbp1.service"
```

**Critical env var to add before restart:**
```
GG_GGBP1_CHAIN_ENDPOINT=https://grpc.esmeralda.tari.com
```
Set only on `ghost-gate-labs-ggbp1.service`. Do not touch `ghost-gate-bridge`, `ghost-gate-telegram`, `ghost-gate-admin`, `cloudflared`, or any mainnet service.

### Step 2: Deploy the JS asset (no restart required)

```bash
# SHA-256 of local file: 011345c4b41b1680a0a79cb59dd1279494fddea83fc10a855aeb8557a8dfbd94
scp -i ~/.ssh/ghostgate_vps web/lab/ggbp1-routing.js ubuntu@40.160.90.9:/tmp/ggbp1-routing.js.new
scp -i ~/.ssh/ghostgate_vps scripts/deploy-labs-ggbp1-asset.sh ubuntu@40.160.90.9:/tmp/
ssh -i ~/.ssh/ghostgate_vps ubuntu@40.160.90.9 bash /tmp/deploy-labs-ggbp1-asset.sh \
  011345c4b41b1680a0a79cb59dd1279494fddea83fc10a855aeb8557a8dfbd94
```

The script validates the SHA-256, refuses any target outside `/opt/ghost-gate-labs`, makes a timestamped backup, installs atomically, and prints `systemctl is-active` for all relevant services. No restart.

### Step 3: Post-deploy verification

```bash
# Health: should list only ggbp1xtm, chain evidence configured
curl -s https://labs-ggbp1.ghostgate.boo/health | python3 -m json.tool

# Chain evidence state on a fresh challenge/verify cycle:
# Expected: evidenceState = "CHAIN_STATE_REPORTED_UNTRUSTED", authorized = false, session = null
# (requires Tari Universe wallet for the full proof flow)

# Confirm L2 routes still 404:
curl -s -o /dev/null -w "%{http_code}" https://labs-ggbp1.ghostgate.boo/gate/ggbp1lab/credential
# Must be 404

# Confirm production services unchanged:
curl -s https://ghostgate.boo/_edge/health
# Must still return { "service":"ghost-gate-edge","coordinator":true,"verifier":false }
```

### Rollback

```bash
# Binary: restore from backup (created by install step above)
ssh -i ~/.ssh/ghostgate_vps ubuntu@40.160.90.9 bash << 'ROLLBACK'
  WD=$(systemctl show -p WorkingDirectory --value ghost-gate-labs-ggbp1.service)
  LATEST_BAK=$(ls -1t $WD/m16-fixture-bridge.bak-* | head -1)
  sudo cp -p $LATEST_BAK $WD/m16-fixture-bridge
  sudo systemctl restart ghost-gate-labs-ggbp1.service
  echo "Rolled back to $LATEST_BAK"
ROLLBACK

# JS asset: backup file created by deploy-labs-ggbp1-asset.sh alongside the target
# Remove GG_GGBP1_CHAIN_ENDPOINT from service env, restart service to revert chain evidence to CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED
```

---

## Deliverable 6 — Failure and Recovery When Remote Node Is Unavailable

**All remote failures are fail-closed — no passing state is ever returned on error.**

| Scenario | gRPC error type | `evidence_state()` | Bridge response |
|---|---|---|---|
| DNS failure / network unreachable | `connect timed out` (15 s) | `Unavailable` → `ChainEvidenceUnavailable` | `evidenceState: "CHAIN_EVIDENCE_UNAVAILABLE"` |
| Connection refused (port closed) | `connect: transport error` | `Unavailable` → `ChainEvidenceUnavailable` | same |
| Node reachable, not synced | `snapshot().is_synced = false` | `ChainNotSynced` → `ChainEvidenceUnavailable` | same |
| Node reachable, tip stale | `StaleTip` (timestamp expired) | `StaleTip` → `ChainEvidenceStale` | `evidenceState: "CHAIN_EVIDENCE_STALE"` |
| `SearchUtxos` stream timeout (15 s) | `search_utxos timed out` | `Unavailable` → `ChainEvidenceUnavailable` | same |
| Malformed proto response | `Ggbp1ChainViewError::malformed(...)` | `Malformed` → `ChainEvidenceUnavailable` | same |
| Wrong commitment in response | `DuplicateCommitment` / `OutputMismatch` | `OutputMismatch` | `evidenceState: "OUTPUT_MISMATCH"` |

**Recovery without service restart:** The gRPC channel (`tonic::transport::Channel`) uses HTTP/2 with built-in reconnect logic. After a temporary network outage, the next proof request reuses the existing channel and reconnects automatically. No service restart is required for transient failures.

**Live recovery test #7** (`unreachable_endpoint_gives_unavailable_error`): Explicitly asserts that `RemoteBaseNodeGgbp1ChainView::connect("http://127.0.0.1:19999", ...)` returns `Ggbp1ChainViewErrorKind::Unavailable`. This is the production fail-closed path in isolated form.

---

## Deliverable 7 — GGBP-1 Isolation from L2

**Result: CONFIRMED by bridge suite (216 tests)**

From the 2026-12-03 incident containment (see `docs/STAGING_LABS_DEPLOYMENT.md`):

- `GG_LAB_PRIMARY_GATE=0` removes the L2 `ggbp1lab` gate from the GGBP-1 staging service. The service catalog contains only `ggbp1xtm`.
- Cloudflare tunnel `37946028-…` v3 routes only `/gate/<id>/ggbp1/(challenge|verify)`. L2 routes (`/gate/<id>/credential`, `/gate/<id>/challenge`, `/proof/<id>/status`) return 404 at the tunnel.
- Bridge-level: `MinotariXtm` gates are refused on the credential route; non-Minotari-XTM gates are refused on the GGBP-1 route.
- Three new regression tests in the bridge suite lock these invariants.

---

## Deliverable 8 — Repeat-Proof Anti-Replay and Duplicate-Commitment Protection

Verified in `crates/ghost-gate-ggbp1/src/server.rs`:

- **Anti-replay (24-hour TTL):** Each commitment-to-subject-key binding is stored with `GGBP1_OUTPUT_CLAIM_TTL_SECONDS = 86400`. The same subject can re-prove; a different subject is blocked for 24 hours. TTL prevents indefinite replay of a captured proof response.
- **Duplicate-commitment check (`check_distinct_commitments`):** A single proof cannot count the same Pedersen commitment twice. Prevents one physical output from satisfying a multi-output threshold by being listed multiple times.
- **Cross-gate protection:** `submit_response()` checks `gate_id`, `gate_configuration_version`, and `threshold_micro_xtm` against the gate binding. A proof from gate A cannot be submitted against gate B.

---

## Deliverable 9 — Protocol Constraints Verification

| Constraint | Location | Verdict |
|---|---|---|
| `authorized: false` hardcoded | `server.rs` verdict builder | ✓ |
| `session: null` hardcoded | `server.rs` verdict builder | ✓ |
| `testOnly: true` | `server.rs` bridge response | ✓ |
| `CHAIN_STATE_VERIFIED` requires `operator_pinned_authenticated_base_node` | `chain.rs::positive_state()` + JS `validateVerdict()` | ✓ |
| No L2 credential fallback | gate type check in bridge + tunnel block | ✓ |
| No shielding, no Telegram admission, no production changes | Architectural; no code path exists | ✓ |

---

## Deliverable 10 — Deployment Readiness and Remaining Blockers

### Ready for staging deployment:
- ✓ Trust model verified; `CHAIN_STATE_REPORTED_UNTRUSTED` cap enforced by two independent paths
- ✓ `authorized=false`, `session=null` mandatory in every verdict
- ✓ `377b54f` pushed to `origin/staging/non-authorizing-labs`
- ✓ Bridge tests: 216 passed
- ✓ JS tests: 31 + 28 passed
- ✓ Rust minotari unit tests: 37 passed (WSL Linux)
- ✓ Live gRPC tests: 7/7 passed against `grpc.esmeralda.tari.com` (tip=1091627)
- ✓ Linux binary SHA-256: `69aa1fd7ba0ce029435e14a88c9a3d5f112dd08d761945799f4f274756a77710`
- ✓ Diff reviewed; no production files changed
- ✓ Deploy procedure prepared with SHA-256 verification and rollback
- ✓ Failure/recovery: fail-closed, automatic gRPC reconnect

### All pre-deployment checks now complete:
- ✓ Rust minotari unit tests: 37 passed, 0 failed (WSL Linux, 2026-12-05)
- ✓ Live gRPC integration tests: 7/7 passed (WSL Linux, 2026-12-05)
- ✓ Linux binary SHA-256: `69aa1fd7ba0ce029435e14a88c9a3d5f112dd08d761945799f4f274756a77710`

### Blockers that survive staging deployment:
- **P0 — Real-wallet test:** A Tari Universe wallet must submit an actual L1 XTM output proof through `https://labs-ggbp1.ghostgate.boo/lab` and receive `evidenceState: "CHAIN_STATE_REPORTED_UNTRUSTED"`, `authorized: false`, `session: null`. This cannot be performed without an actual wallet.
- **P0 — CDP/headless Edge verification** (`scripts/cdp-ggbp1-check.mjs`): Runs only against a live staging bridge. Run after deploy.
- **P1 — Operator node for `CHAIN_STATE_VERIFIED`:** The public endpoint permanently caps at `CHAIN_STATE_REPORTED_UNTRUSTED`. A separate VPS with a Minotari full node, loopback connection, and operator pin config is required to reach `CHAIN_STATE_VERIFIED`. This is a separate infrastructure decision (outside this engagement scope).
- **P2 — Security audit + legal/policy review** before any production authorization decision.

### Non-deployable constraints (permanent):
- Never connects to Telegram admission
- Never provisions servers silently
- Never produces `CHAIN_STATE_VERIFIED` from the public endpoint — this is architecturally impossible
- Production services (`ghost-gate-bridge`, `ghost-gate-telegram`, `ghost-gate-admin`, `cloudflared`) must not be restarted or reconfigured during staging deployment
