/**
 * GGBP-1 v3 L1 routing — strict, fail-closed, and DOM-free.
 *
 * This module exists because the staging Lab exposed an L2 credential gate whose display symbol
 * was `tXTM`. Selecting it and pressing the ordinary "Prove access" button ran the L2 shield
 * flow (a `tari_createTransactionRequest` with `kind: "shield"`), then reported the L2 verdict
 * as "1 tXTM". No GGBP-1 method was ever called.
 *
 * The rules enforced here:
 *   - only a gate advertised as an Esmeralda Minotari XTM test gate may run this flow;
 *   - only `tari_getCapabilities`, `tari_getBalanceProofSubject` and
 *     `tari_requestBalanceProof` may be called;
 *   - subject, origin, genesis, gate id, threshold, expiry, challenge bytes and the GGBP1R
 *     response prefix are all checked before the verifier is asked;
 *   - the verdict must be non-authorizing (`authorized:false`, `session:null`) and is reported
 *     as chain-unverified unless the bridge really authenticated L1 chain evidence.
 *
 * There is deliberately no L2 fallback. A wallet without GGBP-1 support fails closed.
 */

export const GGBP1_NETWORK = 0x26;
export const GGBP1_NETWORK_NAME = "esmeralda";
export const GGBP1_VERSION = 3;
export const GGBP1_CHALLENGE_BYTES = 223;
export const GGBP1_WIRE_MAGIC = "GGBP1R";
export const GGBP1_CHALLENGE_MAGIC = "GGBP1";
/** `GGBP1` ‖ version: the header of the 223-byte challenge the wallet receives. */
export const GGBP1_CHALLENGE_HEADER_BYTES = 6;
/** `GGBP1R` ‖ version: the header of the wallet's response. */
export const GGBP1_WIRE_HEADER_BYTES = 7;
/**
 * The challenge fields (network … commitment-generator fingerprint) a GGBP1R v3 response embeds.
 * The response does NOT repeat the challenge's own `GGBP1` ‖ version header: the `GGBP1R` ‖
 * version wire header replaces it, so the response carries 217 challenge bytes at offset 7,
 * followed by the output count. This is the upstream `Ggbp1WireProof::to_bytes` grammar.
 */
export const GGBP1_CHALLENGE_BODY_BYTES = GGBP1_CHALLENGE_BYTES - GGBP1_CHALLENGE_HEADER_BYTES;

/** Field boundaries of the 223-byte challenge, used only to name where an echo differs. */
const GGBP1_CHALLENGE_FIELDS = Object.freeze([
    ["magic", 0, 5],
    ["version", 5, 6],
    ["network", 6, 7],
    ["genesis", 7, 39],
    ["origin", 39, 71],
    ["gate id", 71, 87],
    ["gate configuration version", 87, 95],
    ["subject id", 95, 111],
    ["subject key", 111, 143],
    ["threshold", 143, 151],
    ["nonce", 151, 183],
    ["expiry", 183, 191],
    ["commitment-generator fingerprint", 191, 223],
]);

export const ESMERALDA_GENESIS_HASH =
    "3c3681ad318eb54ca3f3e8aed79d3d207d94a5291aec84ba1a0b628633db3621";
export const EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT =
    "fc58a9e61d534716c69eac3ad05769abd14db82fffeab32a06ef905a604a0a49";

export const GGBP1_ALLOWED_METHODS = Object.freeze([
    "tari_getCapabilities",
    "tari_getBalanceProofSubject",
    "tari_requestBalanceProof",
]);

/** The one method the explicit Connect Wallet preflight may call. It is never allowed later in
 *  the proof flow: the recorder below still rejects it there. */
export const GGBP1_CONNECT_METHOD = "tari_requestAccounts";

/** Methods the proof path must never call. `tari_requestAccounts` is deliberately absent: it is
 *  permitted only for the explicit, user-initiated connection step. */
export const GGBP1_FORBIDDEN_METHODS = Object.freeze([
    "tari_createTransactionRequest",
    "tari_submitTransactionRequest",
    "tari_signAndSubmitTransaction",
    "tari_signOwnershipChallenge",
]);

/** Everything the proof recorder refuses, including the connection method. */
export const GGBP1_PROOF_FORBIDDEN_METHODS = Object.freeze([
    GGBP1_CONNECT_METHOD,
    ...GGBP1_FORBIDDEN_METHODS,
]);

const L1_ONLY_HOSTS = new Set(["labs-ggbp1.ghostgate.boo"]);

export class Ggbp1FlowError extends Error {
    constructor(code, message, detail) {
        super(message);
        this.name = "Ggbp1FlowError";
        this.code = code;
        this.detail = detail;
    }
}

function fail(code, message, detail) {
    throw new Ggbp1FlowError(code, message, detail);
}

function asHex(value) {
    if (typeof value === "string") return value.toLowerCase();
    if (value instanceof Uint8Array) return bytesToHex(value);
    if (Array.isArray(value)) return bytesToHex(Uint8Array.from(value));
    if (value && typeof value === "object" && value.data) return asHex(value.data);
    return "";
}

export function bytesToHex(bytes) {
    return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
    const clean = String(hex || "").trim().toLowerCase();
    if (clean.length % 2 || !/^[0-9a-f]*$/.test(clean)) {
        fail("bad-hex", "the value is not a hexadecimal string");
    }
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
}

export function bytesToBase64Url(bytes) {
    let binary = "";
    for (const b of bytes) binary += String.fromCharCode(b);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(value) {
    const s = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) fail("bad-base64url", "the wallet returned a malformed proof string");
    let padded = s;
    while (padded.length % 4) padded += "=";
    let binary;
    try {
        binary = atob(padded);
    } catch {
        fail("bad-base64url", "the wallet returned a malformed proof string");
    }
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
}

async function sha256(bytes) {
    if (!globalThis.crypto || !globalThis.crypto.subtle) {
        fail("no-webcrypto", "this browser cannot compute the GGBP-1 origin binding");
    }
    const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
    return new Uint8Array(digest);
}

const encoder = new TextEncoder();

/** The wallet's documented origin binding: SHA-256("GGBP1/origin" ‖ window origin). */
export async function deriveOriginHash(origin) {
    const exact = String(origin || "");
    if (!exact) fail("wrong-origin", "the page origin is unavailable, so the GGBP-1 origin binding cannot be checked");
    return bytesToHex(await sha256(encoder.encode(`GGBP1/origin${exact}`)));
}

/** The 16-byte gate identity the wallet carries opaquely; Ghost Gate derives it from the id. */
export async function gateIdBytes(gateId) {
    const digest = await sha256(encoder.encode(`ghost-gate.ggbp1.gate-id.v1${String(gateId || "")}`));
    return bytesToHex(digest.slice(0, 16));
}

/** The stable configuration version derived from gate id + threshold + network. */
export async function gateConfigurationVersion(gateId, thresholdRaw, network) {
    const threshold = BigInt(thresholdRaw);
    const prefix = encoder.encode("ghost-gate.ggbp1.gate-configuration-version.v1");
    const gate = encoder.encode(String(gateId || ""));
    const buf = new Uint8Array(prefix.length + gate.length + 8 + 1);
    buf.set(prefix, 0);
    buf.set(gate, prefix.length);
    const view = new DataView(buf.buffer, prefix.length + gate.length, 9);
    view.setBigUint64(0, threshold, true);
    view.setUint8(8, Number(network));
    const digest = await sha256(buf);
    return bytesToHex(digest.slice(0, 8));
}

export function normalizeNetwork(value) {
    if (value === GGBP1_NETWORK || value === 38) return GGBP1_NETWORK_NAME;
    const text = String(value ?? "").trim().toLowerCase();
    if (text === "esmeralda" || text === "38" || text === "0x26" || text === "26") return GGBP1_NETWORK_NAME;
    return null;
}

export function gateUiMode(gate, hostname) {
    if (gate && gate.ggbp1TestAvailable === true) return "ggbp1";
    const host = String(hostname || "");
    const symbol = String(gate && gate.symbol ? gate.symbol : "").toLowerCase();
    if (gate && gate.proofMode === "credential" && (symbol === "txtm" || (L1_ONLY_HOSTS.has(host) && Number(gate.network) === GGBP1_NETWORK))) {
        return "l1-blocked";
    }
    if (gate && gate.activatable === true) return "l2";
    return "blocked";
}

export function validateGateMetadata(gate) {
    if (!gate || typeof gate !== "object") fail("wrong-gate", "no gate is selected");
    if (typeof gate.gateId !== "string" || !gate.gateId || gate.gateId.length > 64) {
        fail("wrong-gate", "the selected gate has no usable id");
    }
    if (gate.proofMode !== "xtm") {
        fail("wrong-gate", `this gate is ${gate.proofMode || "unknown"}, not an Esmeralda L1 XTM gate; the GGBP-1 test is not available for it`);
    }
    if (Number(gate.network) !== GGBP1_NETWORK) {
        fail("wrong-network", "this gate is not on Esmeralda (network 0x26)");
    }
    if (gate.ggbp1TestAvailable !== true) {
        fail("wrong-gate", "the bridge has not advertised the GGBP-1 test for this gate");
    }
    if (gate.activatable === true) {
        fail("wrong-gate", "a GGBP-1 test gate must not be an activatable access gate");
    }
    let threshold;
    try {
        threshold = BigInt(String(gate.thresholdRaw));
    } catch {
        fail("wrong-gate", "the gate's threshold is not a valid integer");
    }
    if (threshold <= 0n) fail("wrong-gate", "the gate's threshold must be positive");
    return { ...gate, threshold };
}

export function validateCapability(caps) {
    const capability = caps && caps.ggbp1BalanceProof;
    if (!capability || typeof capability !== "object") {
        fail("unsupported-capability",
            "this wallet does not advertise GGBP-1 v3. The L1 test will not fall back to an L2 shield or any other transaction.");
    }
    if (Number(capability.protocolVersion) !== GGBP1_VERSION) {
        fail("unsupported-capability", `this wallet advertises GGBP-1 protocol version ${capability.protocolVersion}, not v3`);
    }
    if (normalizeNetwork(capability.network) !== GGBP1_NETWORK_NAME) {
        fail("wrong-network", "the wallet's GGBP-1 capability is not for Esmeralda");
    }
    if (capability.maxOutputs != null && Number(capability.maxOutputs) < 1) {
        fail("unsupported-capability", "the wallet's GGBP-1 capability allows no outputs");
    }
    return capability;
}

export async function validateSubject(subject, { origin } = {}) {
    if (!subject || typeof subject !== "object") fail("bad-subject", "the wallet returned no GGBP-1 subject");
    if (subject.protocol !== "ggbp1" || Number(subject.version) !== GGBP1_VERSION) {
        fail("bad-subject", "the wallet returned a non-GGBP-1 v3 subject");
    }
    if (normalizeNetwork(subject.network) !== GGBP1_NETWORK_NAME) {
        fail("wrong-network", "the GGBP-1 subject is not for Esmeralda");
    }
    const publicKey = asHex(subject.subjectPublicKey || subject.publicKey || subject.public_key || subject.key);
    if (!/^[0-9a-f]{64}$/.test(publicKey)) {
        fail("bad-subject", "the wallet returned no canonical 32-byte GGBP-1 subject key");
    }
    const genesisHash = asHex(subject.genesisHash || subject.genesis_hash);
    if (genesisHash !== ESMERALDA_GENESIS_HASH) {
        fail("wrong-genesis", "the wallet's GGBP-1 subject is not bound to the Esmeralda genesis");
    }
    const fingerprint = asHex(subject.commitmentGeneratorFingerprint || subject.commitment_generator_fingerprint);
    if (fingerprint !== EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT) {
        fail("wrong-fingerprint", "the wallet's commitment-generator fingerprint does not match GGBP-1 v3");
    }
    const expectedOrigin = await deriveOriginHash(origin);
    const providedOrigin = asHex(subject.originHash || subject.origin_hash) || expectedOrigin;
    if (providedOrigin !== expectedOrigin) {
        fail("wrong-origin", "the wallet's GGBP-1 subject is bound to a different page origin");
    }
    return { publicKey, originHash: expectedOrigin, genesisHash, fingerprint };
}

function readU64Le(bytes, start) {
    return new DataView(bytes.buffer, bytes.byteOffset + start, 8).getBigUint64(0, true);
}

export function parseChallengeHex(challengeHex) {
    const hex = String(challengeHex || "").toLowerCase();
    if (!/^[0-9a-f]*$/.test(hex) || hex.length !== GGBP1_CHALLENGE_BYTES * 2) {
        fail("bad-challenge", "the bridge returned a malformed GGBP-1 challenge (expected 223 bytes)");
    }
    const bytes = hexToBytes(hex);
    const field = (start, end) => hex.slice(start * 2, end * 2);
    return {
        bytes,
        magic: field(0, 5),
        version: parseInt(field(5, 6), 16),
        network: parseInt(field(6, 7), 16),
        genesisHash: field(7, 39),
        originHash: field(39, 71),
        gateId: field(71, 87),
        configVersion: field(87, 95),
        configVersionValue: readU64Le(bytes, 87),
        subjectId: field(95, 111),
        subjectPublicKey: field(111, 143),
        threshold: readU64Le(bytes, 143),
        nonce: field(151, 183),
        expiresAt: readU64Le(bytes, 183),
        fingerprint: field(191, 223),
    };
}

export async function validateChallenge(body, { gate, subject, origin, nowSeconds } = {}) {
    if (!body || typeof body !== "object") fail("bad-challenge", "the bridge returned no GGBP-1 challenge");
    if (body.testOnly !== true) fail("unsafe-challenge", "the bridge did not mark this challenge as test-only");
    if (body.authorized !== false) fail("unsafe-challenge", "the bridge did not mark this challenge as non-authorizing");
    if (body.session !== null) fail("unsafe-challenge", "the bridge attached a session to a test challenge");
    if (body.gateId !== gate.gateId) fail("wrong-gate", "the challenge is for a different gate");
    if (Number(body.network) !== GGBP1_NETWORK) fail("wrong-network", "the challenge is not for Esmeralda");
    if (String(body.thresholdRaw) !== String(gate.thresholdRaw)) fail("wrong-gate", "the challenge threshold does not match the selected gate");
    if (asHex(body.genesisHash) !== ESMERALDA_GENESIS_HASH) fail("wrong-genesis", "the challenge is not bound to the Esmeralda genesis");
    const subjectId = asHex(body.subjectId);
    const fingerprint = asHex(body.commitmentGeneratorFingerprint);
    if (!/^[0-9a-f]{32}$/.test(subjectId)) fail("bad-challenge", "the challenge subject id is malformed");
    if (fingerprint !== EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT) {
        fail("wrong-fingerprint", "the challenge commitment-generator fingerprint does not match GGBP-1 v3");
    }
    const fields = parseChallengeHex(body.challengeHex);
    if (fields.magic !== bytesToHex(encoder.encode(GGBP1_CHALLENGE_MAGIC))) fail("bad-challenge", "the challenge magic is not GGBP-1");
    if (fields.version !== GGBP1_VERSION) fail("bad-challenge", "the challenge is not GGBP-1 v3");
    if (fields.network !== GGBP1_NETWORK) fail("wrong-network", "the challenge is not for Esmeralda");
    if (fields.genesisHash !== ESMERALDA_GENESIS_HASH) fail("wrong-genesis", "the challenge genesis is not Esmeralda");
    const expectedOrigin = await deriveOriginHash(origin);
    if (fields.originHash !== expectedOrigin || fields.originHash !== subject.originHash) {
        fail("wrong-origin", "the challenge origin does not match this page");
    }
    if (fields.gateId !== await gateIdBytes(gate.gateId)) {
        fail("wrong-gate", "the challenge gate id does not match the selected gate");
    }
    if (fields.configVersion !== await gateConfigurationVersion(gate.gateId, gate.thresholdRaw, gate.network)) {
        fail("wrong-gate", "the challenge configuration version does not match the selected gate");
    }
    if (fields.subjectId !== subjectId) fail("bad-subject", "the challenge subject id does not match the server response");
    if (fields.subjectPublicKey !== subject.publicKey) fail("bad-subject", "the challenge subject key does not match the wallet subject");
    if (fields.threshold !== gate.threshold) fail("wrong-gate", "the challenge threshold does not match the selected gate");
    if (fields.expiresAt <= BigInt(nowSeconds)) fail("expired-challenge", "the GGBP-1 challenge has already expired");
    if (fields.fingerprint !== fingerprint || fields.fingerprint !== subject.fingerprint) {
        fail("wrong-fingerprint", "the challenge, server and wallet commitment-generator fingerprints disagree");
    }
    if (body.expiresAtUnix != null && BigInt(body.expiresAtUnix) !== fields.expiresAt) {
        fail("bad-challenge", "the challenge expiry fields disagree");
    }
    return { ...fields, subjectId, fingerprint, challengeHex: body.challengeHex };
}

/** Index of the first differing byte, or -1 when both arrays are byte-for-byte equal. */
function firstDifference(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return i;
    return a.length === b.length ? -1 : n;
}

function challengeFieldAt(offset) {
    const field = GGBP1_CHALLENGE_FIELDS.find(([, start, end]) => offset >= start && offset < end);
    return field ? field[0] : "length";
}

/**
 * Rebuilds the canonical 223-byte challenge a GGBP1R v3 response carries: `GGBP1` ‖ version ‖
 * the 217 challenge-field bytes at response offset 7. The caller must already have checked the
 * `GGBP1R` magic and wire version 3, so the rebuilt header is exactly the one the challenge had.
 * This mirrors the Rust verifier, which decodes those fields and compares them to the issued
 * challenge; it never lets the wallet choose a challenge.
 */
export function echoedChallengeBytes(responseBytes) {
    const body = responseBytes.subarray(
        GGBP1_WIRE_HEADER_BYTES,
        GGBP1_WIRE_HEADER_BYTES + GGBP1_CHALLENGE_BODY_BYTES,
    );
    if (body.length !== GGBP1_CHALLENGE_BODY_BYTES) {
        fail("bad-proof", "the wallet's answer is too short to carry a GGBP-1 v3 challenge echo");
    }
    const out = new Uint8Array(GGBP1_CHALLENGE_BYTES);
    out.set(encoder.encode(GGBP1_CHALLENGE_MAGIC), 0);
    out[GGBP1_CHALLENGE_MAGIC.length] = GGBP1_VERSION;
    out.set(body, GGBP1_CHALLENGE_HEADER_BYTES);
    return out;
}

export function validateProofResult(result, { challengeBytes } = {}) {
    // The echo check is mandatory: without the issued challenge there is nothing to compare to.
    if (!(challengeBytes instanceof Uint8Array) || challengeBytes.length !== GGBP1_CHALLENGE_BYTES) {
        fail("bad-challenge", "no issued 223-byte GGBP-1 challenge is available to check the wallet's response against");
    }
    if (!result || typeof result !== "object") {
        fail("bad-proof", "the wallet returned no GGBP-1 response object");
    }
    if (result.protocol !== "ggbp1" || Number(result.version) !== GGBP1_VERSION) {
        fail("bad-proof", "the wallet's answer is not a GGBP-1 v3 response; it was not treated as an L1 proof");
    }
    const encoded = typeof result.response === "string" ? result.response : "";
    if (!encoded) fail("bad-proof", "the wallet returned no GGBP-1 response string");
    const bytes = base64UrlToBytes(encoded);
    // Header, challenge fields, and at least the output-count byte.
    if (bytes.length < GGBP1_WIRE_HEADER_BYTES + GGBP1_CHALLENGE_BODY_BYTES + 1) {
        fail("bad-proof", "the wallet's answer is too short to be a GGBP-1 v3 response");
    }
    if (firstDifference(bytes.subarray(0, 6), encoder.encode(GGBP1_WIRE_MAGIC)) !== -1) {
        fail("bad-proof", "the wallet's answer does not start with the GGBP1R wire magic");
    }
    if (bytes[6] !== GGBP1_VERSION) fail("bad-proof", "the wallet's answer is not GGBP-1 wire version 3");
    const echoed = echoedChallengeBytes(bytes);
    const mismatch = firstDifference(echoed, challengeBytes);
    if (mismatch !== -1) {
        const field = challengeFieldAt(mismatch);
        // Only lengths, an offset and a field name: never challenge or proof bytes.
        fail("bad-proof", `the wallet's GGBP-1 response echoes a different challenge (first difference: ${field})`, {
            echoedChallengeBytes: echoed.length,
            issuedChallengeBytes: challengeBytes.length,
            firstMismatchOffset: mismatch,
            field,
        });
    }
    return { responseHex: bytesToHex(bytes), bytes };
}

export function validateVerdict(verdict, { gate } = {}) {
    if (!verdict || typeof verdict !== "object") fail("bad-verdict", "the bridge returned no GGBP-1 verdict");
    if (verdict.testOnly !== true) fail("unsafe-verdict", "the bridge did not mark the GGBP-1 verdict as test-only");
    if (verdict.authorized !== false) fail("unsafe-verdict", "the bridge claimed GGBP-1 authorization; this flow cannot authorize");
    if (verdict.session !== null) fail("unsafe-verdict", "the bridge attached a session to a GGBP-1 test verdict");
    const status = String(verdict.evidenceState || verdict.status || "");
    const known = GGBP1_VERDICT_TEXT[status];
    if (!known) fail("bad-verdict", `unexpected GGBP-1 verdict status: ${status || "missing"}`);
    if (gate && verdict.thresholdRaw != null && String(verdict.thresholdRaw) !== String(gate.thresholdRaw)) {
        fail("bad-verdict", "the verdict threshold does not match the selected gate");
    }
    const unverified = status === "CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED" || status === "cryptographically_valid_chain_unverified";
    if (unverified && verdict.chainEvidence != null) {
        fail("bad-verdict", "the verdict claims chain evidence while labelling it unverified");
    }
    // Only the operator's own pinned node may stand behind a verified chain state.
    if (status === "CHAIN_STATE_VERIFIED" && verdict.chainEvidence !== "operator_pinned_authenticated_base_node") {
        fail("bad-verdict", "the verdict claims verified chain state without an operator-pinned node");
    }
    const outputs = Number.isInteger(verdict.outputCount) ? verdict.outputCount
        : Array.isArray(verdict.outputHashes) ? verdict.outputHashes.length : "unknown";
    const detail = [
        "authorized=false",
        "session=null",
        `evidence=${status}`,
        `chain source=${verdict.chainEvidence == null ? "none" : String(verdict.chainEvidence)}`,
        verdict.chainTipHeight == null ? null : `tip height=${verdict.chainTipHeight}`,
        verdict.chainRefusal == null ? null : `reason=${String(verdict.chainRefusal)}`,
        `outputs=${outputs}`,
    ].filter(Boolean).join(" · ");
    return { status, kind: "warn", title: known[0], body: known[1], detail };
}

const NO_GRANT = " No Ghost Gate session, access grant or Telegram authorization was issued.";
const GGBP1_VERDICT_TEXT = Object.freeze({
    CRYPTOGRAPHY_VALID_CHAIN_UNVERIFIED: ["CRYPTOGRAPHY VALID — L1 CHAIN UNVERIFIED",
        "The GGBP-1 v3 arithmetic and signatures verify. This bridge has no Esmeralda L1 chain view, so it did NOT check that the outputs exist or are unspent." + NO_GRANT],
    cryptographically_valid_chain_unverified: ["CRYPTOGRAPHY VALID — L1 CHAIN UNVERIFIED",
        "The GGBP-1 v3 arithmetic and signatures verify. This bridge has no authenticated Esmeralda L1 chain view, so it did NOT check that the outputs exist or are unspent." + NO_GRANT],
    verified_test_only: ["TEST PROOF VERIFIED — NOT AUTHORIZING",
        "The GGBP-1 v3 proof and the configured test-only chain evidence passed." + NO_GRANT],
    CHAIN_STATE_VERIFIED: ["L1 CHAIN STATE VERIFIED — NOT AUTHORIZING",
        "The proof verifies and the operator's own Esmeralda node confirms every output exists, matches, is unspent and is confirmed. This is still a test: it is not an access grant." + NO_GRANT],
    CHAIN_STATE_REPORTED_UNTRUSTED: ["CHAIN STATE REPORTED — UNTRUSTED SOURCE",
        "The proof verifies and an untrusted chain source reported the outputs as valid. That source is not authenticated, so this is not verified chain state." + NO_GRANT],
    CHAIN_EVIDENCE_UNAVAILABLE: ["CHAIN EVIDENCE UNAVAILABLE",
        "The proof verifies, but the Esmeralda chain view could not answer. Chain state was not verified." + NO_GRANT],
    CHAIN_EVIDENCE_INCONSISTENT: ["CHAIN EVIDENCE INCONSISTENT",
        "The proof verifies, but independent chain sources disagreed. Chain state was not verified." + NO_GRANT],
    CHAIN_EVIDENCE_STALE: ["CHAIN EVIDENCE STALE",
        "The proof verifies, but the chain tip was too old or changed during the check. Try again with a new proof." + NO_GRANT],
    CHAIN_BINDING_MISMATCH: ["CHAIN BINDING MISMATCH",
        "The chain view is not the pinned Esmeralda chain. Chain state was not verified." + NO_GRANT],
    OUTPUT_NOT_FOUND: ["OUTPUT NOT FOUND ON L1",
        "The proof's arithmetic verifies, but at least one proved output is not an unspent Esmeralda output." + NO_GRANT],
    OUTPUT_SPENT: ["OUTPUT SPENT", "At least one proved output has been spent on Esmeralda." + NO_GRANT],
    OUTPUT_IMMATURE: ["OUTPUT NOT YET CONFIRMED",
        "At least one proved output is below the maturity or confirmation requirement. Wait for more blocks and try again." + NO_GRANT],
    OUTPUT_MISMATCH: ["OUTPUT MISMATCH",
        "The chain's output differs from the proved output, or is not in the best chain." + NO_GRANT],
    OUTPUT_UNSUPPORTED: ["OUTPUT FORMAT UNSUPPORTED",
        "At least one proved output uses a format, covenant or lock this verifier cannot evaluate." + NO_GRANT],
});

/**
 * The explicit Connect Wallet preflight. It asks the wallet for an account and nothing else:
 * no capability read, no balance, no subject, no proof, no transaction. Calling this function is
 * only valid from a user gesture; it never retries and never falls back.
 */
export async function connectGgbp1Wallet({ provider, trace = [] } = {}) {
    if (!provider || typeof provider.request !== "function") {
        fail("unsupported-provider",
            "this wallet does not expose the Tari request interface. Open the Lab in Tari Universe Web; no L2 fallback is attempted.");
    }
    trace.push({ method: GGBP1_CONNECT_METHOD, params: null });
    let accounts;
    try {
        accounts = await provider.request({ method: GGBP1_CONNECT_METHOD });
    } catch (error) {
        throw new Ggbp1FlowError(
            "connection-refused",
            `the wallet refused ${GGBP1_CONNECT_METHOD}: ${error && error.message ? error.message : error}`,
            { providerCode: error && error.code, method: GGBP1_CONNECT_METHOD },
        );
    }
    const list = Array.isArray(accounts)
        ? accounts.filter((account) => typeof account === "string" && account.trim())
        : (typeof accounts === "string" && accounts.trim() ? [accounts] : []);
    if (!list.length) {
        fail("no-account", "the wallet returned no account address, so it is not connected.");
    }
    return { address: list[0], accounts: list, trace };
}

/**
 * Wrap a wallet provider in a recorder that allows only the three GGBP-1 discovery/proof
 * methods. Any spending, transaction-request or L2 ownership method throws before it can reach
 * the wallet, so a mis-wired page cannot produce a shield prompt through this path.
 *
 * `guard` runs before each allowed wallet call so the page can invalidate an in-flight flow if
 * the account changes or the connection is lost between steps.
 */
export function recordingProvider(provider, trace = [], guard = null) {
    if (!provider || typeof provider.request !== "function") {
        fail("unsupported-provider",
            "this wallet does not expose the GGBP-1 request interface. Open the Lab in Tari Universe Web; the page will not fall back to an L2 transaction.");
    }
    return {
        trace,
        async request(method, params) {
            if (!GGBP1_ALLOWED_METHODS.includes(method)) {
                fail("forbidden-wallet-method",
                    `refusing wallet method ${method}: the GGBP-1 test may call only capability, subject and balance-proof methods`);
            }
            if (guard) await guard(method);
            trace.push({ method, params });
            try {
                return await provider.request({ method, params });
            } catch (error) {
                throw new Ggbp1FlowError(
                    "wallet-error",
                    `the wallet refused ${method}: ${error && error.message ? error.message : error}`,
                    { providerCode: error && error.code, method },
                );
            }
        },
    };
}

export async function runGgbp1ProofFlow({ provider, gate, api, origin, nowSeconds, trace = [], guard = null }) {
    const selected = validateGateMetadata(gate);
    const wallet = recordingProvider(provider, trace, guard);
    const caps = await wallet.request("tari_getCapabilities");
    validateCapability(caps);
    const subject = await validateSubject(await wallet.request("tari_getBalanceProofSubject"), { origin });
    if (guard) await guard("challenge");
    const challengeResponse = await api(`/gate/${encodeURIComponent(selected.gateId)}/ggbp1/challenge`, {
        method: "POST",
        body: JSON.stringify({ originHash: subject.originHash, subjectPublicKey: subject.publicKey }),
    });
    if (!challengeResponse || !challengeResponse.ok) {
        fail("challenge-refused",
            (challengeResponse && challengeResponse.body && challengeResponse.body.error) ||
            "the bridge would not issue a GGBP-1 challenge");
    }
    const challenge = await validateChallenge(challengeResponse.body, {
        gate: selected,
        subject,
        origin,
        nowSeconds: nowSeconds == null ? Math.floor(Date.now() / 1000) : nowSeconds,
    });
    const proof = await wallet.request("tari_requestBalanceProof", {
        protocol: "ggbp1",
        version: GGBP1_VERSION,
        challenge: bytesToBase64Url(challenge.bytes),
    });
    const validatedProof = validateProofResult(proof, { challengeBytes: challenge.bytes });
    if (guard) await guard("verify");
    const verifyResponse = await api(`/gate/${encodeURIComponent(selected.gateId)}/ggbp1/verify`, {
        method: "POST",
        body: JSON.stringify({ responseHex: validatedProof.responseHex }),
    });
    if (!verifyResponse || !verifyResponse.ok) {
        fail("verify-refused",
            (verifyResponse && verifyResponse.body && verifyResponse.body.error) ||
            "the bridge refused the GGBP-1 response");
    }
    const verdict = validateVerdict(verifyResponse.body, { gate: selected });
    return { gate: selected, subject, challenge, verdict, trace };
}
