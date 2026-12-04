import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  ESMERALDA_GENESIS_HASH,
  EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT,
  GGBP1_ALLOWED_METHODS,
  GGBP1_CONNECT_METHOD,
  GGBP1_FORBIDDEN_METHODS,
  GGBP1_PROOF_FORBIDDEN_METHODS,
  connectGgbp1Wallet,
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  echoedChallengeBytes,
  hexToBytes,
  parseChallengeHex,
  validateProofResult,
  deriveOriginHash,
  gateConfigurationVersion,
  gateIdBytes,
  gateUiMode,
  recordingProvider,
  runGgbp1ProofFlow,
} from "../../web/lab/ggbp1-routing.js";

const ORIGIN = "https://labs-ggbp1.ghostgate.boo";
const HOST = "labs-ggbp1.ghostgate.boo";
const GATE_ID = "ggbp1xtm";
const THRESHOLD = "1000000";
const SUBJECT_KEY = "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42";
const SUBJECT_ID = "00112233445566778899aabbccddeeff";
const NONCE = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
const NOW = 1_800_000_000;
const EXPIRES = NOW + 120;

const gate = Object.freeze({
  gateId: GATE_ID,
  proofMode: "xtm",
  network: 38,
  thresholdRaw: THRESHOLD,
  divisibility: 6,
  symbol: "tXTM",
  resourceAddress: "resource_0101010101010101010101010101010101010101010101010101010101010101",
  activatable: false,
  ggbp1TestAvailable: true,
  sessionsAvailable: false,
});

async function subject(overrides = {}) {
  return {
    protocol: "ggbp1",
    version: 3,
    network: "esmeralda",
    genesisHash: ESMERALDA_GENESIS_HASH,
    originHash: await deriveOriginHash(ORIGIN),
    subjectPublicKey: SUBJECT_KEY,
    commitmentGeneratorFingerprint: EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT,
    ...overrides,
  };
}

function put(bytes, offset, hex) {
  bytes.set(Buffer.from(hex, "hex"), offset);
}

async function challengeBytes({
  gateId = GATE_ID, expiresAt = EXPIRES, threshold = THRESHOLD, subjectKey = SUBJECT_KEY, nonce = NONCE,
} = {}) {
  const bytes = new Uint8Array(223);
  put(bytes, 0, Buffer.from("GGBP1").toString("hex"));
  bytes[5] = 3;
  bytes[6] = 38;
  put(bytes, 7, ESMERALDA_GENESIS_HASH);
  put(bytes, 39, await deriveOriginHash(ORIGIN));
  put(bytes, 71, await gateIdBytes(gateId));
  put(bytes, 87, await gateConfigurationVersion(gateId, threshold, 38));
  put(bytes, 95, SUBJECT_ID);
  put(bytes, 111, subjectKey);
  const view = new DataView(bytes.buffer);
  view.setBigUint64(143, BigInt(threshold), true);
  put(bytes, 151, nonce);
  view.setBigUint64(183, BigInt(expiresAt), true);
  put(bytes, 191, EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT);
  return bytes;
}

async function challengeBody(options = {}) {
  const bytes = await challengeBytes(options);
  return {
    testOnly: true,
    authorized: false,
    session: null,
    gateId: options.gateId || GATE_ID,
    network: 38,
    genesisHash: ESMERALDA_GENESIS_HASH,
    thresholdRaw: options.threshold || THRESHOLD,
    subjectId: SUBJECT_ID,
    challengeHex: bytesToHex(bytes),
    expiresAtUnix: options.expiresAt || EXPIRES,
    commitmentGeneratorFingerprint: EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT,
    note: "test",
  };
}

/**
 * Canonical GGBP1R v3 framing, as upstream `Ggbp1WireProof::to_bytes` writes it:
 * `GGBP1R` ‖ 0x03 ‖ the 217 challenge-field bytes (the challenge WITHOUT its own `GGBP1` ‖ 0x03
 * header) ‖ output count ‖ …. The trailing bytes here are structural filler only; this is not a
 * cryptographic proof and the stubbed bridge verdict below is not a verification.
 */
function wireFor(challenge, { outputs = 1 } = {}) {
  const bytes = new Uint8Array(7 + 217 + 1 + 32);
  bytes.set(Buffer.from("GGBP1R"), 0);
  bytes[6] = 3;
  bytes.set(challenge.subarray(6), 7);
  bytes[224] = outputs;
  return bytes;
}

function proofFor(challenge) {
  return { protocol: "ggbp1", version: 3, response: bytesToBase64Url(wireFor(challenge)) };
}

/** The upstream-generated synthetic vector bound to this Lab's origin, gate and threshold. */
function labVector() {
  const text = readFileSync(
    new URL("../../crates/ghost-gate-ggbp1/tests/vectors/ghost_gate_lab_synthetic.txt", import.meta.url),
    "utf8",
  );
  const fields = Object.fromEntries(
    text.split(/\r?\n/).filter((line) => line && !line.startsWith("#")).map((line) => line.split("=")),
  );
  return { subject: fields.subject, challenge: fields.challenge, response: fields.response };
}

function verdict(overrides = {}) {
  return {
    testOnly: true,
    authorized: false,
    session: null,
    status: "cryptographically_valid_chain_unverified",
    outputHashes: ["aa".repeat(32)],
    thresholdRaw: THRESHOLD,
    chainEvidence: null,
    verifiedTipHash: null,
    verifiedTipHeight: null,
    verifiedAtUnix: NOW,
    note: "test only",
    ...overrides,
  };
}

async function fixture({
  subjectOverrides, challengeOverrides, proof, verdictOverrides, caps, providerOverrides, verify,
} = {}) {
  const subjectValue = await subject(subjectOverrides);
  const challenge = await challengeBody(challengeOverrides);
  const providerCalls = [];
  const apiCalls = [];
  const provider = {
    async request({ method, params }) {
      providerCalls.push({ method, params });
      if (providerOverrides && providerOverrides[method]) {
        if (providerOverrides[method] === "throw") throw { code: 4001, message: "user declined" };
        return providerOverrides[method];
      }
      if (method === "tari_getCapabilities") {
        return caps === undefined
          ? { ggbp1BalanceProof: { protocolVersion: 3, network: "esmeralda", maxOutputs: 16, maxProofBytes: 8192 } }
          : caps;
      }
      if (method === "tari_getBalanceProofSubject") return subjectValue;
      if (method === "tari_requestBalanceProof") {
        if (typeof proof === "function") return proof(params);
        // Like the wallet: echo the challenge it was actually handed, not a captured copy.
        return proof || proofFor(base64UrlToBytes(params.challenge));
      }
      throw { code: 4200, message: "unsupported" };
    },
  };
  const api = async (path, options = {}) => {
    apiCalls.push({ path, options });
    if (path.endsWith("/ggbp1/challenge")) return { ok: true, status: 200, body: challenge };
    if (path.endsWith("/ggbp1/verify")) {
      return verify ? verify(options) : { ok: true, status: 200, body: verdict(verdictOverrides) };
    }
    throw new Error(`unexpected API path ${path}`);
  };
  return { provider, api, providerCalls, apiCalls };
}

test("GGBP-1 gate id and configuration version match the Rust wire derivation", async () => {
  assert.equal(await gateIdBytes(GATE_ID), "a4b1be109c8ee7cbd1383d68e5ac3cb2");
  assert.equal(await gateConfigurationVersion(GATE_ID, THRESHOLD, 38), "1ec03b2cff212a0e");
  assert.equal(
    await deriveOriginHash(ORIGIN),
    "eb378962e5c725177257ca7eeebaa2416c7d9cb999457a825f8e57898cae7932",
  );
});

test("a valid GGBP-1 v3 flow uses exactly the three allowed methods and reports chain-unverified", async () => {
  const f = await fixture();
  const result = await runGgbp1ProofFlow({
    provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW,
  });
  assert.deepEqual(f.providerCalls.map((c) => c.method), GGBP1_ALLOWED_METHODS);
  assert.equal(f.apiCalls.length, 2);
  assert.ok(f.apiCalls[0].path.endsWith("/gate/ggbp1xtm/ggbp1/challenge"));
  assert.ok(f.apiCalls[1].path.endsWith("/gate/ggbp1xtm/ggbp1/verify"));
  assert.equal(result.verdict.status, "cryptographically_valid_chain_unverified");
  assert.match(result.verdict.title, /L1 CHAIN UNVERIFIED/);
  assert.match(result.verdict.body, /did NOT check/);
  assert.match(result.verdict.detail, /authorized=false/);
  assert.doesNotMatch(result.verdict.title, /attested floor/i);
  assert.equal(JSON.parse(f.apiCalls[0].options.body).originHash, await deriveOriginHash(ORIGIN));
});

test("a wallet without GGBP-1 fails closed and never falls back to an L2 shield", async () => {
  const f = await fixture({ caps: { supportsPrivateFees: true, shieldFunds: true } });
  await assert.rejects(
    runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
    (e) => e.code === "unsupported-capability" && /will not fall back/.test(e.message),
  );
  assert.deepEqual(f.providerCalls.map((c) => c.method), ["tari_getCapabilities"]);
  assert.equal(f.apiCalls.length, 0);
  for (const forbidden of GGBP1_FORBIDDEN_METHODS) {
    assert.ok(!f.providerCalls.some((c) => c.method === forbidden));
  }
});

test("a provider without the request surface is refused before any API or wallet action", async () => {
  const f = await fixture();
  await assert.rejects(
    runGgbp1ProofFlow({ provider: {}, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
    (e) => e.code === "unsupported-provider" && /will not fall back/.test(e.message),
  );
  assert.equal(f.apiCalls.length, 0);
  assert.equal(f.providerCalls.length, 0);
});

test("the recorder refuses every forbidden proof-path method before it reaches the wallet", async () => {
  for (const method of GGBP1_PROOF_FORBIDDEN_METHODS) {
    const f = await fixture();
    const recorder = recordingProvider(f.provider);
    await assert.rejects(
      recorder.request(method, { kind: "shield" }),
      (e) => e.code === "forbidden-wallet-method" && /refusing wallet method/.test(e.message),
    );
    assert.equal(f.providerCalls.length, 0, `${method} must not reach the wallet`);
  }
});

test("the explicit connection preflight asks only for an account and returns it", async () => {
  const calls = [];
  const trace = [];
  const provider = {
    async request({ method }) {
      calls.push(method);
      return ["otl_1a2b3c4d5e6f"];
    },
  };
  const result = await connectGgbp1Wallet({ provider, trace });
  assert.deepEqual(calls, [GGBP1_CONNECT_METHOD]);
  assert.deepEqual(trace.map((entry) => entry.method), [GGBP1_CONNECT_METHOD]);
  assert.equal(result.address, "otl_1a2b3c4d5e6f");
  assert.deepEqual(result.accounts, ["otl_1a2b3c4d5e6f"]);
});

test("a declined connection is reported once, with no proof or fallback call", async () => {
  const calls = [];
  const trace = [];
  const provider = {
    async request({ method }) {
      calls.push(method);
      throw Object.assign(new Error("user declined"), { code: 4001 });
    },
  };
  await assert.rejects(
    connectGgbp1Wallet({ provider, trace }),
    (e) => e.code === "connection-refused" && e.detail.providerCode === 4001,
  );
  assert.deepEqual(calls, [GGBP1_CONNECT_METHOD]);
  assert.deepEqual(trace.map((entry) => entry.method), [GGBP1_CONNECT_METHOD]);
});

test("a connection answer without an account fails closed", async () => {
  for (const answer of [[], [""], null, {}]) {
    const trace = [];
    await assert.rejects(
      connectGgbp1Wallet({ provider: { async request() { return answer; } }, trace }),
      (e) => e.code === "no-account",
    );
    assert.deepEqual(trace.map((entry) => entry.method), [GGBP1_CONNECT_METHOD]);
  }
});

test("the proof recorder still refuses the connection method after Connect", async () => {
  const f = await fixture();
  const recorder = recordingProvider(f.provider);
  await assert.rejects(
    recorder.request(GGBP1_CONNECT_METHOD),
    (e) => e.code === "forbidden-wallet-method",
  );
  assert.equal(f.providerCalls.length, 0);
});

test("an account change between proof steps aborts before the next wallet call", async () => {
  const f = await fixture();
  let active = true;
  const provider = {
    async request(args) {
      const result = await f.provider.request(args);
      if (args.method === "tari_getCapabilities") active = false;
      return result;
    },
  };
  await assert.rejects(
    runGgbp1ProofFlow({
      provider,
      gate,
      api: f.api,
      origin: ORIGIN,
      nowSeconds: NOW,
      guard: async () => {
        if (!active) throw Object.assign(new Error("account changed"), { code: "connection-lost" });
      },
    }),
    (e) => e.code === "connection-lost",
  );
  assert.deepEqual(f.providerCalls.map((c) => c.method), ["tari_getCapabilities"]);
  assert.equal(f.apiCalls.length, 0);
});


test("the wrong L1 network, genesis, origin or fingerprint is rejected before a challenge is requested", async () => {
  const cases = [
    [{ network: "mainnet" }, "wrong-network"],
    [{ genesisHash: "00".repeat(32) }, "wrong-genesis"],
    [{ originHash: "11".repeat(32) }, "wrong-origin"],
    [{ commitmentGeneratorFingerprint: "22".repeat(32) }, "wrong-fingerprint"],
  ];
  for (const [overrides, code] of cases) {
    const f = await fixture({ subjectOverrides: overrides });
    await assert.rejects(
      runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
      (e) => e.code === code,
      `expected ${code}`,
    );
    assert.ok(!f.providerCalls.some((c) => c.method === "tari_requestBalanceProof"));
    assert.equal(f.apiCalls.length, 0);
  }
});

test("a non-XTM or non-test gate cannot enter the GGBP-1 flow", async () => {
  for (const wrong of [
    { proofMode: "credential", ggbp1TestAvailable: false },
    { proofMode: "xtm", ggbp1TestAvailable: false },
    { proofMode: "xtm", ggbp1TestAvailable: true, network: 0 },
    { proofMode: "xtm", ggbp1TestAvailable: true, activatable: true },
  ]) {
    const f = await fixture();
    await assert.rejects(
      runGgbp1ProofFlow({ provider: f.provider, gate: { ...gate, ...wrong }, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
      (e) => ["wrong-gate", "wrong-network"].includes(e.code),
    );
    assert.equal(f.providerCalls.length, 0);
    assert.equal(f.apiCalls.length, 0);
  }
});

test("a challenge for another gate, threshold or origin is rejected before proof generation", async () => {
  const cases = [
    [{ gateId: "other" }, "wrong-gate"],
    [{ threshold: "999999" }, "wrong-gate"],
  ];
  for (const [overrides, code] of cases) {
    const f = await fixture({ challengeOverrides: overrides });
    await assert.rejects(
      runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
      (e) => e.code === code,
    );
    assert.ok(!f.providerCalls.some((c) => c.method === "tari_requestBalanceProof"));
  }
});

test("an expired challenge is refused before proof generation", async () => {
  const f = await fixture();
  await assert.rejects(
    runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: EXPIRES + 1 }),
    (e) => e.code === "expired-challenge",
  );
  assert.ok(!f.providerCalls.some((c) => c.method === "tari_requestBalanceProof"));
});

test("an L2 shield result or a substituted challenge echo is not accepted as an L1 proof", async () => {
  const l2 = await fixture({ proof: { transactionId: "tx", substateId: "utxo_" + "a".repeat(128) } });
  await assert.rejects(
    runGgbp1ProofFlow({ provider: l2.provider, gate, api: l2.api, origin: ORIGIN, nowSeconds: NOW }),
    (e) => e.code === "bad-proof" && /not a GGBP-1 v3 response/.test(e.message),
  );
  assert.equal(l2.apiCalls.length, 1, "the L2 artifact must not reach the verify route");

  const substituted = wireFor(await challengeBytes());
  substituted[100] ^= 0xff;
  const f = await fixture({ proof: { protocol: "ggbp1", version: 3, response: bytesToBase64Url(substituted) } });
  await assert.rejects(
    runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
    (e) => e.code === "bad-proof" && /different challenge/.test(e.message),
  );
  assert.equal(f.apiCalls.length, 1);
});

// ---------------------------------------------------------------------------------------------
// GGBP1R v3 challenge echo (real-wallet regression, 2026-12-03).
//
// Tari Universe returned a canonical GGBP1R v3 response and the Lab reported "echoes a different
// challenge" before POST /verify. The Lab compared response bytes [7, 230) with the full 223-byte
// challenge, but the wire format embeds only the 217 challenge-field bytes after `GGBP1R` ‖ 0x03.

test("an upstream-encoded GGBP1R v3 response for this Lab is accepted and forwarded byte-for-byte", async () => {
  const v = labVector();
  // The Lab's own challenge construction is byte-identical to Rust encode_challenge.
  assert.equal(bytesToHex(await challengeBytes({ subjectKey: v.subject })), v.challenge);
  const issued = hexToBytes(v.challenge);
  const response = hexToBytes(v.response);
  assert.equal(issued.length, 223);
  assert.equal(Buffer.from(response.subarray(0, 7)).toString("latin1"), "GGBP1R\x03");
  assert.equal(Buffer.from(issued.subarray(0, 6)).toString("latin1"), "GGBP1\x03");
  // The structure the old validator got wrong: the echo is the 217-byte body, then the count.
  assert.equal(bytesToHex(response.subarray(7, 224)), bytesToHex(issued.subarray(6)));
  assert.equal(response[224], 1);
  assert.notEqual(bytesToHex(response.subarray(7, 230)), v.challenge);
  assert.equal(bytesToHex(echoedChallengeBytes(response)), v.challenge);

  const f = await fixture({
    subjectOverrides: { subjectPublicKey: v.subject },
    challengeOverrides: { subjectKey: v.subject },
    proof: (params) => {
      // The wallet was handed exactly the issued 223 bytes, base64url without padding.
      assert.equal(bytesToHex(base64UrlToBytes(params.challenge)), v.challenge);
      assert.doesNotMatch(params.challenge, /[=+/]/);
      return { protocol: "ggbp1", version: 3, response: bytesToBase64Url(response) };
    },
  });
  const result = await runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW });
  assert.equal(f.apiCalls.length, 2);
  assert.equal(JSON.parse(f.apiCalls[1].options.body).responseHex, v.response);
  // The frontend only checked structure; the stubbed bridge verdict stays non-authorizing.
  assert.equal(result.verdict.status, "cryptographically_valid_chain_unverified");
  assert.match(result.verdict.detail, /authorized=false · session=null/);
});

test("the GGBP1R echo is compared as decoded bytes, whatever the transport representation", async () => {
  const issued = await challengeBytes();
  const wire = wireFor(issued);
  const unpadded = bytesToBase64Url(wire);
  const padded = unpadded + "=".repeat((4 - (unpadded.length % 4)) % 4);
  assert.notEqual(unpadded, padded, "the fixture must exercise padding");
  const results = [unpadded, padded].map((response) =>
    validateProofResult({ protocol: "ggbp1", version: 3, response }, { challengeBytes: issued }).responseHex);
  assert.equal(results[0], bytesToHex(wire));
  assert.equal(results[1], bytesToHex(wire));

  // An upper-case challenge hex from the bridge yields the same bytes for the wallet and the echo.
  const upper = await fixture();
  const body = await challengeBody();
  const api = async (path, options) => path.endsWith("/ggbp1/challenge")
    ? { ok: true, status: 200, body: { ...body, challengeHex: body.challengeHex.toUpperCase() } }
    : upper.api(path, options);
  await runGgbp1ProofFlow({ provider: upper.provider, gate, api, origin: ORIGIN, nowSeconds: NOW });
  const sent = upper.providerCalls.find((c) => c.method === "tari_requestBalanceProof");
  assert.equal(bytesToHex(base64UrlToBytes(sent.params.challenge)), bytesToHex(issued));

  for (const malformed of ["*" + unpadded.slice(1), unpadded.slice(0, -1) + "!", "A"]) {
    assert.throws(
      () => validateProofResult({ protocol: "ggbp1", version: 3, response: malformed }, { challengeBytes: issued }),
      (e) => e.code === "bad-base64url",
    );
  }
});

test("a corrupted echo in any challenge field is refused and names only the field", async () => {
  const issued = await challengeBytes();
  const fields = [
    ["network", 6], ["genesis", 7], ["origin", 39], ["gate id", 71], ["gate configuration version", 87],
    ["subject id", 95], ["subject key", 111], ["threshold", 143], ["nonce", 151], ["expiry", 183],
    ["commitment-generator fingerprint", 191], ["commitment-generator fingerprint", 222],
  ];
  for (const [field, challengeOffset] of fields) {
    const wire = wireFor(issued);
    wire[7 + challengeOffset - 6] ^= 0x01;
    const f = await fixture({ proof: { protocol: "ggbp1", version: 3, response: bytesToBase64Url(wire) } });
    await assert.rejects(
      runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
      (e) => e.code === "bad-proof"
        && e.message === `the wallet's GGBP-1 response echoes a different challenge (first difference: ${field})`
        && e.detail.firstMismatchOffset === challengeOffset
        && e.detail.echoedChallengeBytes === 223 && e.detail.issuedChallengeBytes === 223
        && !/[0-9a-f]{16}/.test(JSON.stringify(e.detail)),
      `a flipped ${field} byte must be refused`,
    );
    assert.equal(f.apiCalls.length, 1, `${field}: the response must not reach /verify`);
  }
});

test("a response for a different nonce, origin, genesis, gate, threshold or subject is refused", async () => {
  const issued = await challengeBytes();
  const other = (mutate) => { const c = Uint8Array.from(issued); mutate(c); return c; };
  const cases = [
    ["nonce", await challengeBytes({ nonce: "01".repeat(32) })],
    ["origin", other((c) => put(c, 39, "11".repeat(32)))],
    ["genesis", other((c) => put(c, 7, "00".repeat(32)))],
    ["gate id", await challengeBytes({ gateId: "ggbp1lab" })],
    ["gate configuration version", await challengeBytes({ threshold: "2000000" })],
    ["subject key", await challengeBytes({ subjectKey: "22".repeat(32) })],
  ];
  for (const [field, foreign] of cases) {
    const f = await fixture({ proof: proofFor(foreign) });
    await assert.rejects(
      runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
      (e) => e.code === "bad-proof" && e.detail.field === field,
      `a ${field} mismatch must be refused`,
    );
    assert.equal(f.apiCalls.length, 1);
  }
  // A threshold-only change (same gate configuration version) is still caught at its own field.
  const thresholdOnly = other((c) => new DataView(c.buffer).setBigUint64(143, 2_000_000n, true));
  assert.throws(
    () => validateProofResult(proofFor(thresholdOnly), { challengeBytes: issued }),
    (e) => e.code === "bad-proof" && e.detail.field === "threshold",
  );
});

test("the old full-challenge echo layout is not accepted as an alternative framing", async () => {
  const issued = await challengeBytes();
  const legacy = new Uint8Array(7 + 223 + 1 + 32);
  legacy.set(Buffer.from("GGBP1R"), 0);
  legacy[6] = 3;
  legacy.set(issued, 7);
  legacy[230] = 1;
  assert.throws(
    () => validateProofResult({ protocol: "ggbp1", version: 3, response: bytesToBase64Url(legacy) }, { challengeBytes: issued }),
    (e) => e.code === "bad-proof" && e.detail.field === "network" && e.detail.firstMismatchOffset === 6,
  );
});

test("the wrong protocol, version, wire magic or a truncated echo is refused", async () => {
  const issued = await challengeBytes();
  const good = wireFor(issued);
  const encode = (bytes) => bytesToBase64Url(bytes);
  const variants = [
    [{ protocol: "ggbp2", version: 3, response: encode(good) }, /not a GGBP-1 v3 response/],
    [{ protocol: "ggbp1", version: 2, response: encode(good) }, /not a GGBP-1 v3 response/],
    [{ protocol: "ggbp1", version: 3, response: "" }, /no GGBP-1 response string/],
    [{ protocol: "ggbp1", version: 3, response: encode(good.subarray(0, 224)) }, /too short/],
    [{ protocol: "ggbp1", version: 3, response: encode(Uint8Array.from(good, (b, i) => (i === 6 ? 2 : b))) }, /wire version 3/],
    [{ protocol: "ggbp1", version: 3, response: encode(Uint8Array.from(good, (b, i) => (i === 5 ? 0x58 : b))) }, /wire magic/],
  ];
  for (const [result, message] of variants) {
    assert.throws(
      () => validateProofResult(result, { challengeBytes: issued }),
      (e) => e.code === "bad-proof" && message.test(e.message),
    );
  }
});

test("the echo check cannot be skipped by omitting the issued challenge", async () => {
  const wire = proofFor(await challengeBytes());
  for (const challengeBytesValue of [undefined, null, new Uint8Array(222), "00".repeat(223)]) {
    assert.throws(
      () => validateProofResult(wire, { challengeBytes: challengeBytesValue }),
      (e) => e.code === "bad-challenge",
    );
  }
  assert.throws(() => validateProofResult(wire), (e) => e.code === "bad-challenge");
});

test("an expiry during the wallet prompt or a replayed response is refused by the bridge and never shown as success", async () => {
  // The bridge's Ggbp1ServerError strings; it maps all of these to 409.
  for (const [status, error] of [
    [409, "the challenge is expired"],
    [409, "the challenge has already been redeemed"],
    [409, "another request is already redeeming this challenge"],
    [409, "the response does not match a currently issued challenge"],
  ]) {
    const f = await fixture({ verify: () => ({ ok: false, status, body: { error } }) });
    await assert.rejects(
      runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
      (e) => e.code === "verify-refused" && e.message === error,
    );
    assert.equal(f.apiCalls.length, 2);
  }
});

test("concurrent flows each check the echo against their own issued challenge", async () => {
  const nonces = ["aa".repeat(32), "bb".repeat(32)];
  const bodies = await Promise.all(nonces.map((nonce) => challengeBody({ nonce })));
  const bytes = await Promise.all(nonces.map((nonce) => challengeBytes({ nonce })));
  let issued = 0;
  const verified = [];
  const base = await fixture();
  const api = async (path, options) => {
    if (path.endsWith("/ggbp1/challenge")) return { ok: true, status: 200, body: bodies[issued++] };
    verified.push(JSON.parse(options.body).responseHex);
    return { ok: true, status: 200, body: verdict() };
  };
  // Honest wallet: both concurrent flows succeed, each with its own challenge.
  await Promise.all([0, 1].map(() =>
    runGgbp1ProofFlow({ provider: base.provider, gate, api, origin: ORIGIN, nowSeconds: NOW })));
  assert.deepEqual(new Set(verified), new Set(bytes.map((b) => bytesToHex(wireFor(b)))));

  // A wallet that answers one flow with the other flow's challenge is refused at the nonce.
  issued = 0;
  verified.length = 0;
  const crossed = {
    async request({ method, params }) {
      if (method !== "tari_requestBalanceProof") return base.provider.request({ method, params });
      const received = bytesToHex(base64UrlToBytes(params.challenge));
      const swapped = received === bytesToHex(bytes[0]) ? bytes[1] : bytes[0];
      return proofFor(swapped);
    },
  };
  const outcomes = await Promise.allSettled([0, 1].map(() =>
    runGgbp1ProofFlow({ provider: crossed, gate, api, origin: ORIGIN, nowSeconds: NOW })));
  for (const outcome of outcomes) {
    assert.equal(outcome.status, "rejected");
    assert.equal(outcome.reason.code, "bad-proof");
    assert.equal(outcome.reason.detail.field, "nonce");
  }
  assert.equal(verified.length, 0);
});

test("the challenge parser reads the canonical 223-byte layout of the upstream vector", () => {
  const v = labVector();
  const fields = parseChallengeHex(v.challenge);
  assert.equal(fields.magic, Buffer.from("GGBP1").toString("hex"));
  assert.equal(fields.version, 3);
  assert.equal(fields.network, 0x26);
  assert.equal(fields.genesisHash, ESMERALDA_GENESIS_HASH);
  assert.equal(fields.threshold, 1_000_000n);
  assert.equal(fields.nonce, NONCE);
  assert.equal(fields.expiresAt, BigInt(EXPIRES));
  assert.equal(fields.subjectPublicKey, v.subject);
  assert.equal(fields.fingerprint, EXPECTED_COMMITMENT_GENERATOR_FINGERPRINT);
});

test("an authorizing or session-bearing verdict is refused, not displayed", async () => {
  for (const wrong of [
    { authorized: true },
    { session: "session-token" },
    { testOnly: false },
    { status: "accepted" },
    { status: "cryptographically_valid_chain_unverified", chainEvidence: "some-chain" },
  ]) {
    const f = await fixture({ verdictOverrides: wrong });
    await assert.rejects(
      runGgbp1ProofFlow({ provider: f.provider, gate, api: f.api, origin: ORIGIN, nowSeconds: NOW }),
      (e) => ["unsafe-verdict", "bad-verdict"].includes(e.code),
    );
  }
});

test("UI routing makes the L1 host show only the GGBP-1 path", () => {
  const l2Trap = {
    gateId: "ggbp1lab", proofMode: "credential", network: 38, symbol: "tXTM",
    activatable: true, ggbp1TestAvailable: false,
  };
  const mainnetL2 = {
    gateId: "crypt", proofMode: "credential", network: 0, symbol: "tTARI",
    activatable: true, ggbp1TestAvailable: false,
  };
  assert.equal(gateUiMode(gate, HOST), "ggbp1");
  assert.equal(gateUiMode(l2Trap, HOST), "l1-blocked");
  assert.equal(gateUiMode({ ...l2Trap, symbol: "tTARI" }, HOST), "l1-blocked");
  assert.equal(gateUiMode(mainnetL2, HOST), "l2");
  assert.equal(gateUiMode({ ...gate, ggbp1TestAvailable: false, activatable: false }, HOST), "blocked");
});

test("the Lab wires the strict module and hard-guards the L2 handlers", () => {
  const lab = readFileSync(new URL("../../web/lab/lab.js", import.meta.url), "utf8");
  const index = readFileSync(new URL("../../web/lab/index.html", import.meta.url), "utf8");
  const routing = readFileSync(new URL("../../web/lab/ggbp1-routing.js", import.meta.url), "utf8");
  const provider = readFileSync(new URL("../../web/js/ghost/provider.js", import.meta.url), "utf8");
  assert.match(lab, /import \{ connectGgbp1Wallet, gateUiMode, runGgbp1ProofFlow \} from "\/lab\/ggbp1-routing\.js";/);
  assert.match(lab, /async function prove\(\)[\s\S]*gateUiMode\(gate, location\.hostname\) !== "l2"/);
  assert.match(lab, /async function proveCredential\(gate[\s\S]*Refusing L2 credential work for an L1 GGBP-1 gate/);
  assert.match(lab, /async function resumeProof\(\)[\s\S]*Resuming is an L2 credential operation/);
  assert.match(lab, /function renderGateModeVisibility\(gate\)/);
  assert.match(lab, /const ggbp1 = gates\.find\(\(g\) => g\.ggbp1TestAvailable === true && g\.proofMode === "xtm"\)/);
  assert.match(index, /id="ggbp1-connect"/);
  assert.match(index, /id="ggbp1-start"[^>]*disabled/);
  assert.match(lab, /ggbp1Connect\.onclick = connectGgbp1WalletFromUi/);
  assert.match(lab, /async function connectGgbp1WalletFromUi\(\)[\s\S]*connectGgbp1Wallet\(\{ provider: window\.tari \}\)/);
  assert.match(lab, /if \(!state\.ggbp1Connection\.connected\) \{[\s\S]*CONNECT WALLET FIRST/);
  assert.match(lab, /guard: ggbp1ConnectionGuard\(expectedAddress\)/);
  for (const forbidden of GGBP1_FORBIDDEN_METHODS) {
    assert.doesNotMatch(routing, new RegExp(`\\.request\\(\\s*["']${forbidden}["']`));
  }
  assert.match(routing, /ALLOWED_METHODS\.includes\(method\)/);
  assert.match(provider, /tari_createTransactionRequest/);
});
