/**
 * Browser regression harness for the hosted GGBP-1 L1 Lab.
 *
 * It drives the real staged page in headless Edge over CDP, with a RECORDING mock
 * `window.tari` injected before page load. The mock implements only the GGBP-1
 * discovery/balance-proof surface; every transaction or L2 ownership method is
 * recorded and rejected. The real bridge issues the challenge; the verify response
 * is stubbed locally so the UI's non-authorizing rendering can be asserted without
 * generating real cryptographic proof material.
 *
 * Usage: node cdp-ggbp1-check.mjs <cdp-port> [lab-url]
 */

const PORT = process.argv[2] || process.env.CDP_PORT;
const LAB = process.argv[3] || "https://labs-ggbp1.ghostgate.boo/lab";
const ORIGIN = "https://labs-ggbp1.ghostgate.boo";
const GENESIS = "3c3681ad318eb54ca3f3e8aed79d3d207d94a5291aec84ba1a0b628633db3621";
const FINGERPRINT = "fc58a9e61d534716c69eac3ad05769abd14db82fffeab32a06ef905a604a0a49";
const ORIGIN_HASH = "eb378962e5c725177257ca7eeebaa2416c7d9cb999457a825f8e57898cae7932";
const SUBJECT_KEY = "bce83f8ba5dd2fa572864c24ba1810f9522bc6004afe95877ac73241cafdab42";
const FORBIDDEN = [
  "tari_requestAccounts",
  "tari_createTransactionRequest",
  "tari_submitTransactionRequest",
  "tari_signAndSubmitTransaction",
  "tari_signOwnershipChallenge",
];
if (!PORT) throw new Error("usage: node cdp-ggbp1-check.mjs <cdp-port> [lab-url]");

let ws;
let nextId = 1;
const pending = new Map();
const consoleErrors = [];
const passed = [];
const failed = [];

function check(label, ok, detail = "") {
  (ok ? passed : failed).push(label);
  console.log(`  ${ok ? "ok  " : "FAIL"} ${label.padEnd(64)} ${detail}`);
}

function send(method, params = {}) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
}

async function evaluate(expression, awaitPromise = false) {
  const result = await send("Runtime.evaluate", {
    expression,
    returnByValue: true,
    awaitPromise,
    userGesture: true,
  });
  if (result.exceptionDetails) {
    throw new Error(`page threw: ${JSON.stringify(result.exceptionDetails).slice(0, 400)}`);
  }
  return result.result?.value;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const WIRE_MAGIC_HEX = Buffer.from("GGBP1R").toString("hex");

const MOCK = `
(() => {
  const scenario = new URL(location.href).searchParams.get("scenario") || "valid";
  const originHash = ${JSON.stringify(ORIGIN_HASH)};
  const subjectKey = ${JSON.stringify(SUBJECT_KEY)};
  const genesis = ${JSON.stringify(GENESIS)};
  const fingerprint = ${JSON.stringify(FINGERPRINT)};
  const forbidden = ${JSON.stringify(FORBIDDEN)};

  window.__ggWalletCalls = [];
  window.__ggFetch = [];
  window.__ggScenario = scenario;

  function b64url(bytes) {
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
  }
  function fromB64url(value) {
    const s = String(value || "").replace(/-/g, "+").replace(/_/g, "/");
    let padded = s;
    while (padded.length % 4) padded += "=";
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out;
  }
  function subject(overrides) {
    return {
      protocol: "ggbp1",
      version: 3,
      network: "esmeralda",
      genesisHash: genesis,
      originHash,
      subjectPublicKey: subjectKey,
      commitmentGeneratorFingerprint: fingerprint,
      ...(overrides || {}),
    };
  }

  window.tari = {
    isTariWallet: true,
    request(args) {
      const method = args && args.method;
      const params = (args && args.params) || null;
      window.__ggWalletCalls.push({ method, params });
      if (method === "tari_getCapabilities") {
        if (scenario === "no-capability") return Promise.resolve({ shieldFunds: true });
        if (scenario === "wrong-network") {
          return Promise.resolve({
            ggbp1BalanceProof: { protocolVersion: 3, network: "mainnet", maxOutputs: 16, maxProofBytes: 8192 },
          });
        }
        return Promise.resolve({
          ggbp1BalanceProof: { protocolVersion: 3, network: "esmeralda", maxOutputs: 16, maxProofBytes: 8192 },
        });
      }
      if (method === "tari_getBalanceProofSubject") {
        if (scenario === "wrong-origin") return Promise.resolve(subject({ originHash: "11".repeat(32) }));
        return Promise.resolve(subject());
      }
      if (method === "tari_requestBalanceProof") {
        if (scenario === "l2-proof") {
          return Promise.resolve({ transactionId: "f88f3bb53f070d7e6bd1928b079d615c8f266532ccb03849b18efa08be91af11" });
        }
        const challenge = fromB64url(params && params.challenge);
        const response = new Uint8Array(6 + 1 + challenge.length + 1);
        response.set(new TextEncoder().encode("GGBP1R"), 0);
        response[6] = 3;
        response.set(challenge, 7);
        return Promise.resolve({ protocol: "ggbp1", version: 3, response: b64url(response) });
      }
      if (forbidden.includes(method)) {
        return Promise.reject(Object.assign(new Error("mock: forbidden wallet method " + method), { code: 4001 }));
      }
      return Promise.reject(Object.assign(new Error("mock: unsupported " + method), { code: 4200 }));
    },
  };

  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : (input && input.url) || "";
    const method = String((init && init.method) || (input && input.method) || "GET").toUpperCase();
    window.__ggFetch.push({ method, url, body: (init && init.body) || null });
    if (method === "POST" && /\\/ggbp1\\/challenge$/.test(url)) {
      const response = await realFetch(input, init);
      try { window.__ggChallengeBody = await response.clone().json(); } catch { /* non-JSON is a failure */ }
      return response;
    }
    if (method === "POST" && /\\/ggbp1\\/verify$/.test(url)) {
      const verdict = {
        testOnly: true,
        authorized: scenario === "unsafe-verdict",
        session: scenario === "unsafe-verdict" ? "forbidden-session" : null,
        status: "cryptographically_valid_chain_unverified",
        outputHashes: ["aa".repeat(32)],
        thresholdRaw: "1000000",
        chainEvidence: null,
        verifiedTipHash: null,
        verifiedTipHeight: null,
        verifiedAtUnix: Math.floor(Date.now() / 1000),
        note: "browser mock verdict; no wallet transaction",
      };
      return new Response(JSON.stringify(verdict), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    return realFetch(input, init);
  };

  window.dispatchEvent(new Event("tari#initialized"));
})();
`;

async function connect() {
  const targets = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json();
  const page = targets.find((target) => target.type === "page");
  if (!page) throw new Error("no page target to drive");
  ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    ws.addEventListener("open", resolve, { once: true });
    ws.addEventListener("error", reject, { once: true });
  });
  ws.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      message.error ? reject(new Error(JSON.stringify(message.error))) : resolve(message.result || {});
      return;
    }
    if (message.method === "Runtime.consoleAPICalled" && message.params.type === "error") {
      consoleErrors.push(message.params.args.map((arg) => arg.value ?? arg.description ?? "").join(" "));
    }
    if (message.method === "Runtime.exceptionThrown") {
      consoleErrors.push(message.params.exceptionDetails?.exception?.description || "exception");
    }
  });
  await send("Page.enable");
  await send("Runtime.enable");
}

async function loadScenario(scenario) {
  const url = `${LAB}?scenario=${encodeURIComponent(scenario)}`;
  await send("Page.navigate", { url });
  for (let i = 0; i < 80; i++) {
    const ready = await evaluate(`(() => {
      const gate = document.getElementById("gate-select");
      const card = document.getElementById("ggbp1-card");
      const start = document.getElementById("ggbp1-start");
      return !!gate && !!card && !!start && gate.value === "ggbp1xtm" && !card.hidden;
    })()`).catch(() => false);
    if (ready) break;
    await sleep(250);
  }
  await sleep(400);
}

async function clickAndWait() {
  await evaluate(`document.getElementById("ggbp1-start").click()`);
  for (let i = 0; i < 80; i++) {
    const outcome = await evaluate(`(() => {
      const panel = document.getElementById("ggbp1-outcome");
      if (!panel || panel.hidden) return null;
      return {
        title: document.getElementById("ggbp1-outcome-title").textContent,
        body: document.getElementById("ggbp1-outcome-body").textContent,
        detail: document.getElementById("ggbp1-outcome-detail").textContent,
      };
    })()`);
    if (outcome && outcome.title) return outcome;
    await sleep(250);
  }
  return null;
}

async function state() {
  return evaluate(`({
    calls: window.__ggWalletCalls.map((call) => call.method),
    fetches: window.__ggFetch.map((entry) => entry.method + " " + entry.url.replace(location.origin, "")),
    challenge: window.__ggChallengeBody || null,
    challengePost: (window.__ggFetch.find((entry) => /\\/ggbp1\\/challenge$/.test(entry.url)) || {}).body || null,
    verifyPost: (window.__ggFetch.find((entry) => /\\/ggbp1\\/verify$/.test(entry.url)) || {}).body || null,
    gate: document.getElementById("gate-select") ? document.getElementById("gate-select").value : null,
    gateOptions: document.getElementById("gate-select") ? [...document.getElementById("gate-select").options].map((o) => o.value) : [],
    cardHidden: document.getElementById("ggbp1-card") ? document.getElementById("ggbp1-card").hidden : null,
    note: document.getElementById("ggbp1-note") ? document.getElementById("ggbp1-note").textContent : "",
  })`);
}

function onlyAllowedCalls(calls) {
  return calls.every((method) => ["tari_getCapabilities", "tari_getBalanceProofSubject", "tari_requestBalanceProof"].includes(method));
}

function noForbidden(calls) {
  return !calls.some((method) => FORBIDDEN.includes(method));
}

async function main() {
  await connect();
  await send("Page.addScriptToEvaluateOnNewDocument", { source: MOCK });

  console.log("\n== A. valid ggbp1xtm flow ==");
  await loadScenario("valid");
  const before = await state();
  check("only ggbp1xtm is offered", JSON.stringify(before.gateOptions) === JSON.stringify(["ggbp1xtm"]), before.gateOptions.join(","));
  check("GGBP-1 test card is visible", before.cardHidden === false, `hidden=${before.cardHidden}`);
  check("card names the GGBP-1-only boundary", /does not shield, spend or submit/.test(before.note));
  check("no wallet method is called before the user clicks", before.calls.length === 0, before.calls.join(","));

  const outcome = await clickAndWait();
  const after = await state();
  check("outcome renders", !!outcome, outcome ? outcome.title : "no outcome");
  check("outcome is explicitly chain-unverified", !!outcome && /L1 CHAIN UNVERIFIED/.test(outcome.title), outcome ? outcome.title : "");
  check("outcome is explicitly non-authorizing", !!outcome && /authorized=false/.test(outcome.detail) && /session=null/.test(outcome.detail), outcome ? outcome.detail : "");
  check("outcome gives no access grant", !!outcome && !/ACCESS GRANTED/i.test(`${outcome.title} ${outcome.body}`));
  check("wallet calls are exactly capabilities -> subject -> balance proof",
    JSON.stringify(after.calls) === JSON.stringify(["tari_getCapabilities", "tari_getBalanceProofSubject", "tari_requestBalanceProof"]),
    after.calls.join(" -> "));
  check("no forbidden wallet method is reachable", noForbidden(after.calls), after.calls.join(","));
  check("no L2 credential/prove path is used",
    !after.fetches.some((entry) => /\/gate\/ggbp1lab\/(credential|prove|challenge)/.test(entry))
      && !after.fetches.some((entry) => /\/gate\/ggbp1xtm\/(credential|prove)/.test(entry))
      && !after.fetches.some((entry) => /\/proof\//.test(entry)),
    after.fetches.join(" | "));
  check("challenge and verify are the only GGBP-1 posts",
    after.fetches.filter((entry) => entry.startsWith("POST ")).every((entry) => /\/gate\/ggbp1xtm\/ggbp1\/(challenge|verify)$/.test(entry)),
    after.fetches.filter((entry) => entry.startsWith("POST ")).join(" | "));
  const challengePost = after.challengePost ? JSON.parse(after.challengePost) : null;
  check("challenge request uses the deployed origin hash", !!challengePost && challengePost.originHash === ORIGIN_HASH, challengePost ? challengePost.originHash : "no body");
  check("challenge request uses the wallet subject key", !!challengePost && challengePost.subjectPublicKey === SUBJECT_KEY, challengePost ? challengePost.subjectPublicKey : "no body");
  check("bridge issued a 223-byte challenge", !!after.challenge && String(after.challenge.challengeHex || "").length === 446, after.challenge ? `${String(after.challenge.challengeHex).length / 2} bytes` : "no challenge");
  check("challenge is Esmeralda and matches genesis/origin",
    !!after.challenge && Number(after.challenge.network) === 38 && after.challenge.genesisHash === GENESIS
      && String(after.challenge.challengeHex).slice(78, 142) === ORIGIN_HASH,
    after.challenge ? `network=${after.challenge.network}` : "no challenge");
  const verifyPost = after.verifyPost ? JSON.parse(after.verifyPost) : null;
  const expectedEcho = after.challenge ? String(after.challenge.challengeHex).slice(14) : "";
  check("wallet response is submitted with the GGBP1R wire magic and the exact challenge echo",
    !!verifyPost && String(verifyPost.responseHex).startsWith(WIRE_MAGIC_HEX + "03")
      && String(verifyPost.responseHex).includes(expectedEcho),
    verifyPost ? String(verifyPost.responseHex).slice(0, 16) : "no verify body");

  console.log("\n== B. missing capability fails closed ==");
  await loadScenario("no-capability");
  const noCap = await clickAndWait();
  const noCapState = await state();
  check("missing GGBP-1 capability is named", !!noCap && /GGBP-1 NOT AVAILABLE/.test(noCap.title), noCap ? noCap.title : "no outcome");
  check("missing capability calls only tari_getCapabilities", JSON.stringify(noCapState.calls) === JSON.stringify(["tari_getCapabilities"]), noCapState.calls.join(","));
  check("missing capability makes no API request", noCapState.fetches.filter((entry) => entry.startsWith("POST ")).length === 0, noCapState.fetches.join(" | "));

  console.log("\n== C. wrong network fails closed ==");
  await loadScenario("wrong-network");
  const wrongNet = await clickAndWait();
  const wrongNetState = await state();
  check("wrong-network wallet is refused", !!wrongNet && /WRONG NETWORK/.test(wrongNet.title), wrongNet ? wrongNet.title : "no outcome");
  check("wrong network never asks for a subject or proof", !wrongNetState.calls.includes("tari_getBalanceProofSubject") && !wrongNetState.calls.includes("tari_requestBalanceProof"), wrongNetState.calls.join(","));

  console.log("\n== D. wrong origin fails closed ==");
  await loadScenario("wrong-origin");
  const wrongOrigin = await clickAndWait();
  const wrongOriginState = await state();
  check("wrong origin is refused", !!wrongOrigin && /ORIGIN MISMATCH/.test(wrongOrigin.title), wrongOrigin ? wrongOrigin.title : "no outcome");
  check("wrong origin never requests a proof", !wrongOriginState.calls.includes("tari_requestBalanceProof"), wrongOriginState.calls.join(","));

  console.log("\n== E. L2 artifact cannot become an L1 proof ==");
  await loadScenario("l2-proof");
  const l2 = await clickAndWait();
  const l2State = await state();
  check("L2 transaction artifact is refused as a wallet response", !!l2 && /MALFORMED WALLET RESPONSE/.test(l2.title), l2 ? l2.title : "no outcome");
  check("L2 artifact never reaches the verify route", !l2State.fetches.some((entry) => /\/ggbp1\/verify$/.test(entry)), l2State.fetches.join(" | "));
  check("no transaction method was called", noForbidden(l2State.calls), l2State.calls.join(","));

  console.log("\n== F. authorizing verdict is refused ==");
  await loadScenario("unsafe-verdict");
  const unsafe = await clickAndWait();
  const unsafeState = await state();
  check("authorizing/session verdict is refused", !!unsafe && /UNSAFE BRIDGE VERDICT/.test(unsafe.title), unsafe ? unsafe.title : "no outcome");
  check("no session is displayed", !!unsafe && !/forbidden-session|ACCESS GRANTED/.test(`${unsafe.title} ${unsafe.body} ${unsafe.detail}`));
  check("no transaction method was called", noForbidden(unsafeState.calls), unsafeState.calls.join(","));

  if (consoleErrors.length) {
    console.log("\n== console errors ==");
    for (const error of consoleErrors) console.log("  " + error);
  }
  check("page logged no console errors", consoleErrors.length === 0, `${consoleErrors.length} error(s)`);

  console.log(`\n${failed.length ? "FAIL" : "PASS"}: ${passed.length} passed, ${failed.length} failed`);
  try { ws.close(); } catch { /* already closed */ }
  process.exit(failed.length ? 1 : 0);
}

await main();
