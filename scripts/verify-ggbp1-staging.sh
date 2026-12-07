#!/usr/bin/env bash
# Bounded, non-destructive checks of the non-authorizing GGBP-1 staging bridge.
#
# Exit status: 0 only when every check ran and passed; 1 when any check failed; 2 when the suite
# did not run to the end (missing tool, network failure, interrupted).
#
# Never contacts a wallet and never requests a real-wallet proof. Optional extras:
#   GGBP1_PROBE=/path/to/ggbp1-probe  one synthetic-proof round trip (fabricated output, test keys)
#   RUN_CAPACITY=1                    A-01 table exhaustion and recovery (<= 70 requests, ~40 s)
set -uo pipefail

BASE="${BASE:-https://labs-ggbp1.ghostgate.boo}"
ORIGIN="https://labs-ggbp1.ghostgate.boo"
GATE="ggbp1xtm"
THRESHOLD_RAW="1000000"
PIN="eb378962e5c725177257ca7eeebaa2416c7d9cb999457a825f8e57898cae7932"
ZERO_HASH="0000000000000000000000000000000000000000000000000000000000000000"
# A valid compressed Ristretto point the bridge accepts; it belongs to no wallet.
TEST_KEY="d2fd8081b04e2f7c7a2f1df9d8df4b1a3fb06ee40cb71a91b1c4e9be51d0cd5b"
PROD_HEALTH="https://ghostgate.boo/_edge/health"

PASS=0
FAIL=0
COMPLETED=0
TMPD="$(mktemp -d)"
ALL_BODIES="$TMPD/all-bodies"
: > "$ALL_BODIES"
finish() {
  rm -rf "$TMPD"
  if [ "$COMPLETED" != 1 ]; then
    echo "INCOMPLETE: the suite did not run to the end; treat as not verified" >&2
    exit 2
  fi
}
trap finish EXIT
trap 'exit 2' INT TERM

ok()  { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s -- %s\n' "$1" "$2"; }
check() { # check NAME CONDITION-STATUS DETAIL
  if [ "$2" = 0 ]; then ok "$1"; else bad "$1" "$3"; fi
}

for tool in curl python3; do
  command -v "$tool" >/dev/null || { echo "missing required tool: $tool" >&2; exit 2; }
done

# http METHOD URL BODY [HEADER...]  -> sets CODE and BODY; a transport failure aborts the suite.
http() {
  local method=$1 url=$2 data=$3
  shift 3
  local args=(-sS --max-time 25 -o "$TMPD/body" -w '%{http_code}' -X "$method")
  if [ -n "$data" ]; then args+=(-H 'Content-Type: application/json' --data "$data"); fi
  local h
  for h in "$@"; do args+=(-H "$h"); done
  if ! CODE="$(curl "${args[@]}" "$url")"; then
    echo "transport failure: $method $url" >&2
    exit 2
  fi
  BODY="$(cat "$TMPD/body" 2>/dev/null || true)"
  rm -f "$TMPD/body"
  printf '%s\n' "$BODY" >> "$ALL_BODIES"
}

# jeq KEY EXPECTED-JSON: 0 when BODY's KEY equals the JSON literal.
jeq() {
  python3 - "$1" "$2" "$BODY" <<'PY'
import json, sys
key, expected, body = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3]
try:
    value = json.loads(body)
    for part in key.split("."):
        value = value[part]
except Exception:
    sys.exit(1)
sys.exit(0 if value == expected else 1)
PY
}

challenge_body() { # challenge_body ORIGIN_HASH SUBJECT_KEY [TTL]
  printf '{"originHash":"%s","subjectPublicKey":"%s","ttlSeconds":%s}' "$1" "$2" "${3:-30}"
}

origin_hash() {
  python3 -c 'import hashlib,sys; print(hashlib.sha256(b"GGBP1/origin" + sys.argv[1].encode()).hexdigest())' "$1"
}

echo "=== GGBP-1 staging verification $(date -u +%Y-%m-%dT%H:%M:%SZ) against $BASE ==="

echo "--- configuration ---"
http GET "$BASE/health" ""
check "health 200" "$([ "$CODE" = 200 ]; echo $?)" "$CODE"
check "health ggbp1_test_configured=true" "$(jeq ggbp1_test_configured true; echo $?)" "$BODY"
check "health xtm_configured=false (no L1 legacy reader)" "$(jeq xtm_configured false; echo $?)" "$BODY"
check "health registry_backed=false (no authorization store)" "$(jeq registry_backed false; echo $?)" "$BODY"
check "health serves exactly [$GATE]" "$(jeq gates "[\"$GATE\"]"; echo $?)" "$BODY"
check "staging pin = SHA-256(GGBP1/origin || $ORIGIN)" "$([ "$(origin_hash "$ORIGIN")" = "$PIN" ]; echo $?)" "$(origin_hash "$ORIGIN")"

echo "--- A-04 origin binding ---"
http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$ZERO_HASH" "$TEST_KEY")" "Origin: $ORIGIN"
check "A-04 arbitrary origin hash refused (400, pin)" \
  "$([ "$CODE" = 400 ] && grep -q "configured origin" <<<"$BODY"; echo $?)" "$CODE $BODY"
RELAY_HASH="$(origin_hash "https://evil.example")"
http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$RELAY_HASH" "$TEST_KEY")" "Origin: $ORIGIN"
check "A-04 relay-page origin hash refused (400, pin)" \
  "$([ "$CODE" = 400 ] && grep -q "configured origin" <<<"$BODY"; echo $?)" "$CODE $BODY"
http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$PIN" "$TEST_KEY")" "Origin: https://evil.example"
check "foreign browser Origin refused before routing (403)" "$([ "$CODE" = 403 ]; echo $?)" "$CODE $BODY"
http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$PIN" "$TEST_KEY" 5)"
check "challenge TTL below 30 s refused (400)" "$([ "$CODE" = 400 ]; echo $?)" "$CODE $BODY"
http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$PIN" "$TEST_KEY")"
check "A-04 pinned origin hash issues a challenge (200)" "$([ "$CODE" = 200 ]; echo $?)" "$CODE $BODY"
check "challenge authorized=false" "$(jeq authorized false; echo $?)" "$BODY"
check "challenge session=null" "$(jeq session null; echo $?)" "$BODY"
check "challenge testOnly=true" "$(jeq testOnly true; echo $?)" "$BODY"
check "challenge gateId=$GATE, network 0x26, threshold $THRESHOLD_RAW" \
  "$(jeq gateId "\"$GATE\"" && jeq network 38 && jeq thresholdRaw "\"$THRESHOLD_RAW\""; echo $?)" "$BODY"
check "challenge is the 223-byte canonical encoding" \
  "$(python3 -c 'import json,sys; sys.exit(0 if len(json.loads(sys.argv[1])["challengeHex"]) == 446 else 1)' "$BODY"; echo $?)" "$BODY"

echo "--- routing and isolation ---"
http POST "$BASE/gate/nonexistent/ggbp1/challenge" "$(challenge_body "$PIN" "$TEST_KEY")"
check "unregistered gate is 404" "$([ "$CODE" = 404 ]; echo $?)" "$CODE $BODY"
# The tunnel forwards only the Lab's own paths; anything else gets cloudflared's empty-body 404.
# Each check passes only on that edge refusal or on the bridge's own specific refusal.
unexposed_or() { # unexposed_or EXPECTED_CODE PATTERN
  { [ "$CODE" = 404 ] && [ -z "$BODY" ]; } || { [ "$CODE" = "$1" ] && grep -q "$2" <<<"$BODY"; }
}
http POST "$BASE/gate/$GATE/credential" "{}"
check "no L2 fallback: Ootle credential route unexposed or refuses the L1 gate" \
  "$(unexposed_or 409 "not an Ootle L2 credential"; echo $?)" "$CODE $BODY"
http POST "$BASE/gate/$GATE/challenge" "{}"
check "legacy XTM challenge route unexposed or unwired" \
  "$(unexposed_or 503 "no Minotari base node configured"; echo $?)" "$CODE $BODY"
http POST "$BASE/gate/$GATE/prove" "{}"
check "wallet proof/transaction route unexposed" "$(unexposed_or 503 "wallet"; echo $?)" "$CODE $BODY"
http POST "$BASE/wallet/transfer" "{}"
check "no transfer route exists (404)" "$([ "$CODE" = 404 ]; echo $?)" "$CODE $BODY"
http POST "$BASE/v1/bot/sessions" "{}"
check "Telegram admission route unexposed or not configured" \
  "$(unexposed_or 503 "Telegram admission path is not configured"; echo $?)" "$CODE $BODY"
http POST "$BASE/v1/hosted/verify" "{}"
check "hosted verifier route unexposed or not configured" \
  "$(unexposed_or 503 "hosted verifier adapter is not configured"; echo $?)" "$CODE $BODY"

if [ -n "${GGBP1_PROBE:-}" ]; then
  echo "--- synthetic proof round trip (fabricated output, test keys; no wallet) ---"
  PROBE_KEY="$("$GGBP1_PROBE" pubkey)" || { echo "probe failed" >&2; exit 2; }
  http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$PIN" "$PROBE_KEY" 60)"
  check "probe challenge issued (200)" "$([ "$CODE" = 200 ]; echo $?)" "$CODE $BODY"
  CHALLENGE_HEX="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["challengeHex"])' "$BODY")"
  RESPONSE_HEX="$("$GGBP1_PROBE" prove "$CHALLENGE_HEX")" || { echo "probe prove failed" >&2; exit 2; }
  VERIFY_BODY="$(printf '{"responseHex":"%s"}' "$RESPONSE_HEX")"
  http POST "$BASE/gate/$GATE/ggbp1/verify" "$VERIFY_BODY"
  echo "      verify -> $CODE $BODY"
  check "synthetic proof verdict returned (200)" "$([ "$CODE" = 200 ]; echo $?)" "$CODE $BODY"
  check "verdict authorized=false" "$(jeq authorized false; echo $?)" "$BODY"
  check "verdict session=null" "$(jeq session null; echo $?)" "$BODY"
  check "verdict cryptographyValid=true (synthetic proof is well-formed)" "$(jeq cryptographyValid true; echo $?)" "$BODY"
  check "verdict evidence source is untrusted_base_node_rpc" \
    "$(jeq chainEvidence '"untrusted_base_node_rpc"'; echo $?)" "$BODY"
  check "fabricated output is not CHAIN_STATE_VERIFIED nor REPORTED_UNTRUSTED" \
    "$(! jeq evidenceState '"CHAIN_STATE_VERIFIED"' && ! jeq evidenceState '"CHAIN_STATE_REPORTED_UNTRUSTED"'; echo $?)" "$BODY"
  http POST "$BASE/gate/$GATE/ggbp1/verify" "$VERIFY_BODY"
  check "replayed response refused (409)" "$([ "$CODE" = 409 ]; echo $?)" "$CODE $BODY"
fi

if [ "${RUN_CAPACITY:-0}" = 1 ]; then
  echo "--- A-01 challenge-table exhaustion and recovery (bounded) ---"
  FULL_CODE=""
  for i in $(seq 1 70); do
    http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$PIN" "$TEST_KEY" 30)"
    if [ "$CODE" != 200 ]; then FULL_CODE="$CODE"; FULL_BODY="$BODY"; break; fi
  done
  echo "      table full after $i requests -> ${FULL_CODE:-none} ${FULL_BODY:-}"
  check "A-01 table refuses when full (429 capacity)" \
    "$([ "$FULL_CODE" = 429 ] && grep -qi "capacity\|too many" <<<"$FULL_BODY"; echo $?)" "${FULL_CODE:-no refusal within 70} ${FULL_BODY:-}"
  sleep 35
  http POST "$BASE/gate/$GATE/ggbp1/challenge" "$(challenge_body "$PIN" "$TEST_KEY" 30)"
  check "A-01 expired unanswered challenges evicted: issuance recovers (200)" "$([ "$CODE" = 200 ]; echo $?)" "$CODE $BODY"
fi

echo "--- global invariants over every response body ---"
check "no response contained \"authorized\":true" "$(! grep -q '"authorized": *true' "$ALL_BODIES"; echo $?)" "found"
check "no response contained CHAIN_STATE_VERIFIED" "$(! grep -q 'CHAIN_STATE_VERIFIED' "$ALL_BODIES"; echo $?)" "found"
check "no response carried a non-null session" "$(! grep -q '"session": *[{"]' "$ALL_BODIES"; echo $?)" "found"

echo "--- production isolation (read-only) ---"
http GET "$PROD_HEALTH" ""
check "production edge health 200" "$([ "$CODE" = 200 ]; echo $?)" "$CODE"
check "production coordinator=true" "$(jeq coordinator true; echo $?)" "$BODY"
check "production verifier=false (no GGBP-1 path in production)" "$(jeq verifier false; echo $?)" "$BODY"

echo "=== SUMMARY: $PASS passed, $FAIL failed ==="
COMPLETED=1
if [ "$FAIL" = 0 ] && [ "$PASS" -gt 0 ]; then
  echo "ALL PASS"
  exit 0
fi
exit 1
