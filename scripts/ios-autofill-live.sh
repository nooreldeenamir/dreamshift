#!/usr/bin/env bash
# CI (macOS): the live AutoFill test. The real app and its AutoFill extension (ios/DreamshiftAutoFill) in Safari on the
# iOS simulator, against a real Dreamshift test instance of this checkout: AutoFillLiveTests
# (ios/DreamshiftUITests/AutoFillLiveTests.swift). Run by .github/workflows/ios.yml with `-f shots=autofill-live`, after
# the simulator build with the entitlements (the AutoFill capability and the Keychain group the app shares with the
# extension). Writes the test's screenshots and logs to ios-shots/autofill-live/.
#
# What it sets up:
# - a test instance in server mode (made-up Dreamshift network, so the phone listener starts; like scripts/ios-shots.sh),
#   with a free vault "Personal" and two logins of a Google-like sign-in (scripts/ios-autofill-live.mjs seed);
# - the sign-in pages on https://accounts.example.com (a throwaway CA, trusted in the simulator only; the name in
#   /etc/hosts) and the test's control port (Face ID match in the simulator, the posted values, the server's state);
# - Face ID enrolled in the simulator. The app pairs through the debug build's -demoPair link (Pairing.harnessLink).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/ios-shots/autofill-live"; DATA="$(mktemp -d)"; PORT="${AF_PHONE_PORT:-5273}"; WEB_PORT=5291; CONTROL=5298
mkdir -p "$OUT" "$DATA/events" "$DATA/secrets"

echo "::group::Simulator"
xcrun simctl list runtimes
# An iOS 18 simulator when this Mac has the runtime (the code paths of iOS 18+: one-time codes, the AutoFill pages);
# else the newest iPhone the workflow boots.
DEV="${AF_DEVICE:-}"
if [ -z "$DEV" ]; then
  RT="$(xcrun simctl list runtimes available -j | python3 -c 'import json,sys; r=[x for x in json.load(sys.stdin)["runtimes"] if x["platform"]=="iOS" and x["version"].startswith("18.")]; r.sort(key=lambda x: [int(p) for p in x["version"].split(".")]); print(r[-1]["identifier"] if r else "")')"
  if [ -n "$RT" ]; then
    DEV="$(xcrun simctl list devices available -j | python3 -c 'import json,sys; d=json.load(sys.stdin)["devices"].get(sys.argv[1], []); print(next((x["udid"] for x in d if x["name"].startswith("iPhone 16")), ""))' "$RT")"
    [ -n "$DEV" ] || DEV="$(xcrun simctl create "AutoFill iPhone 16" "com.apple.CoreSimulator.SimDeviceType.iPhone-16" "$RT")"
    echo "iOS 18 runtime $RT: device $DEV"
  else
    DEV="$(xcrun simctl list devices available -j | python3 -c 'import json,sys; d=json.load(sys.stdin)["devices"]; print(next(x["udid"] for k,v in d.items() if "iOS" in k for x in v if x["name"].startswith("iPhone 16") or x["name"].startswith("iPhone 17")))')"
    echo "::warning::No iOS 18 runtime on this Mac: the live AutoFill test runs on $(xcrun simctl list devices | grep "$DEV" | head -1)"
  fi
fi
xcrun simctl list devices | grep "$DEV" || true
# The software keyboard (its QuickType bar holds the AutoFill suggestions), not a connected hardware keyboard.
defaults write com.apple.iphonesimulator ConnectHardwareKeyboard -bool false || true
xcrun simctl boot "$DEV" || true
xcrun simctl bootstatus "$DEV" -b
xcrun simctl ui "$DEV" appearance light || true
# Face ID: enrolled, so LAContext asks for it (each match is sent by the test through the control port).
xcrun simctl spawn "$DEV" notifyutil -s com.apple.BiometricKit.enrollmentChanged '1'
xcrun simctl spawn "$DEV" notifyutil -p com.apple.BiometricKit.enrollmentChanged
echo "::endgroup::"

echo "::group::Sign-in pages (accounts.example.com)"
CERTS="$DATA/certs"; mkdir -p "$CERTS"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=Dreamshift AutoFill test CA" \
  -keyout "$CERTS/ca.key" -out "$CERTS/ca.pem" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=accounts.example.com" -keyout "$CERTS/site.key" -out "$CERTS/site.csr" 2>/dev/null
printf 'subjectAltName=DNS:accounts.example.com\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n' > "$CERTS/site.ext"
openssl x509 -req -in "$CERTS/site.csr" -CA "$CERTS/ca.pem" -CAkey "$CERTS/ca.key" -CAcreateserial -days 30 -extfile "$CERTS/site.ext" -out "$CERTS/site.pem" 2>/dev/null
xcrun simctl keychain "$DEV" add-root-cert "$CERTS/ca.pem"
grep -q "accounts.example.com" /etc/hosts || echo "127.0.0.1 accounts.example.com" | sudo tee -a /etc/hosts >/dev/null
sudo dscacheutil -flushcache 2>/dev/null || true
sudo killall -HUP mDNSResponder 2>/dev/null || true
echo "::endgroup::"

echo "::group::Test server"
node -e 'require("fs").writeFileSync(process.argv[1], JSON.stringify({ name: "Sam", onboardedAt: Date.now() }))' "$DATA/settings.json"
echo '[]' > "$DATA/tasks.json"
echo "{\"marks\":{},\"finishedAt\":$(($(date +%s) * 1000)),\"finishedBy\":\"person\"}" > "$DATA/onboarding.json"
env -u TASKDESK_SOCKET -u TASKDESK_ADMIN_SOCKET TASKDESK_MODE=server TASKDESK_DATA="$DATA" TASKDESK_SECRETS_DIR="$DATA/secrets" \
  TASKDESK_PORT=$WEB_PORT TASKDESK_DRAIN_SECONDS=0 TASKDESK_MOBILE_PORT=$PORT TASKDESK_REPORT_URL=off TASKDESK_PUSH_RELAY=off \
  TASKDESK_MESH_CONTROL=https://mesh.example.com TASKDESK_MESH_NAME=td-autofill TASKDESK_ACCOUNT_USAGE=off TASKDESK_BROWSER=off \
  node "$ROOT/server/index.ts" > "$OUT/server.log" 2>&1 &
server_pid=$!
helper_pid=""
stop_all() {
  [ -z "$helper_pid" ] || kill "$helper_pid" 2>/dev/null || true
  kill "$server_pid" 2>/dev/null || true
  for _ in $(seq 1 20); do kill -0 "$server_pid" 2>/dev/null || break; sleep 1; done
  kill -9 "$server_pid" 2>/dev/null || true
  wait "$server_pid" 2>/dev/null || true
  [ -z "$helper_pid" ] || wait "$helper_pid" 2>/dev/null || true
}
trap stop_all EXIT
for _ in $(seq 1 60); do [ -s "$DATA/mobile-token" ] && lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 && break; sleep 1; done
TOKEN="$(cat "$DATA/mobile-token")"
SEED="$(AF_WEB="http://127.0.0.1:$WEB_PORT" node "$ROOT/scripts/ios-autofill-live.mjs" seed)"
echo "seeded: $SEED"
AF_WEB="http://127.0.0.1:$WEB_PORT" AF_DATA="$DATA" AF_DEVICE="$DEV" AF_CONTROL_PORT=$CONTROL AF_SITE_PORT=443 AF_CERT="$CERTS/site.pem" AF_KEY="$CERTS/site.key" \
  node "$ROOT/scripts/ios-autofill-live.mjs" serve > "$OUT/helper.log" 2>&1 &
helper_pid=$!
for _ in $(seq 1 20); do curl -sf "http://127.0.0.1:$CONTROL/totp" >/dev/null && break; sleep 0.5; done
cat "$OUT/helper.log"
curl -sS --cacert "$CERTS/ca.pem" https://accounts.example.com/signin -o /dev/null -w "sign-in page from this Mac: %{http_code}\n" || echo "::warning::The sign-in page does not open from this Mac"
echo "::endgroup::"

APP="$ROOT/ios/build/Build/Products/Debug-iphonesimulator/Dreamshift.app"
codesign -d --entitlements - "$APP" 2>/dev/null | head -40 || true
codesign -d --entitlements - "$APP/PlugIns/DreamshiftAutoFill.appex" 2>/dev/null | head -40 || true
xcrun simctl install "$DEV" "$APP"
PAIR="taskdesk://pair?host=127.0.0.1&port=$PORT&token=$TOKEN"
result="$DATA/autofill-live.xcresult"
code=0
(cd "$ROOT/ios" && TEST_RUNNER_PAIR="$PAIR" TEST_RUNNER_API="http://127.0.0.1:$PORT" TEST_RUNNER_TOKEN="$TOKEN" \
  TEST_RUNNER_HELPER="http://127.0.0.1:$CONTROL" TEST_RUNNER_SEED="$SEED" \
  xcodebuild test-without-building -project Dreamshift.xcodeproj -scheme Dreamshift -destination "id=$DEV" \
  -derivedDataPath build -only-testing:DreamshiftUITests/AutoFillLiveTests -testLanguage en -testRegion US \
  -resultBundlePath "$result" > "$OUT/xcodebuild.log" 2>&1) || code=$?
grep -E "AFLIVE|error:|' (passed|failed|skipped) |Test Suite|\*\* TEST" "$OUT/xcodebuild.log" | tail -120 || tail -80 "$OUT/xcodebuild.log"
xcrun xcresulttool export attachments --path "$result" --output-path "$OUT/attachments" || true
[ "$code" = 0 ] || node "$ROOT/scripts/ios-test-failures.mjs" "$result" "Live AutoFill test" || true
# The simulator's own log of the AutoFill extension and Safari's AutoFill, for a failure.
xcrun simctl spawn "$DEV" log show --last 15m --style compact --predicate 'process CONTAINS "DreamshiftAutoFill" OR subsystem CONTAINS "AuthenticationServices" OR process == "AutoFillUIService" OR (process == "Dreamshift" AND category == "pw")' > "$OUT/simulator.log" 2>/dev/null || true
echo "Helper log:"; cat "$OUT/helper.log"
cp -R "$result" "$OUT/" 2>/dev/null || true
exit "$code"
