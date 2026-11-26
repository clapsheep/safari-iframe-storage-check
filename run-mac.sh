#!/usr/bin/env bash
# Run on a disposable macOS machine or CI runner with noninteractive sudo.
set -euo pipefail
mode=${1:-macos}
report=${2:-"$PWD/$mode-result.json"}
if [[ "$(uname -s)" != Darwin || ( "$mode" != macos && "$mode" != ios ) ]]; then
  echo "Usage on macOS: bash run-mac.sh macos|ios /path/to/new-report.json" >&2
  exit 2
fi
if [[ -e "$report" ]]; then
  echo "A report already exists at $report" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/safari-key.XXXXXX")
marker="safari-key-probe-$(uuidgen)"
sim=""
pid=""
ca_hash=""
cleanup() {
  set +e
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null; fi
  if [[ -n "$sim" ]]; then
    xcrun simctl shutdown "$sim" >/dev/null 2>&1
    xcrun simctl delete "$sim" >/dev/null 2>&1
  fi
  if [[ -n "$ca_hash" ]]; then
    sudo -n security remove-trusted-cert -d "$work/ca.pem" >/dev/null 2>&1
    sudo -n security delete-certificate -Z "$ca_hash" /Library/Keychains/System.keychain >/dev/null 2>&1
  fi
  sudo -n sed -i '' "/# $marker\$/d" /etc/hosts
  sudo -n dscacheutil -flushcache
  if [[ -d "$work" && "$work" == */safari-key.* ]]; then rm -rf -- "$work"; fi
}
trap cleanup EXIT
printf '\n127.0.0.1 example.test login.example.test loginba.example.test # %s\n' "$marker" | sudo -n tee -a /etc/hosts >/dev/null
sudo -n dscacheutil -flushcache
bash "$here/make-certs.sh" "$work"
ca_hash=$(openssl x509 -in "$work/ca.pem" -fingerprint -sha1 -noout | cut -d= -f2 | tr -d ':')
sudo -n security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$work/ca.pem"
node "$here/server.mjs" "$mode" "$work" "$report" > "$work/server.log" 2>&1 &
pid=$!
for ((i=0; i<30; i++)); do
  if [[ -f "$work/ready" ]]; then break; fi
  sleep 1
done
if [[ ! -f "$work/ready" ]]; then cat "$work/server.log"; exit 1; fi
url=$(cat "$work/ready")
echo "macOS $(sw_vers -productVersion), Safari $(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/Safari.app/Contents/Info.plist)"
if [[ "$mode" == ios ]]; then
  xcrun simctl list devices available -j > "$work/devices.json"
  settings=$(node "$here/choose-iphone.mjs" "$work/devices.json")
  read -r runtime device_type <<< "$settings"
  echo "iPhone simulator: $runtime $device_type"
  sim=$(xcrun simctl create "$marker" "$device_type" "$runtime")
  xcrun simctl boot "$sim"
  xcrun simctl bootstatus "$sim" -b
  xcrun simctl keychain "$sim" add-root-cert "$work/ca.der"
  xcrun simctl openurl "$sim" "$url"
else
  open -a Safari "$url"
fi
for ((i=0; i<150; i++)); do
  if [[ -f "$report" ]]; then
    cat "$report"
    node -e 'const fs = require("node:fs"); const r = JSON.parse(fs.readFileSync(process.argv[1])); if (r.outcome === "inconclusive") process.exitCode = 2' "$report"
    exit $?
  fi
  sleep 1
done
cat "$work/server.log" >&2
echo "Safari did not complete all three stages within 150 seconds." >&2
exit 1
