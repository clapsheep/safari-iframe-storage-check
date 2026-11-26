#!/usr/bin/env bash
# For disposable CI runners. Requires noninteractive sudo, Node and Python 3.
set -euo pipefail
mode=$1
report=$2
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
sim=""
pid=""
cleanup() {
  set +e
  if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null; fi
  if [[ -n "$sim" ]]; then xcrun simctl shutdown "$sim"; xcrun simctl delete "$sim"; fi
}
trap cleanup EXIT
echo '127.0.0.1 login.example.test loginba.example.test' | sudo -n tee -a /etc/hosts >/dev/null
if [[ "$(uname -s)" == Darwin ]]; then sudo -n dscacheutil -flushcache; fi
bash "$here/../make-certs.sh" "$work"
node "$here/server.mjs" "$mode" "$work" "$report" &
pid=$!
for ((i=0;i<30;i++)); do if [[ -f "$work/ready" ]]; then break; fi; sleep 1; done
test -f "$work/ready"
if [[ "$mode" == ios ]]; then
  xcrun simctl list devices available -j > "$work/devices.json"
  read -r runtime device_type <<< "$(node "$here/../choose-iphone.mjs" "$work/devices.json")"
  echo "iPhone simulator $runtime $device_type"
  sim=$(xcrun simctl create "FirstPOST-$(uuidgen)" "$device_type" "$runtime")
  xcrun simctl boot "$sim"
  xcrun simctl bootstatus "$sim" -b
  xcrun simctl keychain "$sim" add-root-cert "$work/ca.der"
  xcrun simctl openurl "$sim" "$(cat "$work/ready")"
  opened=0
  for ((i=0;i<150;i++)); do
    if [[ -f "$report" ]]; then break; fi
    if [[ $opened == 0 && -f "$work/second-tab" ]]; then
      xcrun simctl openurl "$sim" "$(cat "$work/second-tab")"
      opened=1
    fi
    sleep 1
  done
else
  if [[ "$mode" == macos ]]; then sudo -n /usr/bin/safaridriver --enable; fi
  python3 -m venv "$work/venv"
  "$work/venv/bin/pip" -q install 'selenium>=4.27,<5'
  "$work/venv/bin/python" "$here/drive.py" "$mode" "$work" "$report"
fi
if [[ -f "$report" ]]; then
  cat "$report"
  node -e 'const f=require("node:fs"); if(JSON.parse(f.readFileSync(process.argv[1])).outcome!=="pass") process.exitCode=2' "$report"
else
  if [[ -f "$report.progress" ]]; then cat "$report.progress"; fi
  echo "No completed result."
  exit 1
fi
