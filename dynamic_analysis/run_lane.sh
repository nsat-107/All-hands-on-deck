#!/bin/bash
# usage: run_lane.sh <apps.tsv> <serial> <proxy_port> [--frida hooks.js]
# Each app gets a fresh read-only cold boot of the clean AVD (nothing persists between apps).
H=$(dirname "$(readlink -f "$0")"); LIST=$1; export ANDROID_SERIAL=$2 DYN_PROXY_PORT=$3; shift 3
PORT=${ANDROID_SERIAL#emulator-}; ADB=~/android-sdk/platform-tools/adb
ulimit -c 0
fresh_boot() {
  $ADB -s $ANDROID_SERIAL emu kill >/dev/null 2>&1; sleep 8
  nohup ~/tools/start_emu.sh -port $PORT > ~/tools/emu_$PORT.log 2>&1 &
  sleep 5; timeout 180 $ADB -s $ANDROID_SERIAL wait-for-device
  for i in $(seq 1 90); do [ "$($ADB -s $ANDROID_SERIAL shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ] && break; sleep 2; done
  sleep 10
}
while IFS=$'\t' read -r app pkg src kind <&3; do
  [ -z "$app" ] && continue
  sfx=""; [ "$1" = "--frida" ] && sfx="_frida"
  [ -f "$H/raw/$app$sfx/meta.json" ] && [ -z "$FORCE" ] && { echo "skip $app"; continue; }
  echo "=== $app $(date +%T)"
  fresh_boot < /dev/null
  ~/tools/venv/bin/python -u "$H/run_dynamic.py" "$app" "$pkg" "$src" "$kind" "$@" < /dev/null
done 3< "$LIST"
$ADB -s $ANDROID_SERIAL emu kill >/dev/null 2>&1
echo LANE_DONE
