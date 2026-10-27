#!/bin/sh
# Render the screenshot mockups to retina PNGs in website/static/img (needs Google Chrome or Chromium).
#   sh website/shots/capture.sh
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/../static/img"
chrome="${CHROME:-}"
for c in "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" chromium chromium-browser google-chrome; do
  [ -n "$chrome" ] && break
  if [ -x "$c" ] || command -v "$c" >/dev/null 2>&1; then chrome="$c"; fi
done
[ -n "$chrome" ] || { echo "Chrome/Chromium not found (set CHROME=...)" >&2; exit 1; }
mkdir -p "$out"

shot() { # name width height [scale]
  "$chrome" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor="${4:-2}" \
    --window-size="$2,$3" --screenshot="$out/$1.png" "file://$here/$1.html" >/dev/null 2>&1
  echo "  $1.png"
}
shot mr-inline 1280 900
shot mr-overview 1280 1010
shot fix-mr 1280 880
shot terminal 1100 700
shot pipeline 1280 520
shot og 1200 630 1
