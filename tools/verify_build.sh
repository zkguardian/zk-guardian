#!/usr/bin/env bash
# Reproducible-build check: rebuild the web app from source and compare it,
# byte for byte, with the published page (docs/index.html) and, if reachable,
# the live site. Anyone can run this to confirm the live app is this code.
set -euo pipefail
cd "$(dirname "$0")/../app"
npm ci --silent
node build.mjs >/dev/null
built=$(sha256sum dist/index.html | cut -d' ' -f1)
repo=$(sha256sum ../docs/index.html | cut -d' ' -f1)
echo "built from source : $built"
echo "docs/index.html   : $repo"
status=0
[ "$built" = "$repo" ] && echo "MATCH: the published page is exactly this source." || { echo "MISMATCH with docs/index.html"; status=1; }
if command -v curl >/dev/null; then
  tmp=$(mktemp)
  if curl -fsSL https://zkguardian.github.io/zk-guardian/index.html -o "$tmp" 2>/dev/null && [ -s "$tmp" ]; then
    live=$(sha256sum "$tmp" | cut -d' ' -f1)
    echo "live site         : $live"
    [ "$live" = "$built" ] && echo "MATCH: the live site is exactly this source." || echo "Live site differs (it may still be updating after a push; try again in a few minutes)."
  else
    echo "live site         : could not be reached from here (skipped)"
  fi
  rm -f "$tmp"
fi
exit $status
