#!/usr/bin/env bash
# Prepare headless Chromium for Playwright WITHOUT root: download the browser, then fetch any
# missing shared libraries as .deb files (apt-get download needs no sudo) and unpack them into
# ~/.local/pwlibs. Prints the env file to source. Safe to re-run.
set -euo pipefail
L="${PWLIBS_DIR:-$HOME/.local/pwlibs}"
mkdir -p "$L"
npx playwright install chromium >&2 || { echo "Chromium could not be downloaded." >&2; exit 1; }
# Playwright itself says where it is: the folder's name changes between versions. The tests run its smaller sibling, the headless shell.
CHROME=$(node -e 'process.stdout.write(require("@playwright/test").chromium.executablePath())')
SHELLS=$(ls -d "$(dirname "$(dirname "$(dirname "$CHROME")")")"/chromium_headless_shell-*/*/*headless* 2>/dev/null | grep -E '/(chrome-)?headless[-_]shell$' || true)
[[ -x "$CHROME" ]] || { echo "Chromium is not where Playwright says it is: $CHROME" >&2; exit 1; }
export LD_LIBRARY_PATH="$L/usr/lib/x86_64-linux-gnu:$L/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# Library soname -> Debian/Ubuntu package (24.04+ names). Extend if `ldd` reports new ones.
declare -A PKG=(
  [libX11.so.6]=libx11-6 [libXcomposite.so.1]=libxcomposite1 [libXdamage.so.1]=libxdamage1 [libXext.so.6]=libxext6
  [libXfixes.so.3]=libxfixes3 [libXrandr.so.2]=libxrandr2 [libasound.so.2]=libasound2t64 [libatk-1.0.so.0]=libatk1.0-0t64
  [libatk-bridge-2.0.so.0]=libatk-bridge2.0-0t64 [libatspi.so.0]=libatspi2.0-0t64 [libcairo.so.2]=libcairo2 [libcups.so.2]=libcups2t64
  [libgbm.so.1]=libgbm1 [libpango-1.0.so.0]=libpango-1.0-0 [libxcb.so.1]=libxcb1 [libxkbcommon.so.0]=libxkbcommon0
  [libXRes.so.1]=libxres1 [libXau.so.6]=libxau6 [libXdmcp.so.6]=libxdmcp6 [libXi.so.6]=libxi6 [libXrender.so.1]=libxrender1
  [libavahi-client.so.3]=libavahi-client3 [libavahi-common.so.3]=libavahi-common3 [libfontconfig.so.1]=libfontconfig1
  [libfribidi.so.0]=libfribidi0 [libharfbuzz.so.0]=libharfbuzz0b [libpixman-1.so.0]=libpixman-1-0 [libthai.so.0]=libthai0
  [libxcb-render.so.0]=libxcb-render0 [libxcb-shm.so.0]=libxcb-shm0 [libdatrie.so.1]=libdatrie1 [libgraphite2.so.3]=libgraphite2-3
  [libbsd.so.0]=libbsd0 [libmd.so.0]=libmd0
)
TMP=$(mktemp -d)
for round in 1 2 3 4 5; do
  missing=$( { ldd "$CHROME"; for x in $SHELLS; do ldd "$x"; done; for s in "$(dirname "$CHROME")"/*.so; do ldd "$s"; done; } 2>/dev/null | awk '/not found/{print $1}' | sort -u)
  [[ -z "$missing" || "$round" = 5 ]] && break # the last round only looks
  pkgs=""
  for m in $missing; do
    if [[ -n "${PKG[$m]:-}" ]]; then pkgs="$pkgs ${PKG[$m]}"; else echo "No package mapping for $m — add it to scripts/setup-e2e.sh" >&2; exit 1; fi
  done
  (cd "$TMP" && apt-get download $pkgs fontconfig-config fonts-dejavu-core fonts-noto-color-emoji >/dev/null)
  for f in "$TMP"/*.deb; do dpkg -x "$f" "$L"; done
  rm -f "$TMP"/*.deb
done
rm -rf "$TMP"
[[ -z "$missing" ]] || { echo "Libraries are still missing: $missing" >&2; exit 1; }

mkdir -p "$L/fontconfig"
cat > "$L/fontconfig/fonts.conf" <<CONF
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "fonts.dtd">
<fontconfig>
  <dir>/usr/share/fonts</dir>
  <dir>$L/usr/share/fonts</dir>
  <cachedir>$L/fontconfig/cache</cachedir>
  <include ignore_missing="yes">$L/etc/fonts/conf.d</include>
</fontconfig>
CONF
cat > "$L/env.sh" <<ENV
# Source before running Playwright: local (non-system) libraries for headless Chromium.
export LD_LIBRARY_PATH=$L/usr/lib/x86_64-linux-gnu:$L/lib/x86_64-linux-gnu\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}
export FONTCONFIG_FILE=$L/fontconfig/fonts.conf
ENV
echo "Headless Chromium ready (libraries in $L)."
