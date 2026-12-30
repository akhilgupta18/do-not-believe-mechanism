#!/bin/bash
# The browsers' key in a software TPM: apps/agent/src/nssTpm.test.ts with the real module, in a home folder of its own.
# Needs swtpm, tpm2-abrmd, libtss2-tcti-tabrmd0, libtpm2-pkcs11-1, libtpm2-pkcs11-tools, libnss3-tools, dbus-x11 and openssl.
set -euo pipefail
cd "$(dirname "$0")/../.."
HOME=$(mktemp -d); export HOME
mkdir "$HOME/tpm"
swtpm socket --tpm2 --tpmstate dir="$HOME/tpm" --ctrl type=tcp,port=2332 --server type=tcp,port=2331 --flags not-need-init,startup-clear &
CHIP=$!
eval "$(dbus-launch --sh-syntax)"
sleep 1
# A real chip has the kernel's resource manager in front of it; this one has the same as a program.
tpm2-abrmd --session --tcti=swtpm:host=127.0.0.1,port=2331 &
MANAGER=$!
trap 'kill $MANAGER $CHIP "$DBUS_SESSION_BUS_PID" 2>/dev/null || true; rm -rf "$HOME"' EXIT
sleep 2
export TPM2_PKCS11_TCTI=tabrmd:bus_type=session TPM2TOOLS_TCTI=tabrmd:bus_type=session DNB_TEST_CHIP=1
node node_modules/vitest/vitest.mjs run apps/agent/src/nssTpm.test.ts
