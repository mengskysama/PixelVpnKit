#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo 'Usage: sign-release.sh <unsigned.apk> [signed.apk]' >&2
  exit 2
fi

: "${ANDROID_HOME:?Set ANDROID_HOME to the Android SDK directory}"
: "${PIXELVPNKIT_KEYSTORE:?Set PIXELVPNKIT_KEYSTORE to the release keystore path}"
: "${PIXELVPNKIT_KEYSTORE_PASSWORD:?Set PIXELVPNKIT_KEYSTORE_PASSWORD}"
tools="$ANDROID_HOME/build-tools/36.0.0"
if [[ $# -eq 2 ]]; then
  signed_apk=$2
else
  badging=$("$tools/aapt2" dump badging "$1")
  version=$(sed -n "s/^package: .*versionName='\([^']*\)'.*/\1/p" <<< "$badging")
  if [[ ! "$version" =~ ^[0-9][0-9A-Za-z._+-]*$ ]]; then
    echo "Unsupported APK versionName: $version" >&2
    exit 1
  fi
  signed_apk="$(dirname "$1")/PixelVpnKit-v$version.apk"
fi
work_dir=$(mktemp -d "$(dirname "$signed_apk")/.pixelvpnkit-sign.XXXXXX")
trap 'rm -rf -- "$work_dir"' EXIT

"$tools/zipalign" -P 16 -f 4 "$1" "$work_dir/aligned.apk"
"$tools/apksigner" sign \
  --ks "$PIXELVPNKIT_KEYSTORE" \
  --ks-key-alias pixelvpnkit-release \
  --ks-pass env:PIXELVPNKIT_KEYSTORE_PASSWORD \
  --key-pass env:PIXELVPNKIT_KEYSTORE_PASSWORD \
  --v4-signing-enabled false \
  --out "$work_dir/signed.apk" "$work_dir/aligned.apk"
"$tools/apksigner" verify --verbose --print-certs "$work_dir/signed.apk" >&2
"$tools/zipalign" -c -P 16 4 "$work_dir/signed.apk"
mv -- "$work_dir/signed.apk" "$signed_apk"
printf '%s\n' "$signed_apk"
