#!/usr/bin/env bash
# Sign the plain ck-plexus-admin executable before packing, then notarize its checked ZIP.
# ck-plexus itself is built into Service Connections.app, signed, notarized and packed
# by the macos-module-app action, which staples the ticket and writes that ZIP's checksum.
set -euo pipefail

mode="${1:?usage: $0 <sign|notarize> <directory> <darwin-target>}"
directory="${2:?source or archive directory is required}"
target="${3:?darwin target is required}"
case "$target" in
    darwin-arm64|darwin-x64) ;;
    *) echo "not a darwin target: $target" >&2; exit 1 ;;
esac

if [[ "$mode" == sign ]]; then
    # Apple Development can sign the file but cannot notarize it. Fail before
    # signing if there isn't exactly one valid Developer ID Application identity.
    identities=$(security find-identity -v -p codesigning)
    identity=$(printf '%s\n' "$identities" | awk -F'"' '$2 ~ /^Developer ID Application:/ { print $2 }')
    if [[ -z "$identity" || "$identity" == *$'\n'* ]]; then
        echo "release requires exactly one valid Developer ID Application signing identity" >&2
        exit 1
    fi

    # No executable-memory entitlement is needed: the admin client runs no guests.
    codesign --force --options runtime --timestamp --sign "$identity" "$directory/ck-plexus-admin"
    codesign --verify --strict --verbose=2 "$directory/ck-plexus-admin"
    exit 0
fi

if [[ "$mode" != notarize ]]; then
    echo "unknown macOS release mode: $mode" >&2
    exit 1
fi

: "${APP_STORE_CONNECT_API_KEY_PATH:?App Store Connect API key path is required}"
: "${APP_STORE_CONNECT_API_KEY_ID:?App Store Connect API key ID is required}"
: "${APP_STORE_CONNECT_API_ISSUER_ID:?App Store Connect API issuer ID is required}"
[[ -r "$APP_STORE_CONNECT_API_KEY_PATH" ]] || { echo "App Store Connect API key is not readable" >&2; exit 1; }

# Keep the checked ZIP bytes unchanged. The ZIP format does not support
# stapling; Gatekeeper can look up the accepted notarization ticket online.
archive="$directory/ck-plexus-admin-$target.zip"
result=$(xcrun notarytool submit "$archive" \
    --key "$APP_STORE_CONNECT_API_KEY_PATH" \
    --key-id "$APP_STORE_CONNECT_API_KEY_ID" \
    --issuer "$APP_STORE_CONNECT_API_ISSUER_ID" \
    --output-format json --wait)
printf '%s\n' "$result"
if [[ $(printf '%s\n' "$result" | python -c 'import json, sys; print(json.load(sys.stdin)["status"])') != Accepted ]]; then
    echo "notarization was not accepted for $archive" >&2
    exit 1
fi
