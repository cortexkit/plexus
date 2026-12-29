#!/usr/bin/env bash
# Shared Linux/macOS CI setup; version and digest come from the workflow's pinned env.
set -euo pipefail
# Bash 3.2 can lose an unset-variable error status in EXIT; success must be explicit.
finished=0
: "${NATS_SERVER_VERSION:?NATS_SERVER_VERSION is required}"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    platform=linux-amd64
    digest="${NATS_SERVER_LINUX_AMD64_SHA256:?NATS_SERVER_LINUX_AMD64_SHA256 is required}"
    checksum=sha256sum
    ;;
  Darwin-arm64)
    platform=darwin-arm64
    digest="${NATS_SERVER_DARWIN_ARM64_SHA256:?NATS_SERVER_DARWIN_ARM64_SHA256 is required}"
    checksum=shasum
    ;;
  Darwin-x86_64)
    platform=darwin-amd64
    digest="${NATS_SERVER_DARWIN_AMD64_SHA256:?NATS_SERVER_DARWIN_AMD64_SHA256 is required}"
    checksum=shasum
    ;;
  *) echo "install-nats-server: requires Linux x86_64 or macOS" >&2; exit 2 ;;
esac
install_dir="$(mktemp -d)"
cleanup_install() {
  local status=$?
  local cleanup_status=0
  rm -rf "$install_dir" || cleanup_status=$?
  if [ "$status" -eq 0 ]; then status=$cleanup_status; fi
  if [ "$status" -eq 0 ] && [ "$finished" -ne 1 ]; then status=1; fi
  exit "$status"
}
trap cleanup_install EXIT
archive="nats-server-v${NATS_SERVER_VERSION}-${platform}.tar.gz"
curl --fail --location --silent --show-error --retry 3 --connect-timeout 15 --max-time 120 \
  "https://github.com/nats-io/nats-server/releases/download/v${NATS_SERVER_VERSION}/${archive}" \
  --output "$install_dir/$archive"
archive_path="$install_dir/$archive"
if [ "$checksum" = sha256sum ]; then
  actual_digest="$(sha256sum "$archive_path" | cut -d' ' -f1)"
else
  actual_digest="$(shasum -a 256 "$archive_path" | cut -d' ' -f1)"
fi
if [ "$actual_digest" != "$digest" ]; then
  echo "install-nats-server: checksum verification failed for $archive" >&2
  exit 1
fi
tar -xzf "$archive_path" -C "$install_dir"
binary="$install_dir/nats-server-v${NATS_SERVER_VERSION}-${platform}/nats-server"
if [ -n "${NATS_SERVER_INSTALL_DIR:-}" ]; then
  mkdir -p "$NATS_SERVER_INSTALL_DIR"
  install -m 0755 "$binary" "$NATS_SERVER_INSTALL_DIR/nats-server"
  "$NATS_SERVER_INSTALL_DIR/nats-server" --version
else
  sudo install -m 0755 "$binary" /usr/local/bin/nats-server
  nats-server --version
fi
finished=1
