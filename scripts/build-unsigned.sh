#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v xcodebuild >/dev/null || { echo "Cần macOS với Xcode." >&2; exit 1; }
xcodebuild -project DNSFilter.xcodeproj -scheme DNSFilter -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath "$PWD/build" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO build
app="$PWD/build/Build/Products/Release-iphoneos/DNSFilter.app"
test -x "$app/DNSFilter"
mkdir -p "$PWD/dist"
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
mkdir -p "$staging/Payload"
ditto "$app" "$staging/Payload/DNSFilter.app"
output="$PWD/dist/DNSFilter-unsigned.ipa"
rm -f "$output"
(cd "$staging" && /usr/bin/zip -q -r -y "$output" Payload)
unzip -tq dist/DNSFilter-unsigned.ipa
echo "Đã tạo dist/DNSFilter-unsigned.ipa (chưa ký, chưa thể cài trên iPhone)."
