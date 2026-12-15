#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v xcodebuild >/dev/null || { echo "Cần macOS với Xcode." >&2; exit 1; }
: "${TEAM_ID:?Đặt TEAM_ID thành Apple Developer Team ID.}"
: "${BUNDLE_ID:?Đặt BUNDLE_ID thành App ID của bạn đã bật Network Extensions / DNS Settings.}"
xcodebuild -project DNSFilter.xcodeproj -scheme DNSFilter -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath "$PWD/build-signed" \
  CODE_SIGN_STYLE=Automatic DEVELOPMENT_TEAM="$TEAM_ID" PRODUCT_BUNDLE_IDENTIFIER="$BUNDLE_ID" \
  -allowProvisioningUpdates build
app="$PWD/build-signed/Build/Products/Release-iphoneos/DNSFilter.app"
test -x "$app/DNSFilter"
test -f "$app/embedded.mobileprovision"
codesign --verify --deep --strict "$app"
mkdir -p "$PWD/dist"
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
mkdir -p "$staging/Payload"
ditto "$app" "$staging/Payload/DNSFilter.app"
output="$PWD/dist/DNSFilter-signed.ipa"
rm -f "$output"
(cd "$staging" && /usr/bin/zip -q -r -y "$output" Payload)
unzip -tq "$output"
echo "Đã đóng gói: $output"
echo "Chỉ cài trên thiết bị được provisioning profile cho phép."
