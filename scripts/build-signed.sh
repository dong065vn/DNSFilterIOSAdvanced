#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v xcodebuild >/dev/null || { echo "Cần macOS với Xcode." >&2; exit 1; }
: "${TEAM_ID:?Đặt TEAM_ID thành Apple Developer Team ID.}"
: "${BUNDLE_ID:?Đặt BUNDLE_ID thành App ID có DNS Settings, Packet Tunnel và App Groups.}"
APP_GROUP_ID="${APP_GROUP_ID:-group.$BUNDLE_ID}"
LOCAL_DNS_BUNDLE_IDENTIFIER="${LOCAL_DNS_BUNDLE_IDENTIFIER:-$BUNDLE_ID.LocalDNS}"
xcodebuild -project DNSFilter.xcodeproj -scheme DNSFilter -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath "$PWD/build-signed" \
  CODE_SIGN_STYLE=Automatic DEVELOPMENT_TEAM="$TEAM_ID" DNSFILTER_BUNDLE_ID="$BUNDLE_ID" \
  APP_GROUP_ID="$APP_GROUP_ID" LOCAL_DNS_BUNDLE_IDENTIFIER="$LOCAL_DNS_BUNDLE_IDENTIFIER" \
  -allowProvisioningUpdates build
app="$PWD/build-signed/Build/Products/Release-iphoneos/DNSFilter.app"
test -x "$app/DNSFilter"
test -f "$app/embedded.mobileprovision"
extension="$app/PlugIns/DNSFilterTunnel.appex"
test -x "$extension/DNSFilterTunnel"
test -f "$extension/embedded.mobileprovision"
codesign --verify --strict "$extension"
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
unzip -Z1 "$output" | grep -Fx 'Payload/DNSFilter.app/PlugIns/DNSFilterTunnel.appex/DNSFilterTunnel' >/dev/null
echo "Đã đóng gói: $output"
echo "Chỉ cài trên thiết bị được provisioning profile cho phép."
