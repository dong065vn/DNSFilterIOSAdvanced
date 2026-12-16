#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v xcodebuild >/dev/null || { echo "Cần macOS với Xcode." >&2; exit 1; }
settings=("CODE_SIGNING_ALLOWED=NO" "CODE_SIGNING_REQUIRED=NO")
if [[ -n "${BUNDLE_ID:-}" ]]; then settings+=("DNSFILTER_BUNDLE_ID=$BUNDLE_ID"); fi
if [[ -n "${APP_GROUP_ID:-}" ]]; then settings+=("APP_GROUP_ID=$APP_GROUP_ID"); fi
if [[ -n "${LOCAL_DNS_BUNDLE_IDENTIFIER:-}" ]]; then settings+=("LOCAL_DNS_BUNDLE_IDENTIFIER=$LOCAL_DNS_BUNDLE_IDENTIFIER"); fi
xcodebuild -project DNSFilter.xcodeproj -scheme DNSFilter -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath "$PWD/build" \
  "${settings[@]}" build
app="$PWD/build/Build/Products/Release-iphoneos/DNSFilter.app"
test -x "$app/DNSFilter"
extension="$app/PlugIns/DNSFilterTunnel.appex"
test -x "$extension/DNSFilterTunnel"
plutil -lint "$extension/Info.plist"
# Local filtering cannot start without these keys; fail the build if they are missing.
for key in LocalFilterAppGroup LocalFilterProviderBundleIdentifier; do
  plutil -extract "$key" raw "$app/Info.plist" >/dev/null || { echo "Info.plist thiếu $key" >&2; exit 1; }
done
mkdir -p "$PWD/dist"
staging="$(mktemp -d)"
trap 'rm -rf "$staging"' EXIT
mkdir -p "$staging/Payload"
ditto "$app" "$staging/Payload/DNSFilter.app"
output="$PWD/dist/DNSFilter-unsigned.ipa"
rm -f "$output"
(cd "$staging" && /usr/bin/zip -q -r -y "$output" Payload)
unzip -tq dist/DNSFilter-unsigned.ipa
unzip -Z1 "$output" | grep -Fx 'Payload/DNSFilter.app/PlugIns/DNSFilterTunnel.appex/DNSFilterTunnel' >/dev/null
echo "Đã tạo dist/DNSFilter-unsigned.ipa (chưa ký, chưa thể cài trên iPhone)."
