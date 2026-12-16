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
# Re-signing tools learn which App Group and capabilities to request from the entitlements inside
# each binary. Without them nothing is granted, so ad-hoc sign with the resolved entitlements.
group="$(plutil -extract LocalFilterAppGroup raw "$app/Info.plist")"
for target in DNSFilterTunnel DNSFilter; do
  sed "s|\$(APP_GROUP_ID)|$group|g" "$target/$target.entitlements" > "$staging/$target.entitlements"
  path="$staging/Payload/DNSFilter.app"
  if [[ "$target" == DNSFilterTunnel ]]; then path="$path/PlugIns/DNSFilterTunnel.appex"; fi
  codesign --force --sign - --entitlements "$staging/$target.entitlements" --generate-entitlement-der "$path"
  codesign -d --entitlements - "$path" 2>/dev/null | grep -F "$group" >/dev/null || { echo "$target thiếu entitlement App Group" >&2; exit 1; }
done
output="$PWD/dist/DNSFilter-unsigned.ipa"
rm -f "$output"
(cd "$staging" && /usr/bin/zip -q -r -y "$output" Payload)
unzip -tq dist/DNSFilter-unsigned.ipa
unzip -Z1 "$output" | grep -Fx 'Payload/DNSFilter.app/PlugIns/DNSFilterTunnel.appex/DNSFilterTunnel' >/dev/null
echo "Đã tạo dist/DNSFilter-unsigned.ipa (chỉ ký ad-hoc kèm entitlements; phải ký lại mới cài được trên iPhone)."
