#!/usr/bin/env bash
# Build rồi ký IPA bằng một file .p12 và MỘT provisioning profile (chứng chỉ mua ngoài).
# Bitrise: tải p12 + profile ở tab Code Signing. Chạy tay: đặt P12_PATH, P12_PASSWORD, PROFILE_PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v xcodebuild >/dev/null || { echo "Cần macOS với Xcode." >&2; exit 1; }
fail() { echo "LỖI: $1" >&2; exit 1; }

work="$(mktemp -d)"
keychain="$work/sign.keychain-db"
old_keychains=()
while IFS= read -r line; do old_keychains+=("$line"); done < <(security list-keychains -d user | sed -e 's/^ *"//' -e 's/"$//')
cleanup() {
  security list-keychains -d user -s "${old_keychains[@]}" || true
  security delete-keychain "$keychain" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

# Bitrise đưa file dưới dạng URL; nhiều file thì ngăn cách bằng "|", ở đây lấy file đầu.
password="${P12_PASSWORD:-${BITRISE_CERTIFICATE_PASSPHRASE:-}}"
# setup-signing.sh (secret dạng Base64) để lại đường dẫn file trong SIGNING_*.
P12_PATH="${P12_PATH:-${SIGNING_P12_PATH:-}}"
PROFILE_PATH="${PROFILE_PATH:-${SIGNING_PROFILE_PATH:-}}"
if [[ -n "${P12_PATH:-}" ]]; then
  cp "$P12_PATH" "$work/cert.p12"
else
  url="${BITRISE_CERTIFICATE_URL:-}"
  [[ -n "$url" ]] || fail "Chưa có p12 (tải lên tab Code Signing hoặc đặt P12_PATH)."
  if [[ "$url" == *"|"* ]]; then url="${url%%|*}"; password="${password%%|*}"; fi
  curl -fsSL -o "$work/cert.p12" "$url"
fi
if [[ -n "${PROFILE_PATH:-}" ]]; then
  cp "$PROFILE_PATH" "$work/profile.mobileprovision"
else
  url="${BITRISE_PROVISION_URL:-}"
  [[ -n "$url" ]] || fail "Chưa có provisioning profile (tab Code Signing hoặc PROFILE_PATH)."
  curl -fsSL -o "$work/profile.mobileprovision" "${url%%|*}"
fi

security cms -D -i "$work/profile.mobileprovision" > "$work/profile.plist"
read_profile() { /usr/libexec/PlistBuddy -c "Print :Entitlements:$1" "$work/profile.plist"; }
team="$(read_profile com.apple.developer.team-identifier)"
app_identifier="$(read_profile application-identifier)"
bundle_id="${app_identifier#*.}"
[[ "$bundle_id" != *"*"* ]] || fail "Profile dạng wildcard không cấp được App Group/Network Extension."
group="$(read_profile com.apple.security.application-groups | sed -n 's/^ *\(group\.[^ ]*\)$/\1/p' | sort | sed -n '1p')"
[[ -n "$group" ]] || fail "Profile không có App Group."
network="$(read_profile com.apple.developer.networking.networkextension)"
grep -qw packet-tunnel-provider <<<"$network" || fail "Profile thiếu packet-tunnel-provider."
grep -qw dns-settings <<<"$network" || fail "Profile thiếu dns-settings."
echo "Bundle ID: $bundle_id · App Group: $group"

keychain_password="$(uuidgen)"
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$work/cert.p12" -k "$keychain" -P "$password" -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple: -s -k "$keychain_password" "$keychain" >/dev/null
security list-keychains -d user -s "$keychain" "${old_keychains[@]}"
identity="$(security find-identity -v -p codesigning "$keychain" | grep -Eo '[0-9A-F]{40}' | sed -n '1p' || true)"
[[ -n "$identity" ]] || fail "p12 không có chứng chỉ ký hợp lệ (sai mật khẩu, hết hạn hoặc bị thu hồi)."

# Chứng chỉ trong p12 phải nằm trong profile, nếu không iPhone sẽ từ chối cài.
matched=""
index=0
while encoded="$(plutil -extract "DeveloperCertificates.$index" raw "$work/profile.plist" 2>/dev/null)"; do
  hash="$(echo "$encoded" | base64 -D | shasum -a 1 | awk '{print toupper($1)}')"
  if [[ "$hash" == "$identity" ]]; then matched=1; break; fi
  index=$((index + 1))
done
[[ -n "$matched" ]] || fail "p12 và provisioning profile không cùng một chứng chỉ."

BUNDLE_ID="$bundle_id" APP_GROUP_ID="$group" LOCAL_DNS_BUNDLE_IDENTIFIER="$bundle_id.LocalDNS" \
  bash scripts/build-unsigned.sh

mkdir -p "$work/Payload"
app="$work/Payload/DNSFilter.app"
ditto "$PWD/build/Build/Products/Release-iphoneos/DNSFilter.app" "$app"
extension="$app/PlugIns/DNSFilterTunnel.appex"

# Chỉ có một profile nên extension dùng chung application-identifier với app.
write_entitlements() {
  local file="$1"; shift
  local values=""
  for value in "$@"; do values+="<string>$value</string>"; done
  cat > "$file" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>application-identifier</key><string>$app_identifier</string>
  <key>com.apple.developer.team-identifier</key><string>$team</string>
  <key>get-task-allow</key><false/>
  <key>keychain-access-groups</key><array><string>$app_identifier</string></array>
  <key>com.apple.security.application-groups</key><array><string>$group</string></array>
  <key>com.apple.developer.networking.networkextension</key><array>$values</array>
</dict></plist>
EOF
  plutil -lint "$file" >/dev/null
}
write_entitlements "$work/app.entitlements" dns-settings packet-tunnel-provider
write_entitlements "$work/extension.entitlements" packet-tunnel-provider

sign() {
  cp "$work/profile.mobileprovision" "$1/embedded.mobileprovision"
  codesign --force --sign "$identity" --keychain "$keychain" --generate-entitlement-der --entitlements "$2" "$1"
  codesign --verify --strict "$1"
}
sign "$extension" "$work/extension.entitlements"
sign "$app" "$work/app.entitlements"

mkdir -p dist
output="$PWD/dist/DNSFilter-signed.ipa"
rm -f "$output"
(cd "$work" && /usr/bin/zip -q -r -y "$output" Payload)
unzip -tq "$output"
echo "Đã ký: dist/DNSFilter-signed.ipa (chỉ cài được trên thiết bị có trong profile)."
