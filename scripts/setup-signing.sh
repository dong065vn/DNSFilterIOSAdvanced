#!/usr/bin/env bash

set +x
set -Eeuo pipefail
umask 077

: "${P12_BASE64:?Missing P12_BASE64}"
: "${P12_PASSWORD:?Missing P12_PASSWORD}"
: "${PROFILE_BASE64:?Missing PROFILE_BASE64}"

SIGN_DIR=$(mktemp -d)
KEYCHAIN_PATH="$SIGN_DIR/build.keychain-db"
KEYCHAIN_PASSWORD=$(openssl rand -hex 32)

P12_PATH="$SIGN_DIR/cert.p12"
PROFILE_PATH="$SIGN_DIR/cert.mobileprovision"

echo "===== DECODE SIGNING FILES ====="

printf '%s' "$P12_BASE64" |
    base64 -D > "$P12_PATH"

printf '%s' "$PROFILE_BASE64" |
    base64 -D > "$PROFILE_PATH"

test -s "$P12_PATH"
test -s "$PROFILE_PATH"

echo "Signing files decoded successfully"

echo "===== CREATE KEYCHAIN ====="

security create-keychain \
    -p "$KEYCHAIN_PASSWORD" \
    "$KEYCHAIN_PATH"

security set-keychain-settings \
    -lut 21600 "$KEYCHAIN_PATH"

security unlock-keychain \
    -p "$KEYCHAIN_PASSWORD" \
    "$KEYCHAIN_PATH"

security list-keychains -d user -s \
    "$KEYCHAIN_PATH" \
    "$HOME/Library/Keychains/login.keychain-db"

security default-keychain \
    -d user -s "$KEYCHAIN_PATH"

echo "===== IMPORT P12 ====="

security import "$P12_PATH" \
    -k "$KEYCHAIN_PATH" \
    -P "$P12_PASSWORD" \
    -T /usr/bin/codesign \
    -T /usr/bin/security

security set-key-partition-list \
    -S apple-tool:,apple:,codesign: \
    -s \
    -k "$KEYCHAIN_PASSWORD" \
    "$KEYCHAIN_PATH"

echo "===== INSTALL PROFILE ====="

security cms -D \
    -i "$PROFILE_PATH" \
    > "$SIGN_DIR/profile.plist"

PROFILE_UUID=$(
    /usr/libexec/PlistBuddy \
    -c "Print :UUID" \
    "$SIGN_DIR/profile.plist"
)

PROFILE_DIR="$HOME/Library/MobileDevice/Provisioning Profiles"

XCODE_PROFILE_DIR="$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"

mkdir -p "$PROFILE_DIR"
mkdir -p "$XCODE_PROFILE_DIR"

cp "$PROFILE_PATH" \
    "$PROFILE_DIR/$PROFILE_UUID.mobileprovision"

cp "$PROFILE_PATH" \
    "$XCODE_PROFILE_DIR/$PROFILE_UUID.mobileprovision"

echo "===== CHECK SIGNING IDENTITY ====="

IDENTITIES=$(security find-identity \
    -v -p codesigning "$KEYCHAIN_PATH")

echo "$IDENTITIES"

if ! printf '%s\n' "$IDENTITIES" |
    grep -Eq '[1-9][0-9]* valid identities found'; then

    echo "ERROR: No valid signing identity"
    exit 1

fi

echo "===== PROFILE INFORMATION ====="

/usr/libexec/PlistBuddy \
    -c "Print :TeamIdentifier:0" \
    "$SIGN_DIR/profile.plist"

/usr/libexec/PlistBuddy \
    -c "Print :Entitlements:application-identifier" \
    "$SIGN_DIR/profile.plist"

envman add --key SIGNING_KEYCHAIN \
    --value "$KEYCHAIN_PATH"

envman add --key SIGNING_P12_PATH \
    --value "$P12_PATH"

envman add --key SIGNING_PROFILE_PATH \
    --value "$PROFILE_PATH"

envman add --key SIGNING_PROFILE_UUID \
    --value "$PROFILE_UUID"

echo "===== SIGNING SETUP SUCCESSFUL ====="
