#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

mode="${1:-preview}"
case "$mode" in
    preview|test|signed|tun|local|standalone|adhoc|release) ;;
    *) echo "Usage: ./build.sh [preview|test|signed|tun|local|standalone|adhoc|release]" >&2; exit 2 ;;
esac

mkdir -p .build
arch="$(uname -m)"
compiler=(xcrun swiftc -module-cache-path "$PWD/.build/ModuleCache" -swift-version 5 -target "$arch-apple-macos15.0")
if [[ "$mode" == test ]]; then
    "${compiler[@]}" Sources/Shared/*.swift Tests/{Check,ConnectionTransitionCheck,ProxyPermissionCheck,NetworkAdaptationCheck,CorporateRoutingCheck}.swift -o .build/check
    .build/check
    exit
fi

app_id="${SPLITLANE_BUNDLE_ID:-local.splitlane.preview}"
version="${SPLITLANE_RELEASE_VERSION:-0.1}"
build_number="${SPLITLANE_BUILD_NUMBER:-1}"
if [[ "$mode" == signed ]]; then
    : "${SPLITLANE_SIGN_IDENTITY:?Set the Developer ID Application signing identity}"
    : "${SPLITLANE_APP_PROFILE:?Set the path to the app provisioning profile}"
    : "${SPLITLANE_EXTENSION_PROFILE:?Set the path to the extension provisioning profile}"
    : "${SPLITLANE_BUNDLE_ID:?Set the registered app bundle identifier}"
    : "${SPLITLANE_TEAM_ID:?Set the Apple developer team ID}"
    app_id="$SPLITLANE_BUNDLE_ID"
    [[ -f "$SPLITLANE_APP_PROFILE" && -f "$SPLITLANE_EXTENSION_PROFILE" ]]
    [[ "$app_id" =~ ^[a-zA-Z0-9.-]+$ && "$SPLITLANE_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]
elif [[ "$mode" == release || "$mode" == adhoc ]]; then
    if [[ "$mode" == release ]]; then
        : "${SPLITLANE_BUNDLE_ID:?Set the permanent release bundle identifier}"
    fi
    app_id="${SPLITLANE_BUNDLE_ID:-io.github.oxgeneral.splitlane}"
    : "${SPLITLANE_RELEASE_VERSION:?Set the release version, for example 0.1.0}"
    : "${SPLITLANE_BUILD_NUMBER:?Set the release build number}"
    version="$SPLITLANE_RELEASE_VERSION"
    build_number="$SPLITLANE_BUILD_NUMBER"
    if [[ ! "$app_id" =~ ^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+$ ||
          ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! "$build_number" =~ ^[1-9][0-9]*$ ]]; then
        echo "Check the release bundle identifier, version (X.Y.Z) and build number (positive integer)." >&2
        exit 2
    fi
fi

if [[ "$mode" == release ]]; then
    : "${SPLITLANE_SIGN_IDENTITY:?Set the Developer ID Application signing identity}"
    identities="$(security find-identity -v -p codesigning)"
    if ! printf '%s\n' "$identities" | awk -v identity="$SPLITLANE_SIGN_IDENTITY" '
        /"Developer ID Application: / {
            name = $0
            sub(/^[^"]*"/, "", name)
            sub(/".*$/, "", name)
            if (name == identity || $2 == identity) found = 1
        }
        END { exit !found }
    '; then
        echo "The Developer ID Application identity is unavailable. Check the certificate and private key." >&2
        exit 1
    fi
fi

sign_options=()
local_signing_identity=""
if [[ "$mode" == release ]]; then
    sign_options=(--timestamp --options runtime --sign "$SPLITLANE_SIGN_IDENTITY")
elif [[ "$mode" == adhoc ]]; then
    sign_options=(--sign -)
elif [[ "$mode" != signed ]]; then
    local_signing_identity="${SPLITLANE_LOCAL_SIGN_IDENTITY:-}"
    if [[ -z "$local_signing_identity" && -f .build/local-signing-identity ]]; then
        IFS= read -r local_signing_identity < .build/local-signing-identity
    fi
    sign_options=(--sign "${local_signing_identity:--}")
fi

out="$(mktemp -d "$PWD/.build/staging.XXXXXX")"
trap 'rm -rf "$out"' EXIT
app="$out/SplitLane.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
plist="$app/Contents/Info.plist"

bundle_info() {
    cat > "$1" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>$2</string>
  <key>CFBundleExecutable</key><string>$3</string>
  <key>CFBundleName</key><string>SplitLane</string>
  <key>CFBundlePackageType</key><string>$4</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$build_number</string>
  <key>LSMinimumSystemVersion</key><string>15.0</string>
</dict></plist>
PLIST
}

bundle_info "$plist" "$app_id" SplitLane APPL
plutil -insert LSUIElement -bool YES "$plist"
cp Sources/App/Resources/AppIcon.icns "$app/Contents/Resources/"
plutil -insert CFBundleIconFile -string AppIcon.icns "$plist"
"${compiler[@]}" Sources/Shared/*.swift Sources/App/*.swift -o "$app/Contents/MacOS/SplitLane"

if [[ "$mode" == tun || "$mode" == local || "$mode" == standalone || "$mode" == adhoc || "$mode" == release ]]; then
    engine_stamp=.build/engines/sing-box-local.stamp
    if [[ ! -x .build/engines/sing-box-local || ! -f "$engine_stamp" || build-engine.sh -nt "$engine_stamp" ||
          Sources/Engine/darwin-udp-owner.patch -nt "$engine_stamp" || Tests/DarwinUDPOwner_test.go -nt "$engine_stamp" ||
          Sources/Engine/socket_owner_darwin.go -nt "$engine_stamp" || Sources/Engine/check_owner_darwin.go -nt "$engine_stamp" ||
          Sources/Engine/darwin-udp-scope.patch -nt "$engine_stamp" || Sources/Engine/udp_scope_darwin.go -nt "$engine_stamp" ||
          Tests/UDPScope_test.go -nt "$engine_stamp" ||
          Sources/Engine/darwin-dns.patch -nt "$engine_stamp" || Tests/DarwinDNS_test.go -nt "$engine_stamp" ||
          Sources/Engine/udp_owner_guard.go -nt "$engine_stamp" || Tests/UDPOwnerGuard_test.go -nt "$engine_stamp" ||
          Sources/Engine/external_darwin.go -nt "$engine_stamp" || Sources/Engine/split_dns_darwin.go -nt "$engine_stamp" ||
          Sources/Engine/vpn_app_darwin.go -nt "$engine_stamp" || Sources/Engine/webkit_darwin.go -nt "$engine_stamp" ||
          Tests/VPNServiceBinding_test.go -nt "$engine_stamp" ||
          Sources/Engine/amnezia_darwin.go -nt "$engine_stamp" ]] ||
          ! xcrun lipo .build/engines/sing-box-local -verify_arch "$arch"; then
        ./build-engine.sh
    fi
    engine="$app/Contents/MacOS/sing-box"
    cp .build/engines/sing-box-local "$engine"
    codesign --force --identifier "$app_id.engine" "${sign_options[@]}" "$engine"
    cp Sources/Engine/run-tun.sh "$app/Contents/Resources/run-tun.sh"
    engine_sha="$(shasum -a 256 "$engine" | awk '{print $1}')"
    plutil -insert SplitLaneEngineSHA -string "$engine_sha" "$plist"
    if [[ "$mode" != tun ]]; then
        helper="$app/Contents/MacOS/proxy-overlay"
        "${compiler[@]}" -parse-as-library Sources/Tools/{ProxyOverlay,PacketCapture,VPNProxyOverlay,NetworkOverlay}.swift \
            Sources/Shared/*.swift -o "$helper"
        codesign --force --identifier "$app_id.proxy-overlay" "${sign_options[@]}" "$helper"
        cp Sources/Engine/run-proxy.sh Sources/Engine/run-engine.sh Sources/Engine/proxy-permission.sh "$app/Contents/Resources/"
        helper_sha="$(shasum -a 256 "$helper" | awk '{print $1}')"
        plutil -insert SplitLaneProxyOverlaySHA -string "$helper_sha" "$plist"
    fi
fi

if [[ "$mode" == standalone ]]; then
    : "${SPLITLANE_AMNEZIA_APP:?Set the path to the packaged AmneziaVPN for SplitLane.app}"
    codesign --verify --deep --strict "$SPLITLANE_AMNEZIA_APP"
    [[ -x "$SPLITLANE_AMNEZIA_APP/Contents/MacOS/splitlane-awg" &&
       -d "$SPLITLANE_AMNEZIA_APP/Contents/Frameworks/QtCore.framework" ]]
    mkdir -p "$app/Contents/Helpers"
    ditto "$SPLITLANE_AMNEZIA_APP" "$app/Contents/Helpers/AmneziaVPN for SplitLane.app"
fi

if [[ "$mode" == signed ]]; then
    extension_id="$app_id.proxy"
    group="$SPLITLANE_TEAM_ID.$app_id"
    extension="$app/Contents/Library/SystemExtensions/$extension_id.systemextension"
    extension_plist="$extension/Contents/Info.plist"
    mkdir -p "$extension/Contents/MacOS"
    "${compiler[@]}" -module-name SplitLaneProxy Sources/Shared/*.swift Sources/Extension/*.swift -lbsm \
        -o "$extension/Contents/MacOS/$extension_id"
    bundle_info "$extension_plist" "$extension_id" "$extension_id" SYSX

    plutil -insert SplitLaneRoutingBuild -bool YES "$plist"
    plutil -insert NSSystemExtensionUsageDescription -string 'Назначает сетевые маршруты выбранным приложениям.' "$extension_plist"
    /usr/libexec/PlistBuddy -c 'Add :NetworkExtension dict' \
        -c "Add :NetworkExtension:NEMachServiceName string $group.service" \
        -c 'Add :NetworkExtension:NEProviderClasses dict' \
        -c 'Add :NetworkExtension:NEProviderClasses:com.apple.networkextension.app-proxy string SplitLaneProxy.Provider' \
        "$extension_plist"

    entitlements() {
        cat > "$1" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.application-identifier</key><string>$SPLITLANE_TEAM_ID.$2</string>
  <key>com.apple.developer.team-identifier</key><string>$SPLITLANE_TEAM_ID</string>
  <key>com.apple.developer.networking.networkextension</key><array><string>app-proxy-provider-systemextension</string></array>
  <key>com.apple.security.application-groups</key><array><string>$group</string></array>
</dict></plist>
PLIST
    }
    entitlements "$out/app.entitlements" "$app_id"
    entitlements "$out/extension.entitlements" "$extension_id"
    /usr/libexec/PlistBuddy -c 'Add :com.apple.developer.system-extension.install bool true' "$out/app.entitlements"
    cp "$SPLITLANE_APP_PROFILE" "$app/Contents/embedded.provisionprofile"
    cp "$SPLITLANE_EXTENSION_PROFILE" "$extension/Contents/embedded.provisionprofile"
    codesign --force --timestamp --options runtime --sign "$SPLITLANE_SIGN_IDENTITY" --entitlements "$out/extension.entitlements" "$extension"
    codesign --force --timestamp --options runtime --sign "$SPLITLANE_SIGN_IDENTITY" --entitlements "$out/app.entitlements" "$app"
else
    codesign --force "${sign_options[@]}" "$app"
fi
codesign --verify --deep --strict "$app"
if [[ -n "$local_signing_identity" && "$local_signing_identity" != - ]]; then
    printf '%s\n' "$local_signing_identity" > .build/local-signing-identity
fi

destination="$PWD/.build/$mode"
mkdir -p "$destination"
rm -rf "$destination/SplitLane.app"
mv "$app" "$destination/"
printf '%s\n' "$destination/SplitLane.app"
