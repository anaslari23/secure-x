#!/bin/sh
# Build dist/securex.app (menu-bar only, ad-hoc signed). Usage: scripts/bundle.sh
set -e
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || PATH=/opt/homebrew/opt/rustup/bin:$PATH
cargo build --release -p securex-app -p securex-shim
VER=$(sed -n 's/^version = "\(.*\)"/\1/p' crates/app/Cargo.toml | head -1)
APP=dist/securex.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
mkdir -p "$APP/Contents/Resources"
cp target/release/securex-app "$APP/Contents/MacOS/"
cp assets/icon.icns "$APP/Contents/Resources/icon.icns"
cp target/release/git "$APP/Contents/Resources/git"   # the git shim; `install` copies it to ~/.secure-x/bin
WHY="securex scans new git repos here for malicious files."
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.secure-x.app</string>
<key>CFBundleName</key><string>securex</string>
<key>CFBundleDisplayName</key><string>securex</string>
<key>CFBundleIconFile</key><string>icon</string>
<key>CFBundleExecutable</key><string>securex-app</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$VER</string>
<key>CFBundleVersion</key><string>$VER</string>
<key>LSMinimumSystemVersion</key><string>12.0</string>
<key>LSUIElement</key><true/>
<key>NSHighResolutionCapable</key><true/>
<key>NSDocumentsFolderUsageDescription</key><string>$WHY</string>
<key>NSDesktopFolderUsageDescription</key><string>$WHY</string>
<key>NSDownloadsFolderUsageDescription</key><string>$WHY</string>
<key>NSRemovableVolumesUsageDescription</key><string>$WHY</string>
</dict></plist>
PLIST
plutil -lint "$APP/Contents/Info.plist" >/dev/null
# ad-hoc signature only: a real Developer ID + notarization needs an Apple Developer account
codesign --force --deep --sign - "$APP"
codesign --verify --deep --strict "$APP"
echo "built $APP ($VER). Drag to /Applications, open it once, then: /Applications/securex.app/Contents/MacOS/securex-app install"
