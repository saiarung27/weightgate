#!/usr/bin/env bash
# Builds bindings/swift/WeightgateFFI.xcframework (needs macOS + Xcode).
#
#   tools/build-xcframework.sh            # iOS device, iOS simulator, macOS
#   tools/build-xcframework.sh --macos    # macOS only (for `swift test`)
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
out="bindings/swift/WeightgateFFI.xcframework"
headers="$(mktemp -d)"
trap 'rm -rf "$headers"' EXIT
cp crates/weightgate-ffi/include/weightgate.h crates/weightgate-ffi/include/module.modulemap "$headers/"

build() { cargo build --release -p weightgate-ffi --lib --target "$1"; }
lib() { echo "target/$1/release/libweightgate_ffi.a"; }

args=()
mac_targets=(aarch64-apple-darwin x86_64-apple-darwin)
for t in "${mac_targets[@]}"; do build "$t"; done
mkdir -p target/xcf/macos
lipo -create "$(lib aarch64-apple-darwin)" "$(lib x86_64-apple-darwin)" -output target/xcf/macos/libweightgate_ffi.a
args+=(-library target/xcf/macos/libweightgate_ffi.a -headers "$headers")

if [ "${1:-}" != "--macos" ]; then
  for t in aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios; do build "$t"; done
  mkdir -p target/xcf/ios-sim
  lipo -create "$(lib aarch64-apple-ios-sim)" "$(lib x86_64-apple-ios)" -output target/xcf/ios-sim/libweightgate_ffi.a
  args+=(-library "$(lib aarch64-apple-ios)" -headers "$headers")
  args+=(-library target/xcf/ios-sim/libweightgate_ffi.a -headers "$headers")
fi

rm -rf "$out"
xcodebuild -create-xcframework "${args[@]}" -output "$out"
echo "wrote $out"
