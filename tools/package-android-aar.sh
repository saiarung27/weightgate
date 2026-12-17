#!/usr/bin/env bash
# Packages bindings/java plus prebuilt JNI libraries into an Android AAR.
#
#   tools/package-android-aar.sh <jni-libs-dir> <out.aar>
#
# <jni-libs-dir> must hold <abi>/libweightgate_ffi.so for each ABI, e.g.
# arm64-v8a, armeabi-v7a, x86_64 (built with `--features jni`).
set -euo pipefail
libs="$1"
out="$2"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/classes" "$work/aar/jni"
sources=()
while IFS= read -r -d '' f; do sources+=("$f"); done < <(find "$root/bindings/java/src/main/java" -name '*.java' -print0)
javac --release 8 -Xlint:all,-options -Werror -d "$work/classes" "${sources[@]}"
(cd "$work/classes" && jar cf "$work/aar/classes.jar" .)
cp "$root/bindings/java/android/AndroidManifest.xml" "$work/aar/"
cp "$root/bindings/java/android/proguard.txt" "$work/aar/"
: > "$work/aar/R.txt"
found=0
for abi_dir in "$libs"/*/; do
  abi="$(basename "$abi_dir")"
  if [ -f "$abi_dir/libweightgate_ffi.so" ]; then
    mkdir -p "$work/aar/jni/$abi"
    cp "$abi_dir/libweightgate_ffi.so" "$work/aar/jni/$abi/"
    found=$((found + 1))
  fi
done
[ "$found" -gt 0 ] || { echo "no <abi>/libweightgate_ffi.so under $libs" >&2; exit 1; }
rm -f "$out"
(cd "$work/aar" && jar cfM "$(cd "$(dirname "$out")" && pwd)/$(basename "$out")" .)
echo "wrote $out with $found ABI(s)"
