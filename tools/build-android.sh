#!/usr/bin/env bash
# Builds libweightgate_ffi.so (with the JNI API) for Android ABIs using the
# NDK at $ANDROID_NDK_HOME (or $ANDROID_NDK_LATEST_HOME on GitHub runners).
#
#   tools/build-android.sh <out-dir>     # writes <out-dir>/<abi>/libweightgate_ffi.so
set -euo pipefail
out="$1"
root="$(cd "$(dirname "$0")/.." && pwd)"
ndk="${ANDROID_NDK_HOME:-${ANDROID_NDK_LATEST_HOME:-}}"
[ -n "$ndk" ] || { echo "set ANDROID_NDK_HOME" >&2; exit 1; }
host="$(uname -s | tr '[:upper:]' '[:lower:]')-x86_64"
tc="$ndk/toolchains/llvm/prebuilt/$host/bin"
api=24

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$tc/aarch64-linux-android$api-clang"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$tc/armv7a-linux-androideabi$api-clang"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$tc/x86_64-linux-android$api-clang"
# C compilers and archiver for aws-lc (the keyless feature's crypto library).
export CC_aarch64_linux_android="$tc/aarch64-linux-android$api-clang"
export CC_armv7_linux_androideabi="$tc/armv7a-linux-androideabi$api-clang"
export CC_x86_64_linux_android="$tc/x86_64-linux-android$api-clang"
export AR_aarch64_linux_android="$tc/llvm-ar"
export AR_armv7_linux_androideabi="$tc/llvm-ar"
export AR_x86_64_linux_android="$tc/llvm-ar"

cd "$root"
for pair in aarch64-linux-android:arm64-v8a armv7-linux-androideabi:armeabi-v7a x86_64-linux-android:x86_64; do
  target="${pair%%:*}"
  abi="${pair##*:}"
  cargo build --release -p weightgate-ffi --lib --features jni --target "$target"
  mkdir -p "$out/$abi"
  cp "target/$target/release/libweightgate_ffi.so" "$out/$abi/"
  "$tc/llvm-strip" "$out/$abi/libweightgate_ffi.so"
done
ls -l "$out"/*/libweightgate_ffi.so
