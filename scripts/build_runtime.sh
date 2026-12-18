#!/usr/bin/env bash
# Build the optional runtime compatibility dylib (libIOSCompat.dylib) for iOS
# arm64 on a Linux host, without the Apple SDK.
#
# Requirements (Fedora package names in README):
#   - zig (any recent version; used as the clang cross-compiler frontend)
#   - lld with ld64.lld (Fedora: lld; binary may live in /usr/lib64/llvm*/bin)
#
# Environment overrides:
#   ZIG           path to the zig executable            (default: zig)
#   LD64_LLD      path to ld64.lld                      (default: ld64.lld)
#   LD64_LIBDIR   extra directory for ld64.lld shared libs (default: none)
#   OUT           output path (default: src/iospatcher/resources/libIOSCompat.dylib)
#   MIN_OS        deployment target for the dylib       (default: 12.0)
#   SDK_VERSION   LC_BUILD_VERSION sdk value            (default: 17.0)
#
# The TAPI stubs in runtime/stubs describe only the libSystem / libobjc
# symbols the dylib imports; they are link-time descriptions, not Apple code.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC_DIR="$HERE/runtime/src"
STUBS_DIR="$HERE/runtime/stubs"
OUT="${OUT:-$HERE/src/iospatcher/resources/libIOSCompat.dylib}"
ZIG="${ZIG:-zig}"
LD64_LLD="${LD64_LLD:-ld64.lld}"
LD64_LIBDIR="${LD64_LIBDIR:-}"
MIN_OS="${MIN_OS:-12.0}"
SDK_VERSION="${SDK_VERSION:-17.0}"

for tool in "$ZIG" "$LD64_LLD"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool not found: $tool" >&2
        echo "       install zig and lld (ld64.lld), or set ZIG / LD64_LLD" >&2
        exit 1
    fi
done

BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/iospatcher-runtime.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

CFLAGS=(
    -target "aarch64-ios.${MIN_OS}"
    -DIC_FREESTANDING
    -O2
    -fno-stack-protector
    -fno-sanitize=all
    -fvisibility=hidden
    -Wall
    -Wextra
    -Wno-unused-parameter
    -I "$SRC_DIR"
)

echo "Compiling runtime sources with $ZIG (target aarch64-ios, min iOS $MIN_OS)"
"$ZIG" cc "${CFLAGS[@]}" -c "$SRC_DIR/compat_logic.c" -o "$BUILD_DIR/compat_logic.o"
"$ZIG" cc "${CFLAGS[@]}" -c "$SRC_DIR/ioscompat.c" -o "$BUILD_DIR/ioscompat.o"

echo "Linking $OUT with $LD64_LLD"
mkdir -p "$(dirname "$OUT")"
LINK_ENV=()
if [[ -n "$LD64_LIBDIR" ]]; then
    LINK_ENV=(env "LD_LIBRARY_PATH=$LD64_LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}")
fi
"${LINK_ENV[@]}" "$LD64_LLD" \
    -arch arm64 \
    -platform_version ios "$MIN_OS" "$SDK_VERSION" \
    -dylib \
    -install_name @rpath/libIOSCompat.dylib \
    -current_version 1.0.0 \
    -compatibility_version 1.0.0 \
    -headerpad 0x100 \
    -o "$OUT" \
    "$BUILD_DIR/compat_logic.o" "$BUILD_DIR/ioscompat.o" \
    -L "$STUBS_DIR" -lSystem -lobjc

echo "Built $OUT ($(wc -c < "$OUT") bytes)"
