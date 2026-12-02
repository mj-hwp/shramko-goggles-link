#!/bin/bash
# Build the pinned Goggles 3 receiver on macOS; never deploys to hardware.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$ROOT/_upstream/natartos"
PIN=f51ba1de3c288e4bd931928750f281b464577c9e
OUT="$ROOT/work/receiver-build"
: "${NDKBIN:?Set NDKBIN to the macOS Android NDK toolchains/llvm/prebuilt/darwin-x86_64/bin directory}"
CLANG="$NDKBIN/aarch64-linux-android28-clang"
STRIP="$NDKBIN/llvm-strip"

[[ "$(git -C "$SRC" rev-parse HEAD)" == "$PIN" ]] || { echo 'Receiver source does not match the pinned commit.' >&2; exit 1; }
[[ -z "$(git -C "$SRC" status --porcelain)" ]] || { echo 'Receiver source has local changes.' >&2; exit 1; }
[[ -x "$CLANG" && -x "$STRIP" ]] || { echo 'Android NDK compiler or strip tool missing.' >&2; exit 1; }
mkdir -p "$OUT"
MOD_FLAGS=(-shared -fPIC -O2 -fno-builtin -nostdlib "-I$SRC/include" "-I$SRC/mods")
"$CLANG" "${MOD_FLAGS[@]}" -Wl,-soname,natartos_loader.so -o "$OUT/natartos_loader.so" "$SRC/src/natartos_loader.c"
"$CLANG" "${MOD_FLAGS[@]}" -Wl,-soname,hook_overlay.so -o "$OUT/hook_overlay.so" "$SRC/mods/overlay/mod.c"
"$CLANG" "${MOD_FLAGS[@]}" -Wl,-soname,hook_menu.so -o "$OUT/hook_menu.so" "$SRC/mods/menu/mod.c"
"$CLANG" "${MOD_FLAGS[@]}" -Wl,-soname,mod_zuim_eyepiece.so -o "$OUT/mod_zuim_eyepiece.so" "$SRC/mods/eyepiece/mod.c"
BR="$SRC/mods/eyepiece/bridge"
"$CLANG" -O2 -Wall -Wextra -Wno-unused-parameter -std=gnu11 \
    -ffunction-sections -fdata-sections -Wl,--gc-sections -o "$OUT/eyepiece_bridge" \
    "$BR/eyepiece_bridge.c" "$BR/swdec.c" "$BR/hwdec.c" "$BR/dispout.c" \
    "$BR/yuv2fb.c" "$BR/fbout.c" "$BR/fbtext.c" "$BR/headtrack.c" -ldl -lm
"$STRIP" "$OUT/eyepiece_bridge"
cp "$ROOT/goggles-mods/dist/inject.sh" "$OUT/inject.sh"
(
    cd "$OUT"
    shasum -a 256 natartos_loader.so hook_overlay.so hook_menu.so mod_zuim_eyepiece.so eyepiece_bridge inject.sh > SHA256SUMS.txt
    shasum -a 256 -c SHA256SUMS.txt
)
printf 'Receiver built from %s in %s\n' "$PIN" "$OUT"
