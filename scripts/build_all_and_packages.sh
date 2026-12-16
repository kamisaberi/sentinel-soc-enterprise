#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/kami/sentinel-soc-enterprise"
BUILD="$ROOT/build"
DIST="$ROOT/packaging/dist"
SKIP_TESTS=0
CLEAN_BUILD=0

for arg in "$@"; do
    case "$arg" in
        --skip-tests) SKIP_TESTS=1 ;;
        --clean)      CLEAN_BUILD=1 ;;
        -h|--help)
            echo "Usage: $0 [--clean] [--skip-tests]"
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $arg" >&2
            exit 1
            ;;
    esac
done

echo "=================================================================="
echo "  BLACKBOX SENTINEL SOVEREIGN SOC — MASTER BUILD & .DEB PACKAGER  "
echo "=================================================================="

if [ "$CLEAN_BUILD" -eq 1 ]; then
    echo "[1/4] Cleaning build directory..."
    rm -rf "$BUILD"
fi

echo "[1/4] Configuring CMake (Release)..."
cmake -S "$ROOT" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release

echo "[2/4] Compiling all C++20 / eBPF / Qt6 targets..."
cmake --build "$BUILD" -j"$(nproc)"

if [ "$SKIP_TESTS" -eq 0 ]; then
    echo "[3/4] Running full CTest qualification suite..."
    ctest --test-dir "$BUILD" --output-on-failure
else
    echo "[3/4] Skipping CTest (--skip-tests specified)."
fi

echo "[4/4] Building standalone Ubuntu 26.04 .deb packages..."
"$ROOT/packaging/build_debs.sh"

echo ""
echo "=== PACKAGE VERIFICATION & SHA-256 MANIFEST ==="
sha256sum "$DIST/"*.deb
for pkg in "$DIST/"*.deb; do
    echo "--- $(basename "$pkg") ---"
    dpkg-deb -f "$pkg" Package Version Architecture Description
done
echo "[PASS] All binaries, tests, and .deb packages built and verified."