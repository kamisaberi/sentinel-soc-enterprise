#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/kami/sentinel-soc-enterprise"
DIST="$ROOT/packaging/dist"
ARCHIVE_DEST="/home/kami/sentinel-docs/temp/sentinel_soc_enterprise"
RELEASE_TAG="v1.0.0-commercial-final"
BUNDLE_NAME="sentinel-soc-enterprise-${RELEASE_TAG}"
STAGE_DIR="/tmp/${BUNDLE_NAME}"

echo "=================================================================="
echo "  BLACKBOX SENTINEL SOVEREIGN SOC — FINAL RELEASE ARCHIVAL        "
echo "=================================================================="

# 1. Ensure latest packages and tests are clean
"$ROOT/scripts/build_all_and_packages.sh"

# 2. Prepare staging directory
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"/{binaries,packages,models,configs,redteam,deployment,docs,checksums}

# 3. Harvest release deliverables
echo "[+] Harvesting standalone .deb installers..."
cp "$DIST/"*.deb "$STAGE_DIR/packages/"

echo "[+] Harvesting compiled C++20 daemons and utilities..."
cp "$ROOT/build/manager/sentinel-managerd" "$STAGE_DIR/binaries/"
cp "$ROOT/build/manager/sentinel-manager-ctl" "$STAGE_DIR/binaries/"
cp "$ROOT/build/client/sentinel-agentd" "$STAGE_DIR/binaries/"
cp "$ROOT/build/client/sentinel-agent-ctl" "$STAGE_DIR/binaries/"
cp "$ROOT/build/client/sentinel-vm2-it-target" "$STAGE_DIR/binaries/"
cp "$ROOT/build/client/sentinel-vm3-ot-plant" "$STAGE_DIR/binaries/"
cp "$ROOT/build/ui/qt6_command_center/sentinel-studio-qt" "$STAGE_DIR/binaries/"
cp "$ROOT/build/client/sentinel_xdp_guard.bpf.o" "$STAGE_DIR/binaries/"

echo "[+] Harvesting OpenVINO baseline and adapted IR models..."
cp -r "${SENTINEL_FS_IR:-$HOME/.sentinel/models/ir_registry}" "$STAGE_DIR/models/"
cp "$ROOT/models/manifest.json" "$STAGE_DIR/models/"

echo "[+] Harvesting production configs and systemd units..."
cp -r "$ROOT/packaging/configs/"* "$STAGE_DIR/configs/"
cp -r "$ROOT/packaging/systemd/"* "$STAGE_DIR/configs/"

echo "[+] Harvesting Kali Linux Red-Team Suite..."
cp -r "$ROOT/redteam_kali/"* "$STAGE_DIR/redteam/"

echo "[+] Harvesting 4-VM VMware deployment automation..."
cp -r "$ROOT/packaging/vmware_4vm/"* "$STAGE_DIR/deployment/"

echo "[+] Harvesting technical documentation and release notes..."
cp "$ROOT/README.md" "$STAGE_DIR/docs/"
cp "$ROOT/PRODUCT_REPORT.md" "$STAGE_DIR/docs/"

# 4. Generate Sealed SHA-256 Checksum Manifest
echo "[+] Generating SHA-256 verification manifest..."
cd "$STAGE_DIR"
find . -type f ! -name "SHA256SUMS.txt" -exec sha256sum {} + | sort > "$STAGE_DIR/checksums/SHA256SUMS.txt"
cp "$STAGE_DIR/checksums/SHA256SUMS.txt" "$STAGE_DIR/SHA256SUMS.txt"

# 5. Build final compressed release tarball
mkdir -p "$ARCHIVE_DEST"
TARBALL_PATH="${ARCHIVE_DEST}/${BUNDLE_NAME}.tar.gz"
echo "[+] Packaging release archive -> ${TARBALL_PATH}..."
tar -czf "$TARBALL_PATH" -C "/tmp" "$BUNDLE_NAME"
rm -rf "$STAGE_DIR"

# 6. Display Release Ledger
echo ""
echo "=================================================================="
echo "  RELEASE BUNDLE GENERATED SUCCESSFULLY                           "
echo "=================================================================="
ls -lh "$TARBALL_PATH"
sha256sum "$TARBALL_PATH"
echo "Archived safely into: ${ARCHIVE_DEST}/"