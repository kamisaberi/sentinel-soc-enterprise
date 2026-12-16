#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/kami/sentinel-soc-enterprise"
BUILD="$ROOT/build"
DIST="$ROOT/packaging/dist"
VER="1.0.0"

rm -rf "$DIST/pkg_stage"
mkdir -p "$DIST/pkg_stage"

build_pkg() {
    local name="$1"
    local stage="$DIST/pkg_stage/${name}_${VER}_amd64"
    mkdir -p "$stage/DEBIAN"
    dpkg-deb --root-owner-group --build "$stage" "$DIST/${name}_${VER}_amd64.deb"
}

# ------------------------------------------------------------------------------
# 1. sentinel-soc-manager_1.0.0_amd64.deb
# ------------------------------------------------------------------------------
M="$DIST/pkg_stage/sentinel-soc-manager_${VER}_amd64"
mkdir -p "$M/DEBIAN" "$M/opt/sentinel-soc/bin" "$M/opt/sentinel-soc/models" \
         "$M/opt/sentinel-soc/web_console" "$M/opt/sentinel-soc/forge_worker" \
         "$M/etc/sentinel-soc" "$M/etc/systemd/system"

cp "$BUILD/manager/sentinel-managerd" "$M/opt/sentinel-soc/bin/"
cp "$BUILD/manager/sentinel-manager-ctl" "$M/opt/sentinel-soc/bin/"
cp -r "$ROOT/models/ir_registry" "$M/opt/sentinel-soc/models/"
cp "$ROOT/models/manifest.json" "$M/opt/sentinel-soc/models/"
cp "$ROOT/ui/web_console/index.html" "$M/opt/sentinel-soc/web_console/"
cp -r "$ROOT/forge_worker/sentinel_forge_worker" "$M/opt/sentinel-soc/forge_worker/"
mkdir -p "$M/var/lib/sentinel-soc"
cp "$ROOT/manager/configs/automation_policies.yaml" "$M/etc/sentinel-soc/"
cp "$ROOT/packaging/configs/manager_vm1.yaml" "$M/etc/sentinel-soc/manager_vm1.yaml"
cp "$ROOT/packaging/systemd/sentinel-managerd.service" "$M/etc/systemd/system/"

cat << 'CTRL' > "$M/DEBIAN/control"
Package: sentinel-soc-manager
Version: 1.0.0
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Kamran Saberifard <kamran.saberifard@aryorithm.com>
Description: Blackbox Sentinel Sovereign Cyber-Physical SOC Manager (OpenVINO Server)
CTRL
dpkg-deb --root-owner-group --build "$M" "$DIST/sentinel-soc-manager_${VER}_amd64.deb"

# ------------------------------------------------------------------------------
# 2. sentinel-soc-client_1.0.0_amd64.deb
# ------------------------------------------------------------------------------
C="$DIST/pkg_stage/sentinel-soc-client_${VER}_amd64"
mkdir -p "$C/DEBIAN" "$C/opt/sentinel-soc/bin" "$C/opt/sentinel-soc/lib" \
         "$C/opt/sentinel-soc/ebpf" "$C/opt/sentinel-soc/models" \
         "$C/etc/sentinel-soc" "$C/etc/systemd/system"

cp "$BUILD/client/sentinel-agentd" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel-agent-ctl" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel-vm2-it-target" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel-vm3-ot-plant" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel_xdp_guard.bpf.o" "$C/opt/sentinel-soc/ebpf/"
cp -L "$BUILD/guard_libs/"*.so "$C/opt/sentinel-soc/lib/"
cp -r "$ROOT/models/ir_registry" "$C/opt/sentinel-soc/models/"
mkdir -p "$C/var/lib/sentinel-soc"
cp "$ROOT/client/configs/local_criteria_defaults.yaml" "$C/etc/sentinel-soc/"
cp "$ROOT/packaging/configs/agent_vm2_it_canary.yaml" "$C/etc/sentinel-soc/"
cp "$ROOT/packaging/configs/agent_vm3_ot_cps.yaml" "$C/etc/sentinel-soc/"
cp "$C/etc/sentinel-soc/agent_vm2_it_canary.yaml" "$C/etc/sentinel-soc/agent_active.yaml"
cp "$ROOT/packaging/systemd/sentinel-agentd.service" "$C/etc/systemd/system/"

cat << 'CTRL' > "$C/DEBIAN/control"
Package: sentinel-soc-client
Version: 1.0.0
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Kamran Saberifard <kamran.saberifard@aryorithm.com>
Description: Blackbox Sentinel Sovereign Agent (eBPF/XDP + 5 C++20 Guards + OpenVINO)
CTRL
dpkg-deb --root-owner-group --build "$C" "$DIST/sentinel-soc-client_${VER}_amd64.deb"

# ------------------------------------------------------------------------------
# 3. sentinel-studio-qt_1.0.0_amd64.deb
# ------------------------------------------------------------------------------
Q="$DIST/pkg_stage/sentinel-studio-qt_${VER}_amd64"
mkdir -p "$Q/DEBIAN" "$Q/opt/sentinel-soc/bin" "$Q/usr/share/applications"
cp "$BUILD/ui/qt6_command_center/sentinel-studio-qt" "$Q/opt/sentinel-soc/bin/"

cat << 'DESK' > "$Q/usr/share/applications/sentinel-studio-qt.desktop"
[Desktop Entry]
Name=Blackbox Sentinel Sovereign SOC Studio
Exec=/opt/sentinel-soc/bin/sentinel-studio-qt
Type=Application
Categories=System;Security;
DESK

cat << 'CTRL' > "$Q/DEBIAN/control"
Package: sentinel-studio-qt
Version: 1.0.0
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Kamran Saberifard <kamran.saberifard@aryorithm.com>
Description: Blackbox Sentinel 60 FPS Native Qt6 Command Center
CTRL
dpkg-deb --root-owner-group --build "$Q" "$DIST/sentinel-studio-qt_${VER}_amd64.deb"

rm -rf "$DIST/pkg_stage"
ls -lh "$DIST/"*.deb
