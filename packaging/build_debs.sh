#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/kami/sentinel-soc-enterprise"
BUILD="$ROOT/build"
DIST="$ROOT/packaging/dist"
VER="1.0.0"

rm -rf "$DIST/pkg_stage"
mkdir -p "$DIST/pkg_stage"

bundle_openvino_libs() {
    local libdir="$1"
    mkdir -p "$libdir/openvino-2024.0.0"
    cp -L /usr/lib/libopenvino.so.2400 "$libdir/"
    cp -L /usr/lib/libopenvino_ir_frontend.so.2400 "$libdir/"
    cp -L /usr/lib/libopenvino_onnx_frontend.so.2400 "$libdir/"
    cp -L /usr/lib/openvino-2024.0.0/libopenvino_intel_cpu_plugin.so "$libdir/openvino-2024.0.0/"
    cp -L /usr/lib/openvino-2024.0.0/cache.json "$libdir/openvino-2024.0.0/"
}

write_ld_postinst() {
    local stage="$1"
    mkdir -p "$stage/etc/ld.so.conf.d"
    echo "/opt/sentinel-soc/lib" > "$stage/etc/ld.so.conf.d/sentinel-soc.conf"
    cat << 'POST' > "$stage/DEBIAN/postinst"
#!/usr/bin/env bash
set -e
mkdir -p /var/lib/sentinel-soc
if [ ! -e /usr/lib/openvino-2024.0.0 ]; then
    ln -s /opt/sentinel-soc/lib/openvino-2024.0.0 /usr/lib/openvino-2024.0.0
fi
ldconfig
POST
    chmod 0755 "$stage/DEBIAN/postinst"
}

# ------------------------------------------------------------------------------
# 1. sentinel-soc-manager_1.0.0_amd64.deb (Self-Contained OpenVINO Server)
# ------------------------------------------------------------------------------
M="$DIST/pkg_stage/sentinel-soc-manager_${VER}_amd64"
mkdir -p "$M/DEBIAN" "$M/opt/sentinel-soc/bin" "$M/opt/sentinel-soc/lib" \
         "$M/opt/sentinel-soc/models" "$M/opt/sentinel-soc/web_console" \
         "$M/opt/sentinel-soc/forge_worker" "$M/etc/sentinel-soc" \
         "$M/etc/systemd/system" "$M/var/lib/sentinel-soc"

cp "$BUILD/manager/sentinel-managerd" "$M/opt/sentinel-soc/bin/"
cp "$BUILD/manager/sentinel-manager-ctl" "$M/opt/sentinel-soc/bin/"
bundle_openvino_libs "$M/opt/sentinel-soc/lib"
cp -L "$BUILD/guard_libs/"*.so "$M/opt/sentinel-soc/lib/"
cp -r "${SENTINEL_FS_IR:-$HOME/.sentinel/models/ir_registry}" "$M/opt/sentinel-soc/models/"
cp "$ROOT/models/manifest.json" "$M/opt/sentinel-soc/models/"
cp -r "$ROOT/ui/web_console/." "$M/opt/sentinel-soc/web_console/"
cp -r "$ROOT/forge_worker/sentinel_forge_worker" "$M/opt/sentinel-soc/forge_worker/"
cp "$ROOT/manager/configs/automation_policies.yaml" "$M/etc/sentinel-soc/"
cp "$ROOT/packaging/configs/manager_vm1.yaml" "$M/etc/sentinel-soc/manager_vm1.yaml"
cp "$ROOT/packaging/systemd/sentinel-managerd.service" "$M/etc/systemd/system/"
write_ld_postinst "$M"

cat << 'CTRL' > "$M/DEBIAN/control"
Package: sentinel-soc-manager
Version: 1.0.0
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Kamran Saberifard <kamran.saberifard@aryorithm.com>
Description: Blackbox Sentinel Sovereign Cyber-Physical SOC Manager (Self-Contained OpenVINO Server)
CTRL
dpkg-deb --root-owner-group --build "$M" "$DIST/sentinel-soc-manager_${VER}_amd64.deb"

# ------------------------------------------------------------------------------
# 2. sentinel-soc-client_1.0.0_amd64.deb (Self-Contained eBPF/XDP + 5 Guards + OpenVINO)
# ------------------------------------------------------------------------------
C="$DIST/pkg_stage/sentinel-soc-client_${VER}_amd64"
mkdir -p "$C/DEBIAN" "$C/opt/sentinel-soc/bin" "$C/opt/sentinel-soc/lib" \
         "$C/opt/sentinel-soc/ebpf" "$C/opt/sentinel-soc/models" \
         "$C/etc/sentinel-soc" "$C/etc/systemd/system" "$C/var/lib/sentinel-soc"

cp "$BUILD/client/sentinel-agentd" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel-agent-ctl" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel-vm2-it-target" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel-vm3-ot-plant" "$C/opt/sentinel-soc/bin/"
cp "$BUILD/client/sentinel_xdp_guard.bpf.o" "$C/opt/sentinel-soc/ebpf/"
cp "$BUILD/client/sentinel_lsm_wx.bpf.o" "$C/opt/sentinel-soc/ebpf/"
cp "$BUILD/client/sentinel_syscall_prov.bpf.o" "$C/opt/sentinel-soc/ebpf/"
cp -L "$BUILD/guard_libs/"*.so "$C/opt/sentinel-soc/lib/"
cp -L /usr/local/lib/libblackbox.so.1 "$C/opt/sentinel-soc/lib/"
cp -L /usr/local/lib/libxinfer.so.1 "$C/opt/sentinel-soc/lib/"
bundle_openvino_libs "$C/opt/sentinel-soc/lib"
cp -r "${SENTINEL_FS_IR:-$HOME/.sentinel/models/ir_registry}" "$C/opt/sentinel-soc/models/"
cp "$ROOT/client/configs/local_criteria_defaults.yaml" "$C/etc/sentinel-soc/"
cp "$ROOT/packaging/configs/agent_vm2_it_canary.yaml" "$C/etc/sentinel-soc/"
cp "$ROOT/packaging/configs/agent_vm3_ot_cps.yaml" "$C/etc/sentinel-soc/"
cp "$ROOT/packaging/configs/agent_vm2_it_canary.yaml" "$C/etc/sentinel-soc/agent_active.yaml"
cp "$ROOT/packaging/systemd/sentinel-agentd.service" "$C/etc/systemd/system/"
cp "$ROOT/packaging/systemd/sentinel-vm2-it-target.service" "$C/etc/systemd/system/"
cp "$ROOT/packaging/systemd/sentinel-vm3-ot-plant.service" "$C/etc/systemd/system/"
write_ld_postinst "$C"

cat << 'CTRL' > "$C/DEBIAN/control"
Package: sentinel-soc-client
Version: 1.0.0
Section: admin
Priority: optional
Architecture: amd64
Maintainer: Kamran Saberifard <kamran.saberifard@aryorithm.com>
Description: Blackbox Sentinel Sovereign Agent (eBPF/XDP + BPF-LSM + Provenance + 5 C++20 Guards + Self-Contained OpenVINO)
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
