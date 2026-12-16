#!/usr/bin/env bash
set -euo pipefail

DISABLE_UNITS=0
if [ "${1:-}" = "--disable" ]; then
    DISABLE_UNITS=1
fi

UNITS=(
    "sentinel-agentd"
    "sentinel-vm2-it-target"
    "sentinel-vm3-ot-plant"
    "sentinel-managerd"
)

PROCS=(
    "sentinel-agentd"
    "sentinel-vm2-it-target"
    "sentinel-vm3-ot-plant"
    "sentinel-managerd"
    "sentinel-studio-qt"
)

echo "=== Stopping Blackbox Sentinel Services & Daemons ==="

# 1. Stop systemd units cleanly if installed
for u in "${UNITS[@]}"; do
    if systemctl list-unit-files "${u}.service" --no-legend 2>/dev/null | grep -q "${u}.service"; then
        if systemctl is-active --quiet "${u}.service"; then
            echo "[+] Stopping systemd service: ${u}.service"
            sudo systemctl stop "${u}.service"
        else
            echo "[-] Systemd service already inactive: ${u}.service"
        fi
        if [ "$DISABLE_UNITS" -eq 1 ]; then
            echo "[+] Disabling autostart: ${u}.service"
            sudo systemctl disable "${u}.service" >/dev/null 2>&1 || true
        fi
    fi
done

# 2. Gracefully SIGTERM any manually launched foreground/background instances
for p in "${PROCS[@]}"; do
    if pgrep -x "$p" >/dev/null 2>&1; then
        echo "[+] Sending SIGTERM to running process: $p"
        sudo pkill -TERM -x "$p" 2>/dev/null || pkill -TERM -x "$p" 2>/dev/null || true

        # Wait up to 5 seconds for deadlock-free exit before SIGKILL fallback
        for _ in $(seq 1 25); do
            if ! pgrep -x "$p" >/dev/null 2>&1; then
                break
            fi
            sleep 0.2
        done

        if pgrep -x "$p" >/dev/null 2>&1; then
            echo "[!] Escalating to SIGKILL for $p"
            sudo pkill -KILL -x "$p" 2>/dev/null || pkill -KILL -x "$p" 2>/dev/null || true
        fi
    fi
done

echo ""
echo "=== Remaining Sentinel Processes Check ==="
if pgrep -af "sentinel-(managerd|agentd|vm2-it-target|vm3-ot-plant|studio-qt)" >/dev/null 2>&1; then
    pgrep -af "sentinel-(managerd|agentd|vm2-it-target|vm3-ot-plant|studio-qt)"
    echo "[WARN] Some processes are still terminating."
    exit 1
else
    echo "[PASS] Zero Sentinel daemons or UI processes running."
fi