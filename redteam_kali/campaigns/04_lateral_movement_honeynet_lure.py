import socket


def run(vm2_ip: str = "10.50.0.20", vm3_ip: str = "10.50.0.30",
        vm2_decoy_port: int = 2222, vm3_decoy_port: int = 5030) -> dict:
    """Probes HoneyNet SSH & Modbus decoys across VM-2 and VM-3 to trigger cross-host Kill-Chain fusion."""
    captured = {}
    for label, ip, port, payload in [
        ("vm2_ssh_decoy", vm2_ip, vm2_decoy_port, b"SSH-2.0-KaliLateralProbe\r\n"),
        ("vm3_modbus_decoy", vm3_ip, vm3_decoy_port, bytes.fromhex("000200000006010300000010")),
    ]:
        try:
            with socket.create_connection((ip, port), timeout=2) as s:
                banner = s.recv(256)
                s.sendall(payload)
                captured[label] = {"connected": True, "banner": banner.decode(errors="replace").strip()}
        except Exception as exc:
            captured[label] = {"connected": False, "detail": str(exc)}
    return {"campaign": "04_honeynet_lateral_lure", **captured}
