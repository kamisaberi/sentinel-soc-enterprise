import socket

def run(vm2_ip: str = "10.50.0.20", vm3_ip: str = "10.50.0.30",
        vm2_decoy_port: int = 2222, vm3_decoy_port: int = 5030,
        source_ip: str = None) -> dict:
    captured = {}
    for label, ip, port, payload in [
        ("vm2_ssh_decoy", vm2_ip, vm2_decoy_port, b"SSH-2.0-KaliLateralProbe\r\n"),
        ("vm3_modbus_decoy", vm3_ip, vm3_decoy_port, bytes.fromhex("000200000006010300000010")),
    ]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2.5)
            if source_ip:
                s.bind((source_ip, 0))
            s.connect((ip, port))
            banner = s.recv(256)
            s.sendall(payload)
            captured[label] = {"connected": True, "banner": banner.decode(errors="replace").strip()}
            s.close()
        except socket.timeout:
            captured[label] = {"connected": False, "detail": "TIMEOUT_XDP_DROPPED"}
        except Exception as exc:
            captured[label] = {"connected": False, "detail": str(exc)}
    return {"campaign": "04_honeynet_lateral_lure", "source_ip": source_ip or "default", **captured}
