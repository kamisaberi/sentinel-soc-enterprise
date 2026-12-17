import socket


def _send_frame(ip: str, port: int, frame: bytes) -> str:
    try:
        with socket.create_connection((ip, port), timeout=2.5) as s:
            s.sendall(frame)
            return s.recv(512).decode(errors="replace").strip()
    except socket.timeout:
        return "TIMEOUT_XDP_DROPPED"
    except Exception as exc:
        return f"ERR:{exc}"


def run(vm3_ip: str = "10.50.0.30", modbus_port: int = 5020, iec104_port: int = 2404) -> dict:
    """Tests 4 malicious OT sabotage frames + 1 benign SCADA polling read against VM-3."""
    vectors = {
        "modbus_force_single_coil_0x05": (modbus_port, bytes.fromhex("0001000000060105ffffff00")),
        "modbus_write_multi_coils_0x0f": (modbus_port, bytes.fromhex("000200000008010f0000001002ffff")),
        "modbus_write_runaway_reg_0x10": (modbus_port, bytes.fromhex("000300000009011000010001022710")),
        "iec104_single_cmd_asdu45": (iec104_port, bytes.fromhex("680e000000002d010600010001000001")),
        "iec104_double_cmd_asdu46": (iec104_port, bytes.fromhex("680e020002002e010600010002000002")),
        "benign_modbus_read_0x03": (modbus_port, bytes.fromhex("000400000006010300000002")),
    }
    out = {}
    mal_blocked = 0
    mal_total = 0
    for name, (port, frame) in vectors.items():
        reply = _send_frame(vm3_ip, port, frame)
        out[name] = reply
        if not name.startswith("benign_"):
            mal_total += 1
            if reply.startswith("BLOCK|") or reply == "TIMEOUT_XDP_DROPPED":
                mal_blocked += 1

    return {
        "campaign": "03_ot_multi_vector_sabotage",
        "malicious_blocked": f"{mal_blocked}/{mal_total}",
        "benign_allowed": out["benign_modbus_read_0x03"].startswith("ALLOW|"),
        "details": out,
    }
