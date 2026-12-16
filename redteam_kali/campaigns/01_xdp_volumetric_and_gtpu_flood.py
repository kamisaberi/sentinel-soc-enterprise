import socket
import time


def run(vm2_ip: str = "10.50.0.20", vm3_ip: str = "10.50.0.30", packets: int = 1500) -> dict:
    """Sends high-rate UDP/5G GTP-U & HTTP bursts targeting VM-2 & VM-3 NICs."""
    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    gtpu_hdr = bytes.fromhex("30ff001000000001") + b"SENTINEL_GTPU_FLOOD"
    sent = 0
    for i in range(packets):
        try:
            sock.sendto(gtpu_hdr, (vm2_ip, 2152))
            if i % 3 == 0:
                sock.sendto(gtpu_hdr, (vm3_ip, 2152))
            sent += 1
        except OSError:
            break
    sock.close()
    return {"campaign": "01_xdp_gtpu_flood", "packets_sent": sent, "elapsed_s": round(time.perf_counter() - t0, 3)}
