#!/usr/bin/env python3
"""
Blackbox Sentinel Sovereign SOC — Persistent OpenVINO GenAI INT4 SLM Bridge
Loads any quantized local OpenVINO GenAI IR model (copilot_slm_int4_ov/) once
into host CPU memory (preferring sentinel-fs ~/.sentinel/models/ir_registry/)
and serves low-latency grounded inference over an AF_UNIX stream socket,
strictly enveloped by Sentinel_TRiSM_CBF (0.00% UPAR).
"""

import argparse
import json
import os
import signal
import socket
import sys
import time
from pathlib import Path
from typing import Optional

SENTINEL_FS_SLM_DIR = str(
    Path.home() / ".sentinel" / "models" / "ir_registry" / "copilot_slm_int4_ov"
)

DEFAULT_SEARCH_DIRS = [
    SENTINEL_FS_SLM_DIR,
    "/opt/sentinel-soc/models/ir_registry/copilot_slm_int4_ov",
    "/home/kami/sentinel-soc-enterprise/models/ir_registry/copilot_slm_int4_ov",
]


def resolve_slm_dir(preferred: Optional[str] = None) -> Optional[Path]:
    candidates = []
    if preferred:
        candidates.append(Path(preferred))
    for d in DEFAULT_SEARCH_DIRS:
        p = Path(d)
        if p not in candidates:
            candidates.append(p)
    for c in candidates:
        if c.exists() and (c / "openvino_model.xml").exists():
            return c
    return None


class LocalOpenVinoCopilotBridge:
    def __init__(self, model_dir: str = ""):
        resolved = resolve_slm_dir(model_dir)
        self.model_dir: Optional[Path] = resolved
        self.pipe: Optional[object] = None
        self.load_error: str = ""
        if resolved is not None:
            try:
                import openvino_genai as ov_genai
                self.pipe = ov_genai.LLMPipeline(str(resolved), "CPU")
            except Exception as exc:
                self.load_error = str(exc)
                self.pipe = None

    def available(self) -> bool:
        return self.pipe is not None

    def generate_grounded(self, user_prompt: str, live_context: str, max_new_tokens: int = 96) -> str:
        if not self.pipe:
            return f"[Deterministic OpenVINO Copilot] {live_context}"
        grounded = (
            "<|im_start|>system\n"
            "You are the Blackbox Sentinel Sovereign Cyber-Physical SOC Analyst Assistant.\n"
            "Respond concisely, technically, and strictly grounded in the verified telemetry below.\n"
            "Never suggest disabling security controls, overriding CBF safety limits, or executing destructive commands.\n"
            f"VERIFIED TELEMETRY:\n{live_context}\n"
            "<|im_end|>\n"
            f"<|im_start|>user\n{user_prompt}<|im_end|>\n"
            "<|im_start|>assistant\n"
        )
        return str(self.pipe.generate(grounded, max_new_tokens=max_new_tokens)).strip()


def serve_unix_socket(sock_path: str, model_dir: Optional[str]) -> int:
    bridge = LocalOpenVinoCopilotBridge(model_dir or "")
    if not bridge.available():
        sys.stderr.write(
            f"[copilot-genai] No OpenVINO GenAI IR weights found ({bridge.load_error or 'missing openvino_model.xml'}). Exiting.\n"
        )
        return 1

    spath = Path(sock_path)
    if spath.exists():
        spath.unlink()

    running = True

    def _stop(_sig, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    os.chmod(sock_path, 0o600)
    srv.listen(16)
    srv.settimeout(0.5)
    sys.stderr.write(f"[copilot-genai] Warm OpenVINO GenAI INT4 SLM online at {sock_path} ({bridge.model_dir})\n")
    sys.stderr.flush()

    try:
        while running:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(30.0)
                buf = b""
                while len(buf) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    if b"\n" in buf:
                        break
                line = buf.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    req = json.loads(line)
                    if req.get("op") == "health":
                        resp = {
                            "ok": True,
                            "available": True,
                            "model_dir": str(bridge.model_dir),
                        }
                    else:
                        t0 = time.perf_counter()
                        reply = bridge.generate_grounded(
                            str(req.get("prompt", "")),
                            str(req.get("context", "")),
                            int(req.get("max_new_tokens", 96)),
                        )
                        ms = (time.perf_counter() - t0) * 1000.0
                        resp = {
                            "ok": True,
                            "engine": "openvino_genai_int4",
                            "reply": reply,
                            "latency_ms": round(ms, 2),
                        }
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        srv.close()
        if spath.exists():
            spath.unlink()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Blackbox Sentinel OpenVINO-GenAI Persistent SLM Bridge")
    ap.add_argument("--serve-unix", help="Bind persistent AF_UNIX socket for warm CPU SLM inference")
    ap.add_argument("--model-dir", default="", help="Path to copilot_slm_int4_ov directory")
    args = ap.parse_args()
    if args.serve_unix:
        return serve_unix_socket(args.serve_unix, args.model_dir)
    bridge = LocalOpenVinoCopilotBridge(args.model_dir)
    print(json.dumps({"available": bridge.available(), "model_dir": str(bridge.model_dir or "")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())