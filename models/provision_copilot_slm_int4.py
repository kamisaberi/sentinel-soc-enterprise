#!/usr/bin/env python3
"""
Blackbox Sentinel Sovereign SOC — Air-Gapped OpenVINO-GenAI INT4 SLM Provisioner
Downloads pre-quantized OpenVINO INT4 IR weights (zero FP16 checkpoint bloat)
directly into sentinel-fs (~/.sentinel/models/ir_registry/copilot_slm_int4_ov/)
and verifies CPU inference.
"""

import argparse
import shutil
import time
from pathlib import Path

MODELS = {
    "qwen2.5-0.5b": "OpenVINO/Qwen2.5-0.5B-Instruct-int4-ov",
    "qwen2.5-1.5b": "OpenVINO/Qwen2.5-1.5B-Instruct-int4-ov",
    "phi-3.5-mini": "OpenVINO/Phi-3.5-mini-instruct-int4-ov",
}

DEFAULT_SENTINEL_FS_SLM_DIR = str(
    Path.home() / ".sentinel" / "models" / "ir_registry" / "copilot_slm_int4_ov"
)


def main() -> int:
    ap = argparse.ArgumentParser(description="Provision pre-quantized OpenVINO INT4 IR for Sovereign Copilot")
    ap.add_argument("--preset", choices=list(MODELS.keys()), default="qwen2.5-0.5b",
                    help="Default qwen2.5-0.5b (~420 MB) fits safely in constrained disk environments")
    ap.add_argument("--repo-id", default="", help="Optional custom HuggingFace OpenVINO IR repository ID")
    ap.add_argument("--target-dir",
                    default=DEFAULT_SENTINEL_FS_SLM_DIR,
                    help="Destination IR directory inside sentinel-fs")
    ap.add_argument("--also-install-opt", action="store_true",
                    help="Mirror provisioned IR into /opt/sentinel-soc/models/ir_registry/copilot_slm_int4_ov")
    args = ap.parse_args()

    repo_id = args.repo_id or MODELS[args.preset]
    out_dir = Path(args.target_dir)
    out_dir.parent.mkdir(parents=True, exist_ok=True)

    free_gb = shutil.disk_usage(out_dir.parent).free / (1024.0 ** 3)
    print(f"[*] Free disk on {out_dir.parent}: {free_gb:.2f} GiB | Target repo: {repo_id}")
    if free_gb < 1.5:
        print("[ERROR] Insufficient disk space (<1.5 GiB free). Free space before provisioning.")
        return 1

    try:
        from huggingface_hub import snapshot_download
    except ImportError:
        print("[ERROR] huggingface_hub not installed in active Python environment.")
        return 1

    print(f"[*] Downloading pre-quantized OpenVINO INT4 IR -> {out_dir} ...")
    snapshot_download(
        repo_id=repo_id,
        local_dir=str(out_dir),
        local_dir_use_symlinks=False,
    )

    xml = out_dir / "openvino_model.xml"
    if not xml.exists():
        print(f"[ERROR] Missing {xml} after download.")
        return 1

    import openvino_genai as ov_genai
    print("[*] Warming OpenVINO-GenAI LLMPipeline on CPU for smoke verification...")
    t0 = time.perf_counter()
    pipe = ov_genai.LLMPipeline(str(out_dir), "CPU")
    load_s = time.perf_counter() - t0

    t1 = time.perf_counter()
    out = pipe.generate(
        "Summarize in one sentence why eBPF/XDP and Nagumo Control Barrier Functions protect SCADA PLCs.",
        max_new_tokens=40,
    )
    gen_ms = (time.perf_counter() - t1) * 1000.0
    print(f"[PASS] Model loaded in {load_s:.2f}s | 40-token smoke gen in {gen_ms:.1f} ms ({gen_ms / 40.0:.1f} ms/tok)")
    print(f"[SAMPLE] {out}")

    if args.also_install_opt:
        opt_dir = Path("/opt/sentinel-soc/models/ir_registry/copilot_slm_int4_ov")
        if opt_dir.exists():
            shutil.rmtree(opt_dir)
        shutil.copytree(out_dir, opt_dir)
        print(f"[PASS] Mirrored INT4 IR to {opt_dir}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())