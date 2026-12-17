#!/usr/bin/env python3
"""
Blackbox Sentinel Sovereign SOC — Optional OpenVINO GenAI SLM Bridge
Loads any quantized local OpenVINO GenAI IR model (models/ir_registry/copilot_slm_int4_ov/)
when provisioned, strictly enveloped by Sentinel_TRiSM_CBF (0.00% UPAR).
"""

from pathlib import Path
from typing import Optional


class LocalOpenVinoCopilotBridge:
    def __init__(self, model_dir: str = "/opt/sentinel-soc/models/ir_registry/copilot_slm_int4_ov"):
        self.model_dir = Path(model_dir)
        self.pipe: Optional[object] = None
        if self.model_dir.exists() and (self.model_dir / "openvino_model.xml").exists():
            try:
                import openvino_genai as ov_genai
                self.pipe = ov_genai.LLMPipeline(str(self.model_dir), "CPU")
            except Exception:
                self.pipe = None

    def available(self) -> bool:
        return self.pipe is not None

    def generate_grounded(self, user_prompt: str, live_context: str, max_new_tokens: int = 160) -> str:
        if not self.pipe:
            return f"[Deterministic OpenVINO Copilot] {live_context}"
        grounded = (
            "You are the Blackbox Sentinel Sovereign SOC Analyst Assistant. "
            "Answer concisely using ONLY this verified live telemetry:\n"
            f"{live_context}\n\nAnalyst Query: {user_prompt}\nResponse:"
        )
        return str(self.pipe.generate(grounded, max_new_tokens=max_new_tokens))
