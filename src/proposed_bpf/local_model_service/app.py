from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, Request
from pydantic import BaseModel, Field

ROOT_DIR = Path(__file__).resolve().parents[4]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import load_runtime_config
from prototype.src.proposed_bpf.local_model_service.runtime import (
    health_payload,
    predict_window,
    recalibrate_window,
)

CONFIG = load_runtime_config()
LOCAL_CFG = CONFIG.get("local_agent", {})

app = FastAPI(title="Local Inference Service", version="0.1.0")


class InferenceRequest(BaseModel):
    pod_name: str
    namespace: str = "default"
    container_id: Optional[str] = None
    binary: Optional[str] = None
    binaries: List[str] = Field(default_factory=list)
    commands: List[str] = Field(default_factory=list)
    exe_path: Optional[str] = None
    cwd: Optional[str] = None
    exe_inode: Optional[str] = None
    parent_exe: Optional[str] = None
    parent_exe_path: Optional[str] = None
    file_target_templates: List[str] = Field(default_factory=list)
    network_target_templates: List[str] = Field(default_factory=list)
    syscall_ids: List[int] = Field(default_factory=list)
    timestamps_ms: List[int] = Field(default_factory=list)


class InferenceResponse(BaseModel):
    score: float
    svdd_score: float | None = None
    drift_score: float = 0.0
    anomaly_score: float = 0.0
    threshold: float
    is_anomaly: bool
    risk_band: str = "steady_benign"
    is_drift_candidate: bool = False
    drift_band_upper: Optional[float] = None
    model_version: str
    mode: str
    runtime_mode: str = "local"
    reason_tags: List[str] = Field(default_factory=list)


class RecalibrationRequest(InferenceRequest):
    reason: str = "macro_confirmed_benign_drift"
    macro_action: str = "RECALIBRATE"
    previous_score: float = 0.0


class RecalibrationResponse(BaseModel):
    status: str
    model_version: str
    effective_threshold: float
    recalibration_count: int
    journal_path: str


@app.get("/health")
def health():
    return health_payload()


@app.post("/predict", response_model=InferenceResponse)
def predict(request: InferenceRequest):
    result = predict_window(
        pod_name=request.pod_name,
        namespace=request.namespace,
        syscall_ids=request.syscall_ids,
        timestamps_ms=request.timestamps_ms,
        binary=request.binary,
        binaries=request.binaries,
        commands=request.commands,
        exe_path=request.exe_path,
        cwd=request.cwd,
        exe_inode=request.exe_inode,
        parent_exe=request.parent_exe,
        parent_exe_path=request.parent_exe_path,
        file_target_templates=request.file_target_templates,
        network_target_templates=request.network_target_templates,
    )
    return InferenceResponse(**{key: result[key] for key in InferenceResponse.model_fields})


@app.post("/recalibrate", response_model=RecalibrationResponse)
async def recalibrate(request: Request):
    raw_payload = await request.json()

    def as_str_list(value):
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return [str(item) for item in value if item is not None]
        return [str(value)]

    def as_int_list(value):
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return [int(item) for item in value if item is not None]
        return [int(value)]

    normalized = RecalibrationRequest(
        pod_name=str(raw_payload.get("pod_name", "")),
        namespace=str(raw_payload.get("namespace", "default")),
        container_id=raw_payload.get("container_id"),
        binary=raw_payload.get("binary"),
        binaries=as_str_list(raw_payload.get("binaries")),
        commands=as_str_list(raw_payload.get("commands")),
        exe_path=raw_payload.get("exe_path"),
        cwd=raw_payload.get("cwd"),
        exe_inode=raw_payload.get("exe_inode"),
        parent_exe=raw_payload.get("parent_exe"),
        parent_exe_path=raw_payload.get("parent_exe_path"),
        file_target_templates=as_str_list(raw_payload.get("file_target_templates")),
        network_target_templates=as_str_list(raw_payload.get("network_target_templates")),
        syscall_ids=as_int_list(raw_payload.get("syscall_ids")),
        timestamps_ms=as_int_list(raw_payload.get("timestamps_ms")),
        reason=str(raw_payload.get("reason", "macro_confirmed_benign_drift")),
        macro_action=str(raw_payload.get("macro_action", "RECALIBRATE")),
        previous_score=float(raw_payload.get("previous_score", 0.0) or 0.0),
    )
    result = recalibrate_window(
        pod_name=normalized.pod_name,
        namespace=normalized.namespace,
        syscall_ids=normalized.syscall_ids,
        timestamps_ms=normalized.timestamps_ms,
        reason=normalized.reason,
        macro_action=normalized.macro_action,
        previous_score=normalized.previous_score,
        binary=normalized.binary,
        binaries=normalized.binaries,
        commands=normalized.commands,
        exe_path=normalized.exe_path,
        cwd=normalized.cwd,
        exe_inode=normalized.exe_inode,
        parent_exe=normalized.parent_exe,
        parent_exe_path=normalized.parent_exe_path,
        file_target_templates=normalized.file_target_templates,
        network_target_templates=normalized.network_target_templates,
    )
    return RecalibrationResponse(**{key: result[key] for key in RecalibrationResponse.model_fields})


if __name__ == "__main__":
    import uvicorn

    bind_host = os.environ.get("PROTO_LOCAL_BIND_HOST", "0.0.0.0")
    bind_port = int(os.environ.get("PROTO_LOCAL_BIND_PORT", "8010"))
    uvicorn.run(app, host=bind_host, port=bind_port)
