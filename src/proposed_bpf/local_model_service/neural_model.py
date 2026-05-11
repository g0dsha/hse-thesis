from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Iterable

import torch
import torch.nn as nn
import torch.nn.functional as F


DEFAULT_SEQ_LENGTH = 64
DEFAULT_EMBEDDING_DIM = 16
DEFAULT_CONV_CHANNELS = (32, 64)
DEFAULT_LATENT_DIM = 32
DEFAULT_TEMPLATE_BUCKETS = 256
DEFAULT_SYSCALL_VOCAB = 512
EPS = 1e-6

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
HEX_RE = re.compile(r"\b[0-9a-f]{12,}\b", re.IGNORECASE)
NUM_RE = re.compile(r"\b\d+\b")
K8S_DNS_RE = re.compile(r"(?i)([a-z0-9-]+)\.([a-z0-9-]+)\.svc\.cluster\.local(?::(\d+))?")
URL_RE = re.compile(r"(?i)https?://[^\s]+")
PATH_RE = re.compile(r"(/[^\s]+)")
HOSTPORT_RE = re.compile(r"\b([a-z0-9.-]+):(\d{2,5})\b", re.IGNORECASE)
TOKEN_SPLIT_RE = re.compile(r"[/\\:=?&,\s]+")
CRITICAL_PATH_PREFIXES = (
    "/etc/",
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/var/run/secrets/",
    "/proc/",
)


class Syscall2VecCNNDeepSVDD(nn.Module):
    def __init__(
        self,
        syscall_vocab_size: int = DEFAULT_SYSCALL_VOCAB,
        template_bucket_size: int = DEFAULT_TEMPLATE_BUCKETS,
        embedding_dim: int = DEFAULT_EMBEDDING_DIM,
        conv_channels: tuple[int, int] = DEFAULT_CONV_CHANNELS,
        latent_dim: int = DEFAULT_LATENT_DIM,
        padding_idx: int = 0,
        exe_scale: float = 0.35,
        parent_scale: float = 0.15,
        command_scale: float = 0.4,
        file_target_scale: float = 0.5,
        network_target_scale: float = 0.45,
    ) -> None:
        super().__init__()
        conv1, conv2 = conv_channels
        self.exe_scale = float(exe_scale)
        self.parent_scale = float(parent_scale)
        self.command_scale = float(command_scale)
        self.file_target_scale = float(file_target_scale)
        self.network_target_scale = float(network_target_scale)
        self.syscall_embedding = nn.Embedding(syscall_vocab_size, embedding_dim, padding_idx=padding_idx)
        self.exe_embedding = nn.Embedding(template_bucket_size, embedding_dim, padding_idx=padding_idx)
        self.parent_embedding = nn.Embedding(template_bucket_size, embedding_dim, padding_idx=padding_idx)
        self.command_embedding = nn.Embedding(template_bucket_size, embedding_dim, padding_idx=padding_idx)
        self.file_target_embedding = nn.Embedding(template_bucket_size, embedding_dim, padding_idx=padding_idx)
        self.network_target_embedding = nn.Embedding(template_bucket_size, embedding_dim, padding_idx=padding_idx)
        self.input_norm = nn.LayerNorm(embedding_dim)
        self.conv1 = nn.Conv1d(embedding_dim, conv1, kernel_size=3, padding=1)
        self.conv2 = nn.Conv1d(conv1, conv2, kernel_size=3, padding=1)
        self.projection = nn.Linear(conv2, latent_dim)

    def encode(self, inputs: dict[str, torch.Tensor]) -> torch.Tensor:
        embedded = self.syscall_embedding(inputs["syscall_ids"])
        embedded = embedded + self.exe_embedding(inputs["exe_ids"]) * self.exe_scale
        embedded = embedded + self.parent_embedding(inputs["parent_ids"]) * self.parent_scale
        embedded = embedded + self.command_embedding(inputs["command_ids"]) * self.command_scale
        embedded = embedded + self.file_target_embedding(inputs["file_target_ids"]) * self.file_target_scale
        embedded = embedded + self.network_target_embedding(inputs["network_target_ids"]) * self.network_target_scale
        embedded = self.input_norm(embedded).transpose(1, 2)
        hidden = F.relu(self.conv1(embedded))
        hidden = F.max_pool1d(hidden, kernel_size=2, stride=2)
        hidden = F.relu(self.conv2(hidden))
        pooled = F.adaptive_max_pool1d(hidden, output_size=1).squeeze(-1)
        return self.projection(pooled)

    def forward(self, inputs: dict[str, torch.Tensor]) -> torch.Tensor:
        return self.encode(inputs)


def _hash_bucket_id(value: str, bucket_count: int = DEFAULT_TEMPLATE_BUCKETS) -> int:
    normalized = (value or "").strip().lower()
    if not normalized:
        return 0
    digest = hashlib.md5(normalized.encode("utf-8")).hexdigest()
    return 1 + (int(digest[:8], 16) % max(bucket_count - 1, 1))


def _mask_text(text: str) -> str:
    masked = UUID_RE.sub("<uuid>", text)
    masked = IP_RE.sub("<ip>", masked)
    masked = HEX_RE.sub("<hex>", masked)
    masked = NUM_RE.sub("<num>", masked)
    return masked


def _truncate_path(path: str) -> str:
    normalized = path.replace("\\", "/").strip()
    if not normalized.startswith("/"):
        return normalized
    for prefix in CRITICAL_PATH_PREFIXES:
        if normalized.startswith(prefix):
            return _mask_text(normalized)
    parts = [part for part in normalized.split("/") if part]
    if len(parts) > 3:
        parts = parts[:3] + ["<*>"]
    return "/" + "/".join(_mask_text(part) for part in parts)


def normalize_path_template(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    if raw.startswith("http://") or raw.startswith("https://"):
        return normalize_network_target(raw)
    if not raw.startswith("/"):
        return _mask_text(raw.lower())
    return _truncate_path(raw.lower())


def normalize_network_target(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    match = K8S_DNS_RE.search(raw)
    if match:
        port = match.group(3) or ""
        suffix = f":{port}" if port else ""
        return f"<*>.<*>.svc.cluster.local{suffix}"
    raw = URL_RE.sub(lambda m: _normalize_url(m.group(0)), raw)
    raw = HOSTPORT_RE.sub(lambda m: f"{_mask_text(m.group(1))}:{m.group(2)}", raw)
    return _mask_text(raw)


def _normalize_url(url: str) -> str:
    lowered = url.lower().strip()
    match = re.match(r"(?i)(https?)://([^/\s]+)(/[^\s]*)?", lowered)
    if not match:
        return _mask_text(lowered)
    scheme, host, path = match.groups()
    host_template = normalize_network_target(host)
    path_template = normalize_path_template(path or "")
    return f"{scheme}://{host_template}{path_template}"


def tokenize_text_template(value: str) -> str:
    masked = _mask_text((value or "").strip().lower())
    if not masked:
        return ""
    tokens = [token for token in TOKEN_SPLIT_RE.split(masked) if token]
    if not tokens:
        return masked
    return " ".join(tokens[:6])


def _basename_template(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    return os.path.basename(raw) or raw


def _resolve_binaries(syscall_ids: list[int], binaries: Iterable[str] | None, binary: str | None = None) -> list[str]:
    bins = [str(value or "") for value in (binaries or [])]
    if not bins and binary:
        bins = [binary] * len(syscall_ids)
    if not bins:
        bins = ["unknown"] * len(syscall_ids)
    if len(bins) < len(syscall_ids):
        fill = bins[-1] if bins else "unknown"
        bins = bins + [fill] * (len(syscall_ids) - len(bins))
    return bins[: len(syscall_ids)]


def _resolve_commands(syscall_ids: list[int], commands: Iterable[str] | None, binaries: list[str]) -> list[str]:
    cmds = [str(value or "") for value in (commands or [])]
    if not cmds:
        cmds = list(binaries)
    if len(cmds) < len(syscall_ids):
        fill = cmds[-1] if cmds else (binaries[-1] if binaries else "")
        cmds = cmds + [fill] * (len(syscall_ids) - len(cmds))
    return cmds[: len(syscall_ids)]


def _parent_from_command(command: str) -> str:
    parts = [segment.strip() for segment in (command or "").split("||") if segment.strip()]
    if len(parts) < 2:
        return ""
    parent_command = parts[1]
    return _basename_template(parent_command.split()[0] if parent_command.split() else parent_command)


def _primary_command_text(command: str) -> str:
    parts = [segment.strip() for segment in (command or "").split("||") if segment.strip()]
    return parts[0] if parts else (command or "").strip()


def _is_runtime_noise_path(value: str) -> bool:
    normalized = (value or "").strip().lower()
    if not normalized:
        return True
    return (
        "containerd-shim-runc-v2" in normalized
        or normalized.startswith("/run/containerd/")
        or normalized.startswith("/var/run/containerd/")
    )


def _sanitize_file_targets(
    values: Iterable[str],
    *,
    exe_path: str = "",
    parent_exe: str = "",
    parent_exe_path: str = "",
) -> list[str]:
    deny = {
        normalize_path_template(exe_path),
        normalize_path_template(parent_exe),
        normalize_path_template(parent_exe_path),
    }
    sanitized: list[str] = []
    seen: set[str] = set()
    for value in values:
        normalized = normalize_path_template(value)
        if not normalized or normalized in deny or normalized in seen or _is_runtime_noise_path(normalized):
            continue
        seen.add(normalized)
        sanitized.append(normalized)
    return sanitized


def _extract_paths(command: str) -> list[str]:
    raw = _primary_command_text(command)
    if not raw:
        return []
    parts = raw.split()
    if not parts:
        return []
    # Ignore the leading executable path itself; treat only path-like arguments as file targets.
    tail = " ".join(parts[1:]) if len(parts) > 1 else ""
    return [normalize_path_template(match.group(1)) for match in PATH_RE.finditer(tail)]


def _extract_network_targets(command: str) -> list[str]:
    raw = _primary_command_text(command)
    targets = [normalize_network_target(match.group(0)) for match in URL_RE.finditer(raw)]
    for token in raw.split():
        if ".svc.cluster.local" in token or HOSTPORT_RE.search(token) or IP_RE.search(token):
            targets.append(normalize_network_target(token))
    return [target for target in targets if target]


def build_token_vocab(
    windows: Iterable[dict],
    min_vocab_size: int = DEFAULT_SYSCALL_VOCAB,
) -> dict[str, int]:
    max_syscall = 1
    for row in windows:
        for value in row.get("syscall_ids", []):
            max_syscall = max(max_syscall, int(value) + 1)
    vocab_size = max(min_vocab_size, max_syscall + 1)
    return {"syscall_vocab_size": vocab_size}


def preprocess_sequence(
    syscall_ids: Iterable[int],
    binaries: Iterable[str] | None = None,
    timestamps_ms: Iterable[int] | None = None,
    commands: Iterable[str] | None = None,
    binary: str | None = None,
    exe_path: str | None = None,
    parent_exe: str | None = None,
    parent_exe_path: str | None = None,
    file_target_templates: Iterable[str] | None = None,
    network_target_templates: Iterable[str] | None = None,
    seq_length: int = DEFAULT_SEQ_LENGTH,
    token_vocab: dict[str, int] | None = None,
) -> dict[str, list[int]]:
    del timestamps_ms  # intentionally not used in the simplified neural path
    syscalls = [max(1, int(value)) for value in syscall_ids]
    bins = _resolve_binaries(syscalls, binaries, binary=binary)
    cmds = _resolve_commands(syscalls, commands, bins)
    syscall_vocab_size = int((token_vocab or {}).get("syscall_vocab_size", DEFAULT_SYSCALL_VOCAB))

    exe_seq = [normalize_path_template(value) or _basename_template(value) for value in bins]
    command_seq = [tokenize_text_template(value.split("||")[0]) for value in cmds]
    parent_template = normalize_path_template(parent_exe_path or parent_exe or "") or _basename_template(parent_exe or "")
    parent_seq = [parent_template or _parent_from_command(value) for value in cmds]

    explicit_file_targets = _sanitize_file_targets(
        file_target_templates or [],
        exe_path=exe_path or binary or "",
        parent_exe=parent_exe or "",
        parent_exe_path=parent_exe_path or "",
    )
    explicit_network_targets = [normalize_network_target(value) for value in (network_target_templates or []) if value]
    file_seq = []
    network_seq = []
    for idx, command in enumerate(cmds):
        file_targets = explicit_file_targets[idx:idx+1] if idx < len(explicit_file_targets) else _extract_paths(command)
        network_targets = explicit_network_targets[idx:idx+1] if idx < len(explicit_network_targets) else _extract_network_targets(command)
        file_seq.append(file_targets[0] if file_targets else "")
        network_seq.append(network_targets[0] if network_targets else "")

    syscall_seq = [min(value, syscall_vocab_size - 1) for value in syscalls][:seq_length]
    exe_ids = [_hash_bucket_id(value) for value in exe_seq][:seq_length]
    parent_ids = [_hash_bucket_id(value) for value in parent_seq][:seq_length]
    command_ids = [_hash_bucket_id(value) for value in command_seq][:seq_length]
    file_target_ids = [_hash_bucket_id(value) for value in file_seq][:seq_length]
    network_target_ids = [_hash_bucket_id(value) for value in network_seq][:seq_length]

    if len(syscall_seq) < seq_length:
        pad = seq_length - len(syscall_seq)
        syscall_seq += [0] * pad
        exe_ids += [0] * pad
        parent_ids += [0] * pad
        command_ids += [0] * pad
        file_target_ids += [0] * pad
        network_target_ids += [0] * pad

    return {
        "syscall_ids": syscall_seq,
        "exe_ids": exe_ids,
        "parent_ids": parent_ids,
        "command_ids": command_ids,
        "file_target_ids": file_target_ids,
        "network_target_ids": network_target_ids,
    }


def preprocess_batch(
    windows: Iterable[dict],
    seq_length: int = DEFAULT_SEQ_LENGTH,
    token_vocab: dict[str, int] | None = None,
) -> dict[str, torch.Tensor]:
    syscall_batch: list[list[int]] = []
    exe_batch: list[list[int]] = []
    parent_batch: list[list[int]] = []
    command_batch: list[list[int]] = []
    file_target_batch: list[list[int]] = []
    network_target_batch: list[list[int]] = []
    for row in windows:
        encoded = preprocess_sequence(
            row.get("syscall_ids", []),
            binaries=row.get("binaries"),
            timestamps_ms=row.get("timestamps_ms", []),
            commands=row.get("commands"),
            binary=row.get("binary"),
            exe_path=row.get("exe_path"),
            parent_exe=row.get("parent_exe"),
            parent_exe_path=row.get("parent_exe_path"),
            file_target_templates=row.get("file_target_templates"),
            network_target_templates=row.get("network_target_templates"),
            seq_length=seq_length,
            token_vocab=token_vocab,
        )
        syscall_batch.append(encoded["syscall_ids"])
        exe_batch.append(encoded["exe_ids"])
        parent_batch.append(encoded["parent_ids"])
        command_batch.append(encoded["command_ids"])
        file_target_batch.append(encoded["file_target_ids"])
        network_target_batch.append(encoded["network_target_ids"])
    if not syscall_batch:
        raise ValueError("at least one sequence is required")
    return {
        "syscall_ids": torch.tensor(syscall_batch, dtype=torch.long),
        "exe_ids": torch.tensor(exe_batch, dtype=torch.long),
        "parent_ids": torch.tensor(parent_batch, dtype=torch.long),
        "command_ids": torch.tensor(command_batch, dtype=torch.long),
        "file_target_ids": torch.tensor(file_target_batch, dtype=torch.long),
        "network_target_ids": torch.tensor(network_target_batch, dtype=torch.long),
    }


def squared_distances(embeddings: torch.Tensor, center: torch.Tensor) -> torch.Tensor:
    return torch.sum((embeddings - center) ** 2, dim=1)


def _batch_slice(inputs: dict[str, torch.Tensor], start: int, end: int) -> dict[str, torch.Tensor]:
    return {key: value[start:end] for key, value in inputs.items()}


def _batch_size(inputs: dict[str, torch.Tensor]) -> int:
    return int(inputs["syscall_ids"].shape[0])


def compute_center(model: Syscall2VecCNNDeepSVDD, inputs: dict[str, torch.Tensor]) -> torch.Tensor:
    model.eval()
    with torch.no_grad():
        embeddings = model.encode(inputs)
        center = embeddings.mean(dim=0)
    center[(center.abs() < EPS)] = EPS
    return center.detach()


def auxiliary_labels(windows: Iterable[dict]) -> torch.Tensor:
    return torch.zeros(len(list(windows)), dtype=torch.long)


def auxiliary_class_probabilities(model: Syscall2VecCNNDeepSVDD, inputs: dict[str, torch.Tensor]) -> torch.Tensor:
    batch = _batch_size(inputs)
    return torch.zeros((batch, 3), dtype=torch.float32)


def auxiliary_probabilities(model: Syscall2VecCNNDeepSVDD, inputs: dict[str, torch.Tensor]) -> torch.Tensor:
    batch = _batch_size(inputs)
    return torch.zeros(batch, dtype=torch.float32)


def train_deep_svdd(
    model: Syscall2VecCNNDeepSVDD,
    train_inputs: dict[str, torch.Tensor],
    auxiliary_inputs: dict[str, torch.Tensor] | None = None,
    auxiliary_targets: torch.Tensor | None = None,
    epochs: int = 10,
    learning_rate: float = 1e-3,
    weight_decay: float = 1e-6,
    batch_size: int = 32,
    auxiliary_weight: float = 0.0,
    auxiliary_class_weights: torch.Tensor | None = None,
) -> tuple[Syscall2VecCNNDeepSVDD, torch.Tensor, list[float], list[float]]:
    del auxiliary_inputs, auxiliary_targets, auxiliary_weight, auxiliary_class_weights
    optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate, weight_decay=weight_decay)
    center = compute_center(model, train_inputs)
    losses: list[float] = []
    aux_losses: list[float] = []

    for _ in range(max(epochs, 1)):
        model.train()
        epoch_loss = 0.0
        samples = 0
        total = _batch_size(train_inputs)
        for start in range(0, total, batch_size):
            optimizer.zero_grad()
            batch = _batch_slice(train_inputs, start, start + batch_size)
            embeddings = model.encode(batch)
            loss = squared_distances(embeddings, center).mean()
            loss.backward()
            optimizer.step()
            batch_n = int(min(batch_size, total - start))
            epoch_loss += float(loss.item()) * batch_n
            samples += batch_n
        center = compute_center(model, train_inputs)
        losses.append(epoch_loss / max(samples, 1))
        aux_losses.append(0.0)

    return model, center.detach(), losses, aux_losses


def compute_threshold(
    model: Syscall2VecCNNDeepSVDD,
    inputs: dict[str, torch.Tensor],
    center: torch.Tensor,
    quantile: float = 0.95,
) -> float:
    model.eval()
    with torch.no_grad():
        distances = squared_distances(model(inputs), center).cpu()
    return float(torch.quantile(distances, min(max(quantile, 0.0), 1.0)).item())


def compute_drift_threshold(
    model: Syscall2VecCNNDeepSVDD,
    benign_inputs: dict[str, torch.Tensor],
    drift_inputs: dict[str, torch.Tensor] | None = None,
) -> float:
    del model, benign_inputs, drift_inputs
    return 0.0


def compute_anomaly_threshold(
    model: Syscall2VecCNNDeepSVDD,
    benign_inputs: dict[str, torch.Tensor],
    suspicious_inputs: dict[str, torch.Tensor] | None = None,
) -> float:
    del model, benign_inputs, suspicious_inputs
    return 0.0


def score_sequence(
    model: Syscall2VecCNNDeepSVDD,
    center: torch.Tensor,
    threshold: float,
    syscall_ids: Iterable[int],
    binaries: Iterable[str] | None = None,
    timestamps_ms: Iterable[int] | None = None,
    commands: Iterable[str] | None = None,
    binary: str | None = None,
    exe_path: str | None = None,
    parent_exe: str | None = None,
    parent_exe_path: str | None = None,
    file_target_templates: Iterable[str] | None = None,
    network_target_templates: Iterable[str] | None = None,
    seq_length: int = DEFAULT_SEQ_LENGTH,
    token_vocab: dict[str, int] | None = None,
) -> float:
    tensor = preprocess_batch(
        [
            {
                "syscall_ids": list(syscall_ids),
                "binaries": list(binaries or []),
                "timestamps_ms": list(timestamps_ms or []),
                "commands": list(commands or []),
                "binary": binary,
                "exe_path": exe_path,
                "parent_exe": parent_exe,
                "parent_exe_path": parent_exe_path,
                "file_target_templates": list(file_target_templates or []),
                "network_target_templates": list(network_target_templates or []),
            }
        ],
        seq_length=seq_length,
        token_vocab=token_vocab,
    )
    model.eval()
    with torch.no_grad():
        embedding = model.encode(tensor)
        distance = float(squared_distances(embedding, center).item())
    return distance / max(float(threshold), EPS)


def score_sequence_with_aux(
    model: Syscall2VecCNNDeepSVDD,
    center: torch.Tensor,
    threshold: float,
    syscall_ids: Iterable[int],
    binaries: Iterable[str] | None = None,
    timestamps_ms: Iterable[int] | None = None,
    commands: Iterable[str] | None = None,
    binary: str | None = None,
    exe_path: str | None = None,
    parent_exe: str | None = None,
    parent_exe_path: str | None = None,
    file_target_templates: Iterable[str] | None = None,
    network_target_templates: Iterable[str] | None = None,
    seq_length: int = DEFAULT_SEQ_LENGTH,
    token_vocab: dict[str, int] | None = None,
) -> dict[str, float]:
    normalized = score_sequence(
        model,
        center,
        threshold,
        syscall_ids=syscall_ids,
        binaries=binaries,
        timestamps_ms=timestamps_ms,
        commands=commands,
        binary=binary,
        exe_path=exe_path,
        parent_exe=parent_exe,
        parent_exe_path=parent_exe_path,
        file_target_templates=file_target_templates,
        network_target_templates=network_target_templates,
        seq_length=seq_length,
        token_vocab=token_vocab,
    )
    return {
        "raw_distance": normalized * max(float(threshold), EPS),
        "svdd_score": normalized,
        "drift_score": 0.0,
        "anomaly_score": 0.0,
    }


def model_weights_path(model_dir: Path) -> Path:
    return model_dir / "local_neural_svdd.pt"


def model_metadata_path(calibration_dir: Path) -> Path:
    return calibration_dir / "local_neural_svdd.json"


def save_neural_artifacts(
    model: Syscall2VecCNNDeepSVDD,
    center: torch.Tensor,
    metadata: dict,
    weights_path: Path,
    metadata_path: Path,
) -> None:
    weights_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    torch.save(model.state_dict(), weights_path)
    payload = dict(metadata)
    try:
        payload["weights_path"] = str(weights_path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        payload["weights_path"] = str(weights_path.resolve())
    metadata_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _resolve_weights_path(raw_path: str, metadata_path: Path) -> Path:
    candidate = Path(str(raw_path))
    if candidate.exists():
        return candidate

    metadata_dir = metadata_path.parent.resolve()
    basename = Path(str(raw_path).replace("\\", "/")).name
    metadata_sibling = metadata_dir / basename
    if metadata_sibling.exists():
        return metadata_sibling

    calibration_dir = metadata_dir
    artifacts_dir = calibration_dir.parent
    local_model_dir = artifacts_dir / "models" / "local"
    local_candidate = local_model_dir / basename
    if local_candidate.exists():
        return local_candidate

    cwd_candidate = Path.cwd().resolve() / Path(str(raw_path).replace("\\", "/"))
    if cwd_candidate.exists():
        return cwd_candidate

    return candidate


def load_neural_artifacts(metadata_path: Path) -> tuple[Syscall2VecCNNDeepSVDD, dict]:
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    architecture = metadata.get("architecture", {})
    model = Syscall2VecCNNDeepSVDD(
        syscall_vocab_size=int(architecture.get("syscall_vocab_size", DEFAULT_SYSCALL_VOCAB)),
        template_bucket_size=int(architecture.get("template_bucket_size", DEFAULT_TEMPLATE_BUCKETS)),
        embedding_dim=int(architecture.get("embedding_dim", DEFAULT_EMBEDDING_DIM)),
        conv_channels=tuple(int(v) for v in architecture.get("conv_channels", list(DEFAULT_CONV_CHANNELS))),
        latent_dim=int(architecture.get("latent_dim", DEFAULT_LATENT_DIM)),
        exe_scale=float(architecture.get("exe_scale", 0.35)),
        parent_scale=float(architecture.get("parent_scale", 0.15)),
        command_scale=float(architecture.get("command_scale", 0.4)),
        file_target_scale=float(architecture.get("file_target_scale", 0.5)),
        network_target_scale=float(architecture.get("network_target_scale", 0.45)),
    )
    weights_path = _resolve_weights_path(str(metadata.get("weights_path", "")), metadata_path)
    metadata["weights_path"] = str(weights_path)
    state_dict = torch.load(weights_path, map_location="cpu")
    model.load_state_dict(state_dict)
    model.eval()
    return model, metadata
