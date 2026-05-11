from __future__ import annotations

import hashlib
import json
import math
import random
import re
import shlex
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parents[4]
if str(ROOT_DIR) not in sys.path:
    sys.path.append(str(ROOT_DIR))

from prototype.scripts.runtime_config import load_runtime_config, resolve_path
from prototype.src.proposed_bpf.graph_builder.k8s_metadata import get_metadata_provider
from prototype.src.proposed_bpf.graph_builder.models import GraphEdge, GraphNode, GraphSnapshot, TriggerContext

EMBED_DIM = 64
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
KIND_INDEX = {
    "pod": 0,
    "namespace": 1,
    "node": 2,
    "serviceaccount": 3,
    "replicaset": 4,
    "deployment": 5,
    "statefulset": 6,
    "binary": 7,
    "service": 8,
    "external_endpoint": 9,
    "privileged_action": 10,
    "process": 11,
    "file": 12,
    "socket": 13,
}
SUSPICIOUS_BINARY_MARKERS = ("nslookup", "nc", "wget", "curl", "dig", "nmap", "socat", "tcp_connect")
PRIVILEGED_BINARY_MARKERS = ("shadow", "kubectl", "iptables", "runc", "docker", "mount", "nsenter")
CONTROL_PLANE_MARKERS = ("kubernetes", "/api", "/apis", "10.96.0.1", "serviceaccount")
CREDENTIAL_MARKERS = ("token", ".ssh", "authorized_keys", "id_rsa", "shadow")
LOCAL_ENDPOINT_MARKERS = ("127.0.0.1", "localhost")
SECURITY_EVENT_MARKERS = ("security_", "bprm", "creds", "permission")
WRITABLE_PATH_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/", "/root/", "/home/")
RUNTIME_NOISE_PATH_MARKERS = (
    "/run/containerd/",
    "/usr/bin/containerd-shim-runc-v2",
    "/bin/containerd-shim-runc-v2",
    "/usr/sbin/runc",
    "/usr/bin/runc",
    "/bin/runc",
    "k8s.io",
)
HOST_SENSITIVE_PATH_MARKERS = (
    "/proc/1/root",
    "/proc/self/root",
    "/proc/1/ns/",
    "/proc/self/ns/",
    "/proc/1/mountinfo",
    "/proc/self/mountinfo",
    "/host/",
    "/etc/mtab",
    "/proc/self/cgroup",
)
ESCAPE_TOOLING_BINARIES = {"nsenter", "chroot", "unshare", "setns", "mount", "runc", "docker"}
SCRIPT_PATH_SUFFIXES = (".sh", ".bash", ".zsh", ".py", ".pl")
EXEC_LIKE_NAMES = {"sh", "bash", "dash", "ash", "python", "python3", "perl", "php", "ruby", "busybox"}
SHELL_BINARIES = {"sh", "bash", "dash", "ash"}
LOW_SIGNAL_PROCESS_BINARIES = {"sleep", "sh", "bash", "dash", "ash", "busybox", "timeout"}
SHELL_CONTROL_KEYWORDS = {
    "if",
    "then",
    "elif",
    "else",
    "fi",
    "for",
    "while",
    "do",
    "done",
    "case",
    "esac",
    "in",
    "until",
    "function",
    "time",
    "{",
    "}",
    "(",
    ")",
    "[",
    "]",
    "test",
}
PRIVILEGED_BINARIES = {
    "chmod",
    "chown",
    "docker",
    "iptables",
    "kubectl",
    "mount",
    "nsenter",
    "runc",
    "setcap",
    "sudo",
}
SENSITIVE_ARGUMENT_MARKERS = {
    "/etc/shadow": "shadow_access",
    "/root/.ssh": "ssh_material_access",
    "/run/containerd/containerd.sock": "containerd_socket_access",
    "/var/run/docker.sock": "docker_socket_access",
    "/proc/1/root": "host_root_access",
    "/etc/cron": "cron_persistence",
    "/var/spool/cron": "cron_persistence",
    ".bashrc": "shell_profile_persistence",
    ".bash_profile": "shell_profile_persistence",
    "/etc/profile": "shell_profile_persistence",
    "chmod u+s": "setuid_attempt",
    "chmod g+s": "setgid_attempt",
    "setcap ": "setcap_attempt",
}


def _hashed_tail(kind: str, label: str, attrs: dict[str, Any], size: int) -> list[float]:
    seed_material = json.dumps({"kind": kind, "label": label, "attrs": attrs}, sort_keys=True, ensure_ascii=False)
    seed = int(hashlib.md5(seed_material.encode("utf-8")).hexdigest(), 16) % (2**32)
    rng = random.Random(seed)
    return [rng.uniform(-0.25, 0.25) for _ in range(size)]


def _deterministic_features(kind: str, label: str, attrs: dict[str, Any] | None = None) -> list[float]:
    attrs = attrs or {}
    text = f"{kind}::{label}::" + " ".join(f"{key}={value}" for key, value in sorted(attrs.items()))
    normalized = text.lower()
    features = [0.0] * EMBED_DIM

    kind_index = KIND_INDEX.get(kind)
    if kind_index is not None and kind_index < 14:
        features[kind_index] = 1.0

    features[14] = 1.0 if any(marker in normalized for marker in SUSPICIOUS_BINARY_MARKERS) else 0.0
    features[15] = 1.0 if any(marker in normalized for marker in PRIVILEGED_BINARY_MARKERS) else 0.0
    features[16] = 1.0 if any(marker in normalized for marker in CONTROL_PLANE_MARKERS) else 0.0
    features[17] = 1.0 if any(marker in normalized for marker in CREDENTIAL_MARKERS) else 0.0
    features[18] = 1.0 if any(marker in normalized for marker in LOCAL_ENDPOINT_MARKERS) else 0.0
    features[19] = 1.0 if "external_endpoint" in kind and features[18] == 0.0 else 0.0
    features[20] = 1.0 if any(marker in normalized for marker in SECURITY_EVENT_MARKERS) else 0.0
    features[21] = 1.0 if attrs.get("source") == "trigger" else 0.0
    features[22] = 1.0 if str(attrs.get("service_type", "")).lower() == "clusterip" else 0.0
    features[23] = 1.0 if str(attrs.get("service_type", "")).lower() in {"nodeport", "loadbalancer"} else 0.0
    features[24] = 1.0 if str(attrs.get("namespace", "")).lower() == "default" else 0.0
    features[25] = 1.0 if str(attrs.get("thesis_role", "")).lower() in {"maintenance", "ops", "control-plane"} else 0.0
    features[26] = 1.0 if str(attrs.get("thesis_lifecycle", "")).lower() in {"startup", "init", "rollout"} else 0.0
    features[27] = 1.0 if str(attrs.get("expected_control_plane_access", "")).lower() == "true" else 0.0
    features[28] = 1.0 if str(attrs.get("expected_k8s_credentials_access", "")).lower() == "true" else 0.0
    features[29] = 1.0 if bool(attrs.get("host_network", False)) else 0.0
    features[30] = 1.0 if str(attrs.get("owner_kind", "")).lower() in {"deployment", "replicaset", "statefulset"} else 0.0
    features[31] = 1.0 if "serviceaccount" in normalized else 0.0
    features[32] = 1.0 if "semantic:" in normalized else 0.0
    features[33] = 1.0 if "exec:" in normalized else 0.0
    features[34] = 1.0 if bool(attrs.get("command")) else 0.0
    features[35] = 1.0 if bool(attrs.get("parent_exe")) else 0.0
    features[36] = 1.0 if bool(attrs.get("parent_exe_path")) else 0.0
    features[37] = 1.0 if bool(attrs.get("exe_path")) else 0.0
    features[38] = 1.0 if bool(attrs.get("is_sensitive", False)) else 0.0
    features[39] = 1.0 if bool(attrs.get("is_k8s_credential", False)) else 0.0
    features[40] = 1.0 if bool(attrs.get("is_ssh_material", False)) else 0.0
    features[41] = 1.0 if bool(attrs.get("is_temp_path", False)) else 0.0
    features[42] = 1.0 if bool(attrs.get("is_localhost", False)) else 0.0
    features[43] = 1.0 if bool(attrs.get("is_control_plane", False)) else 0.0
    features[44] = 1.0 if bool(attrs.get("is_external", False)) else 0.0
    features[45] = 1.0 if attrs.get("source") == "telemetry" else 0.0
    features[46] = 1.0 if attrs.get("source") == "primary" else 0.0
    features[47] = 1.0 if attrs.get("source") == "trigger" else 0.0
    features[48] = 1.0 if bool(attrs.get("cwd")) else 0.0
    features[49] = 1.0 if bool(attrs.get("exe_inode")) else 0.0
    features[50] = 1.0 if attrs.get("source") == "parent" else 0.0
    features[51] = 1.0 if bool(attrs.get("is_process_focus_candidate", False)) else 0.0
    features[52] = 1.0 if bool(attrs.get("is_writable_path", False)) else 0.0
    features[53] = 1.0 if bool(attrs.get("is_host_sensitive_path", False)) else 0.0
    features[54] = 1.0 if bool(attrs.get("is_namespace_path", False)) else 0.0
    features[55] = 1.0 if bool(attrs.get("is_mountinfo_path", False)) else 0.0
    features[56] = 1.0 if bool(attrs.get("is_script_like", False)) else 0.0
    features[57] = 1.0 if bool(attrs.get("is_escape_tooling", False)) else 0.0
    features[58] = 1.0 if bool(attrs.get("is_exec_like", False)) else 0.0

    hashed = _hashed_tail(kind, label, attrs, EMBED_DIM - 59)
    features[59:] = hashed
    return features


def _node(node_id: str, kind: str, label: str, **attrs: Any) -> GraphNode:
    return GraphNode(
        node_id=node_id,
        kind=kind,
        label=label,
        features=_deterministic_features(kind, label, attrs),
        attrs=attrs,
    )

def _load_recent_tetragon_events(config: dict) -> list[dict[str, Any]]:
    graph_cfg = config.get("graph_builder", {})
    sample_path = resolve_path(graph_cfg.get("telemetry_sample_path", "src/proposed_bpf/macro_agent/tetragon_sample.json"))

    if sample_path.exists():
        lines = sample_path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]

    return []


def _extract_external_targets(arguments: str) -> list[str]:
    arguments = _strip_runtime_wrapper(arguments)
    values = set(IP_RE.findall(arguments or ""))
    for token in (arguments or "").split():
        if "." in token and not token.startswith("/") and not token.startswith("-") and not token.isdigit():
            cleaned = token.strip("\"' ,;")
            if "." in cleaned:
                values.add(cleaned)
    return sorted(values)


def _extract_file_targets(arguments: str) -> list[str]:
    arguments = _strip_runtime_wrapper(arguments)
    values: set[str] = set()
    for token in (arguments or "").split():
        cleaned = token.strip("\"' ,;()[]")
        if not cleaned.startswith("/"):
            continue
        if _is_runtime_noise_path(cleaned):
            continue
        values.add(cleaned)
    return sorted(values)


def _basename(value: str) -> str:
    return Path(value or "").name.lower()


def _is_writable_path(path_value: str) -> bool:
    text = str(path_value or "").strip().lower()
    return any(text.startswith(prefix) for prefix in WRITABLE_PATH_PREFIXES)


def _is_temp_path(path_value: str) -> bool:
    text = str(path_value or "").strip().lower()
    return text.startswith("/tmp/") or text.startswith("/var/tmp/")


def _is_runtime_noise_path(path_value: str) -> bool:
    text = str(path_value or "").strip().lower()
    if not text:
        return False
    return any(marker in text for marker in RUNTIME_NOISE_PATH_MARKERS)


def _is_host_sensitive_path(path_value: str) -> bool:
    text = str(path_value or "").strip().lower()
    return any(marker in text for marker in HOST_SENSITIVE_PATH_MARKERS)


def _is_namespace_path(path_value: str) -> bool:
    text = str(path_value or "").strip().lower()
    return "/proc/" in text and "/ns/" in text


def _is_mountinfo_path(path_value: str) -> bool:
    text = str(path_value or "").strip().lower()
    return text.endswith("/mountinfo") or text == "/etc/mtab"


def _is_script_like_path(path_value: str) -> bool:
    text = str(path_value or "").strip().lower()
    base = _basename(text)
    return base.endswith(SCRIPT_PATH_SUFFIXES) or base.startswith("script") or base.startswith("drop")


def _is_exec_like_binary(binary: str, command: str = "") -> bool:
    name = _basename(binary)
    if name in EXEC_LIKE_NAMES:
        return True
    cmd = str(command or "").strip().lower()
    return cmd.startswith("./") or cmd.startswith("/tmp/") or cmd.startswith("/var/tmp/")


def _is_escape_tooling(binary: str, command: str = "") -> bool:
    text = f"{_basename(binary)} {str(command or '').strip().lower()}"
    return any(token in text for token in ESCAPE_TOOLING_BINARIES)


def _command_binary(command: str) -> str:
    text = _strip_runtime_wrapper(command).strip()
    if not text:
        return ""
    nested = _extract_nested_command_binary(text)
    if nested:
        return nested
    parts = text.split()
    if not parts:
        return ""
    return _basename(parts[0])


def _extract_nested_command_binary(command: str, depth: int = 0) -> str:
    text = str(command or "").strip()
    if not text or depth > 2:
        return ""
    try:
        tokens = shlex.split(text)
    except Exception:
        tokens = text.split()
    if not tokens:
        return ""
    binary = _basename(tokens[0])
    if binary not in SHELL_BINARIES:
        return ""
    try:
        idx = tokens.index("-c")
    except ValueError:
        return ""
    if idx + 1 >= len(tokens):
        return ""
    nested = tokens[idx + 1].strip()
    if not nested:
        return ""
    deeper = _extract_nested_command_binary(nested, depth + 1)
    if deeper:
        return deeper
    try:
        nested_tokens = shlex.split(nested)
    except Exception:
        nested_tokens = nested.split()
    if not nested_tokens:
        return ""
    separators = {";", "&&", "||", "|"}
    for token in nested_tokens:
        cleaned = token.strip()
        if not cleaned or cleaned in separators:
            continue
        lowered = cleaned.lower()
        if lowered in SHELL_CONTROL_KEYWORDS:
            continue
        if lowered.startswith("-"):
            continue
        candidate = _basename(cleaned)
        if not candidate:
            continue
        if candidate in SHELL_CONTROL_KEYWORDS:
            continue
        return candidate
    return ""


def _is_runtime_noise_binary(binary: str) -> bool:
    name = _basename(binary)
    return name in {
        "containerd-shim-runc-v2",
        "runc",
        "security_file_permission",
        "security_bprm_creds_from_file",
        "tcp_connect",
    }


def _strip_runtime_wrapper(command: str) -> str:
    text = str(command or "").strip()
    if not text:
        return ""
    separators = (" || ", " ; ")
    for separator in separators:
        parts = [part.strip() for part in text.split(separator) if part.strip()]
        if len(parts) < 2:
            continue
        cleaned_parts: list[str] = []
        for part in parts:
            lowered = part.lower()
            if any(
                marker in lowered
                for marker in (
                    "containerd-shim-runc-v2",
                    "/run/containerd/",
                    " -namespace k8s.io ",
                    "/usr/sbin/runc ",
                    "/usr/bin/runc ",
                )
            ):
                break
            cleaned_parts.append(part)
        if cleaned_parts and len(cleaned_parts) != len(parts):
            return separator.join(cleaned_parts).strip()
    return text


def _process_node_id(namespace: str, pod_name: str, binary: str, source: str, index: int) -> str:
    normalized_binary = _basename(binary) or "unknown"
    return f"proc:{namespace}:{pod_name}:{source}:{normalized_binary}:{index}"


def _file_node_id(path_value: str) -> str:
    return f"file:{path_value}"


def _socket_node_id(target: str) -> str:
    return f"sock:{target}"


def _normalize_target_list(values: list[str] | None) -> list[str]:
    return sorted({str(value).strip().lower() for value in (values or []) if str(value).strip()})


def _normalize_inode(value: Any) -> str:
    text = str(value or "").strip()
    if not text or text == "0":
        return ""
    return text


def _build_process_attrs(
    namespace: str,
    pod_name: str,
    *,
    source: str,
    binary: str,
    exe_path: str = "",
    parent_exe: str = "",
    parent_exe_path: str = "",
    cwd: str = "",
    exe_inode: str = "",
    command: str = "",
    is_process_focus_candidate: bool = False,
) -> dict[str, Any]:
    return {
        "namespace": namespace,
        "pod_name": pod_name,
        "source": source,
        "binary": binary,
        "exe_path": exe_path,
        "parent_exe": parent_exe,
        "parent_exe_path": parent_exe_path,
        "cwd": cwd,
        "exe_inode": _normalize_inode(exe_inode),
        "command": command,
        "is_process_focus_candidate": bool(is_process_focus_candidate),
        "is_escape_tooling": _is_escape_tooling(binary, command),
        "is_exec_like": _is_exec_like_binary(binary, command),
        "is_writable_path": _is_writable_path(exe_path) or _is_writable_path(command.split()[0] if command else ""),
    }


def _process_focus_score(label: str, attrs: dict[str, Any]) -> float:
    source = str(attrs.get("source", "")).strip().lower()
    binary = _basename(str(attrs.get("binary", "")).strip() or label)
    command = str(attrs.get("command", "")).strip()
    exe_path = str(attrs.get("exe_path", "")).strip()
    parent_exe = _basename(str(attrs.get("parent_exe", "")).strip())

    score = 0.0
    score += {"trigger": 1.2, "telemetry": 1.0, "primary": 0.7, "parent": 0.2}.get(source, 0.0)
    if binary and binary not in LOW_SIGNAL_PROCESS_BINARIES:
        score += 1.0
    if binary in LOW_SIGNAL_PROCESS_BINARIES:
        score -= 1.2
    if attrs.get("is_escape_tooling", False):
        score += 0.8
    if attrs.get("is_exec_like", False):
        score += 0.2
    if attrs.get("is_writable_path", False):
        score += 0.3
    if command:
        score += 0.3
        nested_binary = _command_binary(command)
        if nested_binary and nested_binary not in SHELL_BINARIES and nested_binary != binary:
            score += 0.8
    if exe_path and _basename(exe_path) not in LOW_SIGNAL_PROCESS_BINARIES:
        score += 0.2
    if parent_exe and parent_exe not in LOW_SIGNAL_PROCESS_BINARIES:
        score += 0.1
    if binary in {"nc", "netcat", "wget", "curl", "nmap", "socat", "python", "python3"}:
        score += 0.8
    if binary in {"cat", "head", "tail", "ls", "find"}:
        score += 0.1
    return score


def _process_signal_weight(label: str, attrs: dict[str, Any]) -> float:
    focus_score = _process_focus_score(label, attrs)
    weight = 0.35 + 0.18 * focus_score
    binary = _basename(str(attrs.get("binary", "")).strip() or label)
    if binary in LOW_SIGNAL_PROCESS_BINARIES:
        weight = min(weight, 0.45)
    if binary in {"nc", "netcat", "wget", "curl", "nmap", "socat"}:
        weight += 0.2
    return max(0.25, min(1.35, weight))


def _resolve_focus_node_id(
    focus_pod_id: str,
    process_node_ids: list[str],
    process_nodes: list[tuple[str, str, dict[str, Any]]],
    graph_cfg: dict[str, Any],
) -> str:
    focus_entity = str(graph_cfg.get("focus_entity", "pod")).strip().lower() or "pod"
    if focus_entity != "process" or not process_node_ids:
        return focus_pod_id
    ranked: list[tuple[float, int, str]] = []
    for index, (node_id, label, attrs) in enumerate(process_nodes):
        if node_id not in process_node_ids:
            continue
        ranked.append((_process_focus_score(label, attrs), -index, node_id))
    if ranked:
        ranked.sort(reverse=True)
        return ranked[0][2]
    return process_node_ids[0]


def _detect_privileged_actions(binary: str, arguments: str) -> set[str]:
    actions: set[str] = set()
    binary_name = _basename(binary)
    normalized_arguments = arguments or ""
    if binary_name in PRIVILEGED_BINARIES:
        actions.add(f"exec:{binary_name}")
    for marker, label in SENSITIVE_ARGUMENT_MARKERS.items():
        if marker not in normalized_arguments:
            continue
        # Shell-wrapped scenario commands often include the container runtime shim
        # suffix; this is orchestration noise, not intentional socket access.
        if (
            label == "containerd_socket_access"
            and "containerd-shim-runc-v2" in normalized_arguments
        ):
            continue
        if marker in normalized_arguments:
            actions.add(label)
    if "--privileged" in normalized_arguments:
        actions.add("privileged_flag")
    if "cap_sys_admin" in normalized_arguments.lower():
        actions.add("cap_sys_admin_request")
    return actions


def _derive_trigger_actions(ctx: TriggerContext) -> set[str]:
    actions: set[str] = set()
    reason_tags = {str(value).strip().lower() for value in ctx.local_reason_tags if str(value).strip()}
    if "credential_access" in reason_tags:
        actions.add("semantic:credential_access")
    if "k8s_credentials_access" in reason_tags:
        actions.add("semantic:k8s_credentials_access")
    if "ssh_material_access" in reason_tags:
        actions.add("semantic:ssh_material_access")
    if "remote_exec" in reason_tags:
        actions.add("semantic:remote_exec")
    if "persistence_activity" in reason_tags:
        actions.add("semantic:persistence_activity")
    if "privilege_escalation" in reason_tags:
        actions.add("semantic:privilege_escalation")
    if "k8s_api_contact" in reason_tags:
        actions.add("semantic:k8s_api_contact")

    for command in ctx.local_commands:
        cleaned_command = _strip_runtime_wrapper(command)
        actions.update(_detect_privileged_actions(_command_binary(cleaned_command), cleaned_command))
        if "/var/run/secrets/kubernetes.io/serviceaccount/token" in cleaned_command:
            actions.add("k8s_token_access")
        if "/root/.ssh" in cleaned_command or ".ssh" in cleaned_command:
            actions.add("ssh_material_access")
    return actions


def _collect_pod_context(ctx: TriggerContext, config: dict[str, Any]) -> dict[str, Any]:
    graph_cfg = config.get("graph_builder", {})
    if bool(graph_cfg.get("offline_payload_rebuild", False)):
        return {
            "namespace": ctx.namespace,
            "pod_name": ctx.pod_name,
            "node_name": ctx.node_name or "unknown-node",
            "service_account": "default",
            "labels": {},
            "annotations": {},
            "owner": "pod",
            "owner_kind": "Pod",
            "host_network": False,
            "containers": [],
            "metadata_source": "offline-payload-rebuild",
        }

    provider = get_metadata_provider(graph_cfg)
    pod_json = provider.get_pod(ctx.namespace, ctx.pod_name)
    if not pod_json:
        return {
            "namespace": ctx.namespace,
            "pod_name": ctx.pod_name,
            "node_name": ctx.node_name or "unknown-node",
            "service_account": "default",
            "labels": {},
            "annotations": {},
            "owner": "pod",
            "metadata_source": "fallback-default",
        }

    metadata = pod_json.get("metadata", {})
    spec = pod_json.get("spec", {})
    owner_refs = metadata.get("ownerReferences", [])
    owner = owner_refs[0]["name"] if owner_refs else metadata.get("name", ctx.pod_name)
    owner_kind = owner_refs[0].get("kind", "Pod") if owner_refs else "Pod"

    return {
        "namespace": metadata.get("namespace", ctx.namespace),
        "pod_name": metadata.get("name", ctx.pod_name),
        "node_name": spec.get("nodeName", ctx.node_name or "unknown-node"),
        "service_account": spec.get("serviceAccountName", "default"),
        "labels": metadata.get("labels", {}),
        "annotations": metadata.get("annotations", {}),
        "owner": owner,
        "owner_kind": owner_kind,
        "host_network": bool(spec.get("hostNetwork", False)),
        "containers": spec.get("containers", []),
        "metadata_source": provider.__class__.__name__,
    }


def _collect_neighbor_pods(namespace: str, labels: dict[str, str], config: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    graph_cfg = config.get("graph_builder", {})
    if bool(graph_cfg.get("offline_payload_rebuild", False)) or limit <= 0:
        return []
    provider = get_metadata_provider(graph_cfg)
    items = provider.list_pods(namespace)
    if not items:
        return []

    neighbors: list[dict[str, Any]] = []
    focus_app = labels.get("app") or labels.get("run") or labels.get("app.kubernetes.io/name")
    for item in items.get("items", []):
        meta = item.get("metadata", {})
        item_labels = meta.get("labels", {})
        spec = item.get("spec", {})
        owner_refs = meta.get("ownerReferences", []) or []
        if focus_app and focus_app not in item_labels.values():
            continue
        owner_name = owner_refs[0].get("name", meta.get("name", "unknown-pod")) if owner_refs else meta.get("name", "unknown-pod")
        owner_kind = owner_refs[0].get("kind", "Pod") if owner_refs else "Pod"
        neighbors.append(
            {
                "name": meta.get("name", "unknown-pod"),
                "namespace": meta.get("namespace", namespace),
                "service_account": spec.get("serviceAccountName", "default"),
                "owner": owner_name,
                "owner_kind": owner_kind,
                "labels": item_labels,
            }
        )
        if len(neighbors) >= limit:
            break
    return neighbors


def _collect_services(namespace: str, labels: dict[str, str], config: dict[str, Any], limit: int = 5) -> list[dict[str, Any]]:
    graph_cfg = config.get("graph_builder", {})
    if bool(graph_cfg.get("offline_payload_rebuild", False)) or limit <= 0:
        return []
    provider = get_metadata_provider(graph_cfg)
    services = provider.list_services(namespace)
    if not services:
        return []

    matched: list[dict[str, Any]] = []
    for item in services.get("items", []):
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        selector = spec.get("selector", {}) or {}
        if selector and labels:
            # Service must actually target this pod; overlapping keys alone are not enough.
            if not all(labels.get(key) == value for key, value in selector.items()):
                continue
        elif selector and not labels:
            continue
        matched.append(
            {
                "name": meta.get("name", "unknown-svc"),
                "type": spec.get("type", "ClusterIP"),
                "cluster_ip": spec.get("clusterIP", ""),
            }
        )
        if len(matched) >= limit:
            break
    return matched


def _deployment_lineage(pod_ctx: dict[str, Any]) -> list[tuple[str, str]]:
    owner_kind = str(pod_ctx.get("owner_kind", "Pod"))
    owner = str(pod_ctx.get("owner", "pod"))
    namespace = str(pod_ctx.get("namespace", "default"))
    lineage = [(f"owner:{namespace}:{owner}", owner_kind.lower())]

    if owner_kind == "ReplicaSet" and "-" in owner:
        deployment = owner.rsplit("-", 1)[0]
        lineage.append((f"deploy:{namespace}:{deployment}", "deployment"))
    elif owner_kind == "StatefulSet":
        lineage.append((f"statefulset:{namespace}:{owner}", "statefulset"))

    return lineage


def build_triggered_graph(ctx: TriggerContext, config: dict | None = None) -> GraphSnapshot:
    config = config or load_runtime_config()
    graph_cfg = config.get("graph_builder", {})
    max_neighbors = int(graph_cfg.get("max_neighbor_pods", 5))

    pod_ctx = _collect_pod_context(ctx, config)
    focus_pod_id = f"pod:{pod_ctx['namespace']}:{pod_ctx['pod_name']}"
    nodes: dict[str, GraphNode] = {
        focus_pod_id: _node(
            focus_pod_id,
            "pod",
            pod_ctx["pod_name"],
            namespace=pod_ctx["namespace"],
            thesis_role=pod_ctx.get("labels", {}).get("thesis.role", ""),
            thesis_lifecycle=pod_ctx.get("labels", {}).get("thesis.lifecycle", ""),
            expected_control_plane_access=pod_ctx.get("labels", {}).get("thesis.expected_control_plane_access", ""),
            expected_k8s_credentials_access=pod_ctx.get("labels", {}).get("thesis.expected_k8s_credentials_access", ""),
            host_network=pod_ctx.get("host_network", False),
            owner_kind=pod_ctx.get("owner_kind", "Pod"),
        )
    }
    edges: list[GraphEdge] = []

    namespace_id = f"ns:{pod_ctx['namespace']}"
    nodes[namespace_id] = _node(namespace_id, "namespace", pod_ctx["namespace"], namespace=pod_ctx["namespace"])
    edges.append(GraphEdge(focus_pod_id, namespace_id, "pod_to_namespace"))

    node_id = f"node:{pod_ctx['node_name']}"
    nodes[node_id] = _node(node_id, "node", pod_ctx["node_name"], node_name=pod_ctx["node_name"])
    edges.append(GraphEdge(focus_pod_id, node_id, "pod_to_node"))

    sa_id = f"sa:{pod_ctx['namespace']}:{pod_ctx['service_account']}"
    nodes[sa_id] = _node(
        sa_id,
        "serviceaccount",
        pod_ctx["service_account"],
        namespace=pod_ctx["namespace"],
        thesis_role=pod_ctx.get("labels", {}).get("thesis.role", ""),
        expected_k8s_credentials_access=pod_ctx.get("labels", {}).get("thesis.expected_k8s_credentials_access", ""),
    )
    edges.append(GraphEdge(focus_pod_id, sa_id, "pod_to_serviceaccount"))

    lineage = _deployment_lineage(pod_ctx)
    if lineage:
        owner_id, owner_kind = lineage[0]
        nodes[owner_id] = _node(
            owner_id,
            owner_kind,
            pod_ctx["owner"],
            namespace=pod_ctx["namespace"],
            owner_kind=pod_ctx.get("owner_kind", "Pod"),
            thesis_role=pod_ctx.get("labels", {}).get("thesis.role", ""),
            thesis_lifecycle=pod_ctx.get("labels", {}).get("thesis.lifecycle", ""),
        )
        edges.append(GraphEdge(focus_pod_id, owner_id, "pod_to_workload"))
        if len(lineage) > 1:
            deploy_id, deploy_kind = lineage[1]
            deploy_label = deploy_id.split(":")[-1]
            nodes[deploy_id] = _node(
                deploy_id,
                deploy_kind,
                deploy_label,
                namespace=pod_ctx["namespace"],
                owner_kind=deploy_kind,
                thesis_role=pod_ctx.get("labels", {}).get("thesis.role", ""),
            )
            edges.append(GraphEdge(owner_id, deploy_id, "workload_to_deployment"))

    if ctx.binary and ctx.binary != "unknown":
        binary_id = f"bin:{ctx.binary}"
        nodes[binary_id] = _node(binary_id, "binary", ctx.binary)
        edges.append(GraphEdge(focus_pod_id, binary_id, "pod_to_binary"))

    for command in ctx.local_commands:
        command_binary = _command_binary(command)
        if not command_binary:
            continue
        command_binary_id = f"bin:trigger:{command_binary}"
        if command_binary_id not in nodes:
            nodes[command_binary_id] = _node(command_binary_id, "binary", command_binary, source="trigger")
        edges.append(GraphEdge(focus_pod_id, command_binary_id, "pod_to_trigger_binary"))

    for svc in _collect_services(pod_ctx["namespace"], pod_ctx["labels"], config, limit=max_neighbors):
        service_id = f"svc:{pod_ctx['namespace']}:{svc['name']}"
        nodes[service_id] = _node(service_id, "service", svc["name"], service_type=svc["type"], cluster_ip=svc["cluster_ip"])
        edges.append(GraphEdge(focus_pod_id, service_id, "pod_to_service"))

    peer_same_serviceaccount_count = 0
    peer_same_workload_count = 0
    peer_same_app_count = 0
    focus_app = (
        pod_ctx.get("labels", {}).get("app")
        or pod_ctx.get("labels", {}).get("run")
        or pod_ctx.get("labels", {}).get("app.kubernetes.io/name")
        or ""
    )
    for neighbor in _collect_neighbor_pods(pod_ctx["namespace"], pod_ctx["labels"], config, limit=max_neighbors):
        neighbor_id = f"pod:{neighbor['namespace']}:{neighbor['name']}"
        if neighbor_id == focus_pod_id:
            continue
        neighbor_labels = neighbor.get("labels", {}) or {}
        neighbor_app = (
            neighbor_labels.get("app")
            or neighbor_labels.get("run")
            or neighbor_labels.get("app.kubernetes.io/name")
            or ""
        )
        nodes.setdefault(
            neighbor_id,
            _node(
                neighbor_id,
                "pod",
                neighbor["name"],
                namespace=neighbor["namespace"],
                owner_kind=neighbor.get("owner_kind", "Pod"),
                thesis_role=neighbor_labels.get("thesis.role", ""),
                thesis_lifecycle=neighbor_labels.get("thesis.lifecycle", ""),
            ),
        )
        edges.append(GraphEdge(focus_pod_id, neighbor_id, "pod_to_pod_network"))
        if str(neighbor.get("service_account", "")) == str(pod_ctx.get("service_account", "")):
            edges.append(GraphEdge(focus_pod_id, neighbor_id, "pod_to_pod_serviceaccount_peer"))
            peer_same_serviceaccount_count += 1
        if str(neighbor.get("owner", "")) == str(pod_ctx.get("owner", "")) and str(neighbor.get("owner_kind", "")) == str(pod_ctx.get("owner_kind", "")):
            edges.append(GraphEdge(focus_pod_id, neighbor_id, "pod_to_pod_workload_peer"))
            peer_same_workload_count += 1
        if focus_app and neighbor_app and focus_app == neighbor_app:
            edges.append(GraphEdge(focus_pod_id, neighbor_id, "pod_to_pod_app_peer"))
            peer_same_app_count += 1

    matched_events = 0
    external_targets: set[str] = set()
    file_targets: set[str] = set()
    parent_binaries: set[str] = set()
    privileged_actions: set[str] = set()
    observed_namespaces: set[str] = {pod_ctx["namespace"]}
    process_nodes: list[tuple[str, str, dict[str, Any]]] = []
    parent_process_nodes: list[tuple[str, str, dict[str, Any]]] = []
    process_parent_edges: list[tuple[str, str]] = []
    privileged_actions.update(_derive_trigger_actions(ctx))

    file_targets.update(_normalize_target_list(ctx.file_target_templates))
    external_targets.update(_normalize_target_list(ctx.network_target_templates))

    if ctx.binary and ctx.binary != "unknown" and not _is_runtime_noise_binary(ctx.binary):
        child_node_id = _process_node_id(pod_ctx["namespace"], pod_ctx["pod_name"], ctx.binary, "primary", 0)
        process_nodes.append(
            (
                child_node_id,
                ctx.binary,
                _build_process_attrs(
                    pod_ctx["namespace"],
                    pod_ctx["pod_name"],
                    source="primary",
                    binary=ctx.binary,
                    exe_path=ctx.exe_path or ctx.binary,
                    parent_exe=ctx.parent_exe,
                    parent_exe_path=ctx.parent_exe_path,
                    cwd=ctx.cwd,
                    exe_inode=ctx.exe_inode,
                    is_process_focus_candidate=True,
                ),
            )
        )
        if ctx.parent_exe and not _is_runtime_noise_binary(ctx.parent_exe):
            parent_node_id = _process_node_id(pod_ctx["namespace"], pod_ctx["pod_name"], ctx.parent_exe, "parent", 0)
            parent_process_nodes.append(
                (
                    parent_node_id,
                    ctx.parent_exe,
                    _build_process_attrs(
                        pod_ctx["namespace"],
                        pod_ctx["pod_name"],
                        source="parent",
                        binary=ctx.parent_exe,
                        exe_path=ctx.parent_exe_path or ctx.parent_exe,
                        cwd=ctx.cwd,
                    ),
                )
            )
            process_parent_edges.append((parent_node_id, child_node_id))

    for index, command in enumerate(ctx.local_commands, start=1):
        cleaned_command = _strip_runtime_wrapper(command)
        command_binary = _command_binary(cleaned_command)
        if not command_binary or _is_runtime_noise_binary(command_binary):
            continue
        child_node_id = _process_node_id(pod_ctx["namespace"], pod_ctx["pod_name"], command_binary, "trigger", index)
        process_nodes.append(
            (
                child_node_id,
                command_binary,
                _build_process_attrs(
                    pod_ctx["namespace"],
                    pod_ctx["pod_name"],
                    source="trigger",
                    binary=command_binary,
                    exe_path=ctx.exe_path or command_binary,
                    parent_exe=ctx.parent_exe,
                    parent_exe_path=ctx.parent_exe_path,
                    cwd=ctx.cwd,
                    exe_inode=ctx.exe_inode,
                    command=cleaned_command,
                    is_process_focus_candidate=True,
                ),
            )
        )
        if ctx.parent_exe and not _is_runtime_noise_binary(ctx.parent_exe):
            parent_node_id = _process_node_id(pod_ctx["namespace"], pod_ctx["pod_name"], ctx.parent_exe, "parent", index)
            parent_process_nodes.append(
                (
                    parent_node_id,
                    ctx.parent_exe,
                    _build_process_attrs(
                        pod_ctx["namespace"],
                        pod_ctx["pod_name"],
                        source="parent",
                        binary=ctx.parent_exe,
                        exe_path=ctx.parent_exe_path or ctx.parent_exe,
                        cwd=ctx.cwd,
                    ),
                )
            )
            process_parent_edges.append((parent_node_id, child_node_id))
        file_targets.update(_extract_file_targets(cleaned_command))
        external_targets.update(_extract_external_targets(cleaned_command))

    for event in _load_recent_tetragon_events(config):
        payload = event.get("process_exec") or event.get("process_exit") or {}
        process = payload.get("process", {})
        pod = process.get("pod", {})
        if pod.get("name") != pod_ctx["pod_name"] or pod.get("namespace") != pod_ctx["namespace"]:
            continue
        matched_events += 1
        process_binary = process.get("binary", "")
        if _is_runtime_noise_binary(process_binary):
            continue
        process_arguments = _strip_runtime_wrapper(process.get("arguments", ""))
        if process_binary:
            child_node_id = _process_node_id(pod_ctx["namespace"], pod_ctx["pod_name"], process_binary, "telemetry", matched_events)
            process_nodes.append(
                (
                    child_node_id,
                    process_binary,
                    _build_process_attrs(
                        pod_ctx["namespace"],
                        pod_ctx["pod_name"],
                        source="telemetry",
                        binary=process_binary,
                        exe_path=process_binary,
                        parent_exe=payload.get("parent", {}).get("binary", ""),
                        parent_exe_path=payload.get("parent", {}).get("binary", ""),
                        cwd=process.get("cwd", ""),
                        exe_inode=process.get("binary_properties", {}).get("file", {}).get("inode", {}).get("number", ""),
                        command=process_arguments,
                        is_process_focus_candidate=True,
                    ),
                )
            )
            parent_binary_for_edge = payload.get("parent", {}).get("binary", "")
            if parent_binary_for_edge and not _is_runtime_noise_binary(parent_binary_for_edge):
                parent_node_id = _process_node_id(pod_ctx["namespace"], pod_ctx["pod_name"], parent_binary_for_edge, "parent", matched_events)
                parent_process_nodes.append(
                    (
                        parent_node_id,
                        parent_binary_for_edge,
                        _build_process_attrs(
                            pod_ctx["namespace"],
                            pod_ctx["pod_name"],
                            source="parent",
                            binary=parent_binary_for_edge,
                            exe_path=payload.get("parent", {}).get("binary", ""),
                            cwd=payload.get("parent", {}).get("cwd", ""),
                            command=payload.get("parent", {}).get("arguments", ""),
                        ),
                    )
                )
                process_parent_edges.append((parent_node_id, child_node_id))
        if payload.get("parent", {}).get("pod", {}).get("namespace"):
            observed_namespaces.add(payload["parent"]["pod"]["namespace"])
        for target in _extract_external_targets(process_arguments):
            external_targets.add(target)
        for target in _extract_file_targets(process_arguments):
            file_targets.add(target)
        privileged_actions.update(_detect_privileged_actions(process.get("binary", ""), process_arguments))
        parent = payload.get("parent", {})
        parent_binary = parent.get("binary")
        if parent_binary:
            parent_binaries.add(parent_binary)
        privileged_actions.update(_detect_privileged_actions(parent.get("binary", ""), parent.get("arguments", "")))

    scored_process_nodes = sorted(
        process_nodes,
        key=lambda item: (_process_focus_score(item[1], item[2]), str(item[2].get("source", "")).lower() == "trigger"),
        reverse=True,
    )

    process_node_ids: list[str] = []
    for node_id, label, attrs in scored_process_nodes:
        if node_id in nodes:
            continue
        nodes[node_id] = _node(node_id, "process", label, **attrs)
        edges.append(GraphEdge(focus_pod_id, node_id, "pod_to_process"))
        process_node_ids.append(node_id)

    parent_process_node_ids: list[str] = []
    for node_id, label, attrs in parent_process_nodes:
        if node_id in nodes:
            parent_process_node_ids.append(node_id)
            continue
        nodes[node_id] = _node(node_id, "process", label, **attrs)
        edges.append(GraphEdge(focus_pod_id, node_id, "pod_to_process"))
        parent_process_node_ids.append(node_id)

    parent_process_edge_count = 0
    seen_process_edges: set[tuple[str, str, str]] = set()
    for parent_node_id, child_node_id in process_parent_edges:
        if parent_node_id not in nodes or child_node_id not in nodes:
            continue
        edge_key = (parent_node_id, child_node_id, "process_to_process")
        if edge_key in seen_process_edges:
            continue
        edges.append(GraphEdge(parent_node_id, child_node_id, "process_to_process"))
        seen_process_edges.add(edge_key)
        parent_process_edge_count += 1

    for target in sorted(file_targets):
        file_id = _file_node_id(target)
        nodes[file_id] = _node(
            file_id,
            "file",
            target,
            is_sensitive=any(marker in target for marker in SENSITIVE_ARGUMENT_MARKERS),
            is_k8s_credential="/var/run/secrets/kubernetes.io/serviceaccount/" in target,
            is_ssh_material=".ssh" in target or "id_rsa" in target or "authorized_keys" in target,
            is_temp_path=_is_temp_path(target),
            is_writable_path=_is_writable_path(target),
            is_host_sensitive_path=_is_host_sensitive_path(target),
            is_namespace_path=_is_namespace_path(target),
            is_mountinfo_path=_is_mountinfo_path(target),
            is_script_like=_is_script_like_path(target),
        )
        if process_node_ids:
            for process_node_id in process_node_ids:
                edges.append(GraphEdge(process_node_id, file_id, "process_to_file"))
        else:
            edges.append(GraphEdge(focus_pod_id, file_id, "pod_to_file"))

    for target in sorted(external_targets):
        endpoint_id = f"ext:{target}"
        socket_id = _socket_node_id(target)
        nodes[endpoint_id] = _node(endpoint_id, "external_endpoint", target)
        nodes[socket_id] = _node(
            socket_id,
            "socket",
            target,
            is_localhost=target.startswith("127.") or target.startswith("localhost"),
            is_control_plane="kubernetes" in target or "10.96.0.1" in target,
            is_external=not (target.startswith("127.") or target.startswith("localhost")),
        )
        edges.append(GraphEdge(focus_pod_id, endpoint_id, "pod_to_external_endpoint"))
        edges.append(GraphEdge(focus_pod_id, socket_id, "pod_to_socket"))
        for process_node_id in process_node_ids:
            edges.append(GraphEdge(process_node_id, socket_id, "process_to_socket"))

    for parent_binary in sorted(parent_binaries):
        parent_id = f"bin:{parent_binary}"
        nodes[parent_id] = _node(parent_id, "binary", parent_binary)
        edges.append(GraphEdge(focus_pod_id, parent_id, "pod_to_parent_binary"))

    for action in sorted(privileged_actions):
        action_id = f"priv:{action}"
        nodes[action_id] = _node(action_id, "privileged_action", action)
        edges.append(GraphEdge(focus_pod_id, action_id, "pod_to_privileged_action"))

    focus_node_id = _resolve_focus_node_id(focus_pod_id, process_node_ids, process_nodes, graph_cfg)
    primary_process_node_id = next(
        (
            node_id
            for node_id, _, attrs in scored_process_nodes
            if node_id in process_node_ids and str(attrs.get("source", "")).lower() == "primary"
        ),
        process_node_ids[0] if process_node_ids else "",
    )
    new_process_count = len(process_node_ids)
    unique_process_count = len(process_node_ids) + len({node_id for node_id in parent_process_node_ids if node_id not in process_node_ids})

    return GraphSnapshot(
        focus_node_id=focus_node_id,
        nodes=list(nodes.values()),
        edges=edges,
        metadata={
            "matched_events": matched_events,
            "namespace": pod_ctx["namespace"],
            "pod_name": pod_ctx["pod_name"],
            "service_account": pod_ctx["service_account"],
            "owner_kind": pod_ctx.get("owner_kind", "Pod"),
            "host_network": pod_ctx.get("host_network", False),
            "labels": pod_ctx.get("labels", {}),
            "annotations": pod_ctx.get("annotations", {}),
            "metadata_source": pod_ctx.get("metadata_source", "unknown"),
            "observed_namespaces": sorted(observed_namespaces),
            "privileged_actions": sorted(privileged_actions),
            "local_reason_tags": sorted({str(value) for value in ctx.local_reason_tags if str(value)}),
            "process_node_ids": process_node_ids,
            "parent_process_node_ids": sorted(set(parent_process_node_ids)),
            "primary_process_node_id": primary_process_node_id,
            "focus_entity": str(graph_cfg.get("focus_entity", "pod")).strip().lower() or "pod",
            "process_node_count": unique_process_count,
            "new_process_count": new_process_count,
            "file_target_count": len(file_targets),
            "external_target_count": len(external_targets),
            "parent_process_edge_count": parent_process_edge_count,
            "peer_same_serviceaccount_count": peer_same_serviceaccount_count,
            "peer_same_workload_count": peer_same_workload_count,
            "peer_same_app_count": peer_same_app_count,
            "file_targets": sorted(file_targets),
            "external_targets": sorted(external_targets),
        },
    )


def snapshot_to_tensors(snapshot: GraphSnapshot) -> tuple[list[list[float]], list[list[int]], int]:
    node_index = {node.node_id: idx for idx, node in enumerate(snapshot.nodes)}
    x = [node.features for node in snapshot.nodes]
    src: list[int] = []
    dst: list[int] = []

    for edge in snapshot.edges:
        if edge.source in node_index and edge.target in node_index:
            src.append(node_index[edge.source])
            dst.append(node_index[edge.target])

    if not src:
        focus_idx = node_index[snapshot.focus_node_id]
        src.append(focus_idx)
        dst.append(focus_idx)

    focus_index = node_index[snapshot.focus_node_id]
    return x, [src, dst], focus_index


def snapshot_process_indices(snapshot: GraphSnapshot) -> list[int]:
    node_index = {node.node_id: idx for idx, node in enumerate(snapshot.nodes)}
    process_node_ids = snapshot.metadata.get("process_node_ids", []) or []
    return [node_index[node_id] for node_id in process_node_ids if node_id in node_index]


def snapshot_primary_process_index(snapshot: GraphSnapshot) -> int | None:
    node_index = {node.node_id: idx for idx, node in enumerate(snapshot.nodes)}
    primary_process_node_id = str(snapshot.metadata.get("primary_process_node_id", "")).strip()
    if primary_process_node_id and primary_process_node_id in node_index:
        return node_index[primary_process_node_id]
    return None


def graph_structural_breakdown(snapshot: GraphSnapshot) -> dict[str, float]:
    node_by_id = {node.node_id: node for node in snapshot.nodes}
    process_to_file_edges = [edge for edge in snapshot.edges if edge.kind == "process_to_file"]
    process_to_socket_edges = [edge for edge in snapshot.edges if edge.kind == "process_to_socket"]
    process_to_process_edges = [edge for edge in snapshot.edges if edge.kind == "process_to_process"]
    privileged_action_nodes = [node for node in snapshot.nodes if node.kind == "privileged_action"]
    external_endpoint_nodes = [node for node in snapshot.nodes if node.kind == "external_endpoint"]

    process_features: dict[str, dict[str, int]] = {}
    for node in snapshot.nodes:
        if node.kind != "process":
            continue
        process_features[node.node_id] = {
            "signal_weight": _process_signal_weight(node.label, node.attrs or {}),
            "file_edges": 0,
            "socket_edges": 0,
            "process_edges": 0,
            "sensitive_files": 0,
            "credential_files": 0,
            "ssh_files": 0,
            "temp_files": 0,
            "external_sockets": 0,
            "control_plane_sockets": 0,
            "localhost_sockets": 0,
            "writable_files": 0,
            "host_sensitive_files": 0,
            "namespace_files": 0,
            "mountinfo_files": 0,
            "script_files": 0,
            "escape_tooling": int(bool((node.attrs or {}).get("is_escape_tooling", False))),
            "exec_like": int(bool((node.attrs or {}).get("is_exec_like", False))),
            "writable_exec_path": int(bool((node.attrs or {}).get("is_writable_path", False))),
        }

    sensitive_file_edge_count = 0
    credential_file_edge_count = 0
    ssh_file_edge_count = 0
    temp_file_edge_count = 0
    external_socket_edge_count = 0
    control_plane_socket_edge_count = 0
    localhost_socket_edge_count = 0
    focus_file_edge_count = 0
    focus_socket_edge_count = 0

    for edge in process_to_file_edges:
        target = node_by_id.get(edge.target)
        if target is None:
            continue
        attrs = target.attrs or {}
        proc = process_features.setdefault(
            edge.source,
            {
                "signal_weight": 1.0,
                "file_edges": 0,
                "socket_edges": 0,
                "process_edges": 0,
                "sensitive_files": 0,
                "credential_files": 0,
                "ssh_files": 0,
                "temp_files": 0,
                "external_sockets": 0,
                "control_plane_sockets": 0,
                "localhost_sockets": 0,
                "writable_files": 0,
                "host_sensitive_files": 0,
                "namespace_files": 0,
                "mountinfo_files": 0,
                "script_files": 0,
                "escape_tooling": 0,
                "exec_like": 0,
                "writable_exec_path": 0,
            },
        )
        weight = float(proc.get("signal_weight", 1.0))
        proc["file_edges"] += 1
        sensitive = int(bool(attrs.get("is_sensitive", False)))
        credential = int(bool(attrs.get("is_k8s_credential", False)))
        ssh = int(bool(attrs.get("is_ssh_material", False)))
        temp = int(bool(attrs.get("is_temp_path", False)))
        writable = int(bool(attrs.get("is_writable_path", False)))
        host_sensitive = int(bool(attrs.get("is_host_sensitive_path", False)))
        namespace_path = int(bool(attrs.get("is_namespace_path", False)))
        mountinfo = int(bool(attrs.get("is_mountinfo_path", False)))
        script_like = int(bool(attrs.get("is_script_like", False)))
        proc["sensitive_files"] += weight * sensitive
        proc["credential_files"] += weight * credential
        proc["ssh_files"] += weight * ssh
        proc["temp_files"] += weight * temp
        proc["writable_files"] += weight * writable
        proc["host_sensitive_files"] += weight * host_sensitive
        proc["namespace_files"] += weight * namespace_path
        proc["mountinfo_files"] += weight * mountinfo
        proc["script_files"] += weight * script_like
        sensitive_file_edge_count += weight * sensitive
        credential_file_edge_count += weight * credential
        ssh_file_edge_count += weight * ssh
        temp_file_edge_count += weight * temp
        if edge.source == snapshot.focus_node_id:
            focus_file_edge_count += 1

    for edge in process_to_socket_edges:
        target = node_by_id.get(edge.target)
        if target is None:
            continue
        attrs = target.attrs or {}
        proc = process_features.setdefault(
            edge.source,
            {
                "signal_weight": 1.0,
                "file_edges": 0,
                "socket_edges": 0,
                "process_edges": 0,
                "sensitive_files": 0,
                "credential_files": 0,
                "ssh_files": 0,
                "temp_files": 0,
                "external_sockets": 0,
                "control_plane_sockets": 0,
                "localhost_sockets": 0,
                "writable_files": 0,
                "host_sensitive_files": 0,
                "namespace_files": 0,
                "mountinfo_files": 0,
                "script_files": 0,
                "escape_tooling": 0,
                "exec_like": 0,
                "writable_exec_path": 0,
            },
        )
        weight = float(proc.get("signal_weight", 1.0))
        proc["socket_edges"] += 1
        external = int(bool(attrs.get("is_external", False)))
        control_plane = int(bool(attrs.get("is_control_plane", False)))
        localhost = int(bool(attrs.get("is_localhost", False)))
        proc["external_sockets"] += weight * external
        proc["control_plane_sockets"] += weight * control_plane
        proc["localhost_sockets"] += weight * localhost
        external_socket_edge_count += weight * external
        control_plane_socket_edge_count += weight * control_plane
        localhost_socket_edge_count += weight * localhost
        if edge.source == snapshot.focus_node_id:
            focus_socket_edge_count += 1

    for edge in process_to_process_edges:
        if edge.source in process_features:
            process_features[edge.source]["process_edges"] += float(process_features[edge.source].get("signal_weight", 1.0))
        if edge.target in process_features:
            process_features[edge.target]["process_edges"] += float(process_features[edge.target].get("signal_weight", 1.0))

    process_node_count = int(snapshot.metadata.get("process_node_count", 0) or 0)
    file_target_count = int(snapshot.metadata.get("file_target_count", 0) or 0)
    external_target_count = int(snapshot.metadata.get("external_target_count", 0) or 0)
    parent_process_edge_count = int(snapshot.metadata.get("parent_process_edge_count", 0) or 0)

    credential_external_chain_count = 0
    ssh_external_chain_count = 0
    sensitive_external_chain_count = 0
    control_plane_credential_chain_count = 0
    exec_chain_external_count = 0
    exec_chain_sensitive_count = 0
    multi_surface_process_count = 0
    external_only_process_count = 0
    control_plane_only_process_count = 0
    credential_only_process_count = 0
    localhost_probe_process_count = 0
    temp_exec_chain_count = 0
    writable_exec_chain_count = 0
    writable_exec_with_permission_change_count = 0
    host_probe_chain_count = 0
    namespace_artifact_probe_count = 0
    escape_tooling_recon_count = 0
    escape_tooling_with_host_probe_count = 0

    for features in process_features.values():
        signal_weight = float(features.get("signal_weight", 1.0))
        has_file = features["file_edges"] > 0
        has_socket = features["socket_edges"] > 0
        has_chain = features["process_edges"] > 0
        has_external = features["external_sockets"] > 0
        has_control_plane = features["control_plane_sockets"] > 0
        has_localhost = features["localhost_sockets"] > 0
        has_credential = features["credential_files"] > 0
        has_sensitive = features["sensitive_files"] > 0
        has_ssh = features["ssh_files"] > 0
        has_temp = features["temp_files"] > 0
        has_writable = features["writable_files"] > 0 or features["writable_exec_path"] > 0
        has_host_sensitive = features["host_sensitive_files"] > 0
        has_namespace = features["namespace_files"] > 0
        has_mountinfo = features["mountinfo_files"] > 0
        has_script = features["script_files"] > 0
        has_escape_tooling = features["escape_tooling"] > 0
        has_exec_like = features["exec_like"] > 0

        credential_external_chain_count += signal_weight * int(has_credential and has_external)
        ssh_external_chain_count += signal_weight * int(has_ssh and has_external)
        sensitive_external_chain_count += signal_weight * int(has_sensitive and has_external)
        control_plane_credential_chain_count += signal_weight * int(has_credential and has_control_plane and not has_external)
        exec_chain_external_count += signal_weight * int(has_chain and has_external)
        exec_chain_sensitive_count += signal_weight * int(has_chain and has_sensitive)
        multi_surface_process_count += signal_weight * int(sum((has_file, has_socket, has_chain)) >= 2)
        external_only_process_count += signal_weight * int(has_external and not has_sensitive and not has_credential and not has_ssh and not has_chain)
        control_plane_only_process_count += signal_weight * int(has_control_plane and not has_external and not has_sensitive and not has_credential and not has_ssh)
        credential_only_process_count += signal_weight * int(has_credential and not has_external and not has_ssh and not has_chain)
        localhost_probe_process_count += signal_weight * int(has_localhost and not has_external and not has_sensitive and not has_credential and not has_ssh)
        temp_exec_chain_count += signal_weight * int(has_temp and has_chain)
        writable_exec_chain_count += signal_weight * int(has_writable and has_exec_like and has_script)
        writable_exec_with_permission_change_count += signal_weight * int(has_writable and has_exec_like and has_chain)
        host_probe_chain_count += signal_weight * int(has_host_sensitive and (has_namespace or has_mountinfo or has_escape_tooling))
        namespace_artifact_probe_count += signal_weight * int(has_namespace or has_mountinfo)
        escape_tooling_recon_count += signal_weight * int(has_escape_tooling and (has_namespace or has_host_sensitive or has_mountinfo))
        escape_tooling_with_host_probe_count += signal_weight * int(has_escape_tooling and has_host_sensitive)

    focus_process_fanout = focus_file_edge_count + focus_socket_edge_count

    positive_components = {
        "credential_external_chain": min(0.24, 0.16 * credential_external_chain_count),
        "ssh_external_chain": min(0.20, 0.14 * ssh_external_chain_count),
        "sensitive_external_chain": min(0.18, 0.10 * sensitive_external_chain_count),
        "exec_chain_external": min(0.16, 0.08 * exec_chain_external_count),
        "exec_chain_sensitive": min(0.14, 0.08 * exec_chain_sensitive_count),
        "privileged_action_subgraph": min(0.18, 0.08 * len(privileged_action_nodes)),
        "temp_exec_chain": min(0.10, 0.06 * temp_exec_chain_count),
        "writable_exec_chain": min(0.18, 0.10 * writable_exec_chain_count),
        "writable_exec_with_permission_change": min(0.16, 0.08 * writable_exec_with_permission_change_count),
        "host_probe_chain": min(0.18, 0.10 * host_probe_chain_count),
        "namespace_artifact_probe": min(0.12, 0.07 * namespace_artifact_probe_count),
        "escape_tooling_recon": min(0.16, 0.08 * escape_tooling_recon_count),
        "escape_tooling_with_host_probe": min(0.20, 0.12 * escape_tooling_with_host_probe_count),
        "multi_surface_subgraph": min(0.12, 0.04 * multi_surface_process_count),
        "focus_process_interaction": min(0.10, 0.03 * focus_process_fanout),
    }
    negative_components = {
        "control_plane_only_offset": min(0.16, 0.07 * control_plane_only_process_count),
        "credential_only_offset": min(0.12, 0.06 * credential_only_process_count),
        "localhost_probe_offset": min(0.10, 0.05 * localhost_probe_process_count),
        "external_only_offset": min(0.08, 0.04 * external_only_process_count),
        "operational_control_plane_chain_offset": min(0.12, 0.05 * control_plane_credential_chain_count),
    }

    breakdown = {}
    breakdown.update(positive_components)
    breakdown.update(negative_components)
    breakdown["process_to_file_edges"] = float(len(process_to_file_edges))
    breakdown["process_to_socket_edges"] = float(len(process_to_socket_edges))
    breakdown["process_to_process_edges"] = float(len(process_to_process_edges))
    breakdown["sensitive_file_edge_count"] = float(sensitive_file_edge_count)
    breakdown["credential_file_edge_count"] = float(credential_file_edge_count)
    breakdown["ssh_file_edge_count"] = float(ssh_file_edge_count)
    breakdown["temp_file_edge_count"] = float(temp_file_edge_count)
    breakdown["external_socket_edge_count"] = float(external_socket_edge_count)
    breakdown["control_plane_socket_edge_count"] = float(control_plane_socket_edge_count)
    breakdown["localhost_socket_edge_count"] = float(localhost_socket_edge_count)
    breakdown["focus_file_edge_count"] = float(focus_file_edge_count)
    breakdown["focus_socket_edge_count"] = float(focus_socket_edge_count)
    breakdown["credential_external_chain_count"] = float(credential_external_chain_count)
    breakdown["ssh_external_chain_count"] = float(ssh_external_chain_count)
    breakdown["sensitive_external_chain_count"] = float(sensitive_external_chain_count)
    breakdown["control_plane_credential_chain_count"] = float(control_plane_credential_chain_count)
    breakdown["exec_chain_external_count"] = float(exec_chain_external_count)
    breakdown["exec_chain_sensitive_count"] = float(exec_chain_sensitive_count)
    breakdown["multi_surface_process_count"] = float(multi_surface_process_count)
    breakdown["external_only_process_count"] = float(external_only_process_count)
    breakdown["control_plane_only_process_count"] = float(control_plane_only_process_count)
    breakdown["credential_only_process_count"] = float(credential_only_process_count)
    breakdown["localhost_probe_process_count"] = float(localhost_probe_process_count)
    breakdown["temp_exec_chain_count"] = float(temp_exec_chain_count)
    breakdown["writable_exec_chain_count"] = float(writable_exec_chain_count)
    breakdown["writable_exec_with_permission_change_count"] = float(writable_exec_with_permission_change_count)
    breakdown["host_probe_chain_count"] = float(host_probe_chain_count)
    breakdown["namespace_artifact_probe_count"] = float(namespace_artifact_probe_count)
    breakdown["escape_tooling_recon_count"] = float(escape_tooling_recon_count)
    breakdown["escape_tooling_with_host_probe_count"] = float(escape_tooling_with_host_probe_count)
    breakdown["process_node_count"] = float(process_node_count)
    breakdown["file_target_count"] = float(file_target_count)
    breakdown["external_target_count"] = float(external_target_count)
    breakdown["parent_process_edge_count"] = float(parent_process_edge_count)
    positive_total = sum(positive_components.values())
    negative_total = sum(negative_components.values())
    breakdown["positive_total"] = float(positive_total)
    breakdown["negative_total"] = float(negative_total)
    breakdown["total"] = max(0.0, min(1.0, positive_total - negative_total))
    return breakdown


STRUCTURAL_FEATURE_VECTOR_KEYS: tuple[str, ...] = (
    "total",
    "sensitive_file_edge_count",
    "credential_file_edge_count",
    "ssh_file_edge_count",
    "temp_file_edge_count",
    "external_socket_edge_count",
    "control_plane_socket_edge_count",
    "localhost_socket_edge_count",
    "credential_external_chain_count",
    "ssh_external_chain_count",
    "sensitive_external_chain_count",
    "exec_chain_external_count",
    "exec_chain_sensitive_count",
    "multi_surface_process_count",
    "temp_exec_chain_count",
    "writable_exec_chain_count",
    "host_probe_chain_count",
    "namespace_artifact_probe_count",
    "escape_tooling_recon_count",
    "escape_tooling_with_host_probe_count",
    "process_node_count",
    "file_target_count",
    "external_target_count",
    "parent_process_edge_count",
)


def graph_structural_feature_vector(snapshot: GraphSnapshot) -> list[float]:
    breakdown = graph_structural_breakdown(snapshot)
    vector: list[float] = []
    for key in STRUCTURAL_FEATURE_VECTOR_KEYS:
        value = float(breakdown.get(key, 0.0))
        if key == "total":
            vector.append(max(0.0, min(1.0, value)))
        else:
            vector.append(float(math.log1p(max(0.0, value))))
    return vector


def process_subgraph_explanations(snapshot: GraphSnapshot, limit: int = 5) -> list[dict[str, Any]]:
    node_by_id = {node.node_id: node for node in snapshot.nodes}
    process_state: dict[str, dict[str, Any]] = {}

    for node in snapshot.nodes:
        if node.kind != "process":
            continue
        process_state[node.node_id] = {
            "process_node_id": node.node_id,
            "label": node.label,
            "source": str((node.attrs or {}).get("source", "")),
            "file_targets": [],
            "socket_targets": [],
            "parent_links": 0,
            "motifs": set(),
            "signal_weight": _process_signal_weight(node.label, node.attrs or {}),
            "score": 0.0,
        }

    for edge in snapshot.edges:
        if edge.kind == "process_to_file" and edge.source in process_state:
            target = node_by_id.get(edge.target)
            if not target:
                continue
            attrs = target.attrs or {}
            process_state[edge.source]["file_targets"].append(target.label)
            if attrs.get("is_k8s_credential", False):
                process_state[edge.source]["motifs"].add("credential_file")
            if attrs.get("is_ssh_material", False):
                process_state[edge.source]["motifs"].add("ssh_material")
            if attrs.get("is_sensitive", False):
                process_state[edge.source]["motifs"].add("sensitive_file")
            if attrs.get("is_temp_path", False):
                process_state[edge.source]["motifs"].add("temp_file")
            if attrs.get("is_writable_path", False):
                process_state[edge.source]["motifs"].add("writable_file")
            if attrs.get("is_host_sensitive_path", False):
                process_state[edge.source]["motifs"].add("host_sensitive_path")
            if attrs.get("is_namespace_path", False):
                process_state[edge.source]["motifs"].add("namespace_artifact")
            if attrs.get("is_mountinfo_path", False):
                process_state[edge.source]["motifs"].add("mountinfo_artifact")
            if attrs.get("is_script_like", False):
                process_state[edge.source]["motifs"].add("script_file")
        elif edge.kind == "process_to_socket" and edge.source in process_state:
            target = node_by_id.get(edge.target)
            if not target:
                continue
            attrs = target.attrs or {}
            process_state[edge.source]["socket_targets"].append(target.label)
            if attrs.get("is_external", False):
                process_state[edge.source]["motifs"].add("external_socket")
            if attrs.get("is_control_plane", False):
                process_state[edge.source]["motifs"].add("control_plane_socket")
            if attrs.get("is_localhost", False):
                process_state[edge.source]["motifs"].add("localhost_socket")
        elif edge.kind == "process_to_process":
            if edge.source in process_state:
                process_state[edge.source]["parent_links"] += 1
            if edge.target in process_state:
                process_state[edge.target]["parent_links"] += 1

    explanations: list[dict[str, Any]] = []
    for state in process_state.values():
        motifs = set(state["motifs"])
        process_node = node_by_id.get(state["process_node_id"])
        process_attrs = process_node.attrs if process_node else {}
        if process_attrs and process_attrs.get("is_escape_tooling", False):
            motifs.add("escape_tooling")
        if process_attrs and process_attrs.get("is_exec_like", False):
            motifs.add("exec_like")
        if process_attrs and process_attrs.get("is_writable_path", False):
            motifs.add("writable_exec_path")
        if state["parent_links"] > 0:
            motifs.add("process_chain")
        if "credential_file" in motifs and "external_socket" in motifs:
            motifs.add("credential_external_chain")
        if "ssh_material" in motifs and "external_socket" in motifs:
            motifs.add("ssh_external_chain")
        if "sensitive_file" in motifs and "external_socket" in motifs:
            motifs.add("sensitive_external_chain")
        if "credential_file" in motifs and "control_plane_socket" in motifs and "external_socket" not in motifs:
            motifs.add("control_plane_credential_chain")
        if "process_chain" in motifs and "external_socket" in motifs:
            motifs.add("exec_chain_external")
        if "process_chain" in motifs and ("sensitive_file" in motifs or "credential_file" in motifs or "ssh_material" in motifs):
            motifs.add("exec_chain_sensitive")
        if "temp_file" in motifs and "process_chain" in motifs:
            motifs.add("temp_exec_chain")
        if ("writable_file" in motifs or "writable_exec_path" in motifs) and "exec_like" in motifs and "script_file" in motifs:
            motifs.add("writable_exec_chain")
        if "host_sensitive_path" in motifs and ("namespace_artifact" in motifs or "mountinfo_artifact" in motifs):
            motifs.add("host_probe_chain")
        if "escape_tooling" in motifs and ("namespace_artifact" in motifs or "host_sensitive_path" in motifs or "mountinfo_artifact" in motifs):
            motifs.add("escape_tooling_recon")
        if "escape_tooling" in motifs and "host_sensitive_path" in motifs:
            motifs.add("escape_tooling_with_host_probe")

        score = 0.0
        weights = {
            "credential_external_chain": 0.28,
            "ssh_external_chain": 0.24,
            "sensitive_external_chain": 0.18,
            "control_plane_credential_chain": 0.14,
            "exec_chain_external": 0.12,
            "exec_chain_sensitive": 0.10,
            "temp_exec_chain": 0.08,
            "writable_exec_chain": 0.18,
            "host_probe_chain": 0.18,
            "escape_tooling_recon": 0.16,
            "escape_tooling_with_host_probe": 0.20,
            "external_socket": 0.04,
            "control_plane_socket": 0.03,
            "credential_file": 0.05,
            "ssh_material": 0.05,
            "sensitive_file": 0.04,
            "process_chain": 0.03,
        }
        for motif, weight in weights.items():
            if motif in motifs:
                score += weight
        signal_weight = float(state.get("signal_weight", 1.0))
        score *= signal_weight

        explanations.append(
            {
                "process_node_id": state["process_node_id"],
                "label": state["label"],
                "source": state["source"],
                "motifs": sorted(motifs),
                "score": round(min(1.0, score), 6),
                "signal_weight": round(signal_weight, 6),
                "file_targets": sorted(set(state["file_targets"]))[:8],
                "socket_targets": sorted(set(state["socket_targets"]))[:8],
                "parent_links": state["parent_links"],
            }
        )

    explanations.sort(key=lambda item: (-float(item["score"]), item["label"]))
    return explanations[:limit]


def graph_risk_indicators(snapshot: GraphSnapshot) -> dict[str, bool]:
    labels = snapshot.metadata.get("labels", {}) or {}
    workload_role = str(labels.get("thesis.role", "")).lower()
    lifecycle_phase = str(labels.get("thesis.lifecycle", "")).lower()
    external = any(node.kind == "external_endpoint" for node in snapshot.nodes)
    suspicious_binary = any(
        node.kind == "binary"
        and any(marker in node.label for marker in ("nslookup", "nc", "wget", "curl", "dig", "nmap", "socat"))
        for node in snapshot.nodes
    )
    privileged_binary = any(
        node.kind == "binary" and any(marker in node.label for marker in ("shadow", "kubectl", "iptables", "runc"))
        for node in snapshot.nodes
    )
    privileged_action = any(node.kind == "privileged_action" for node in snapshot.nodes)
    lateral = sum(1 for edge in snapshot.edges if edge.kind == "pod_to_pod_network") >= 2
    service_exposure = any(
        node.kind == "service" and str(node.attrs.get("service_type", "")) in {"NodePort", "LoadBalancer"}
        for node in snapshot.nodes
    )
    host_network = bool(snapshot.metadata.get("host_network", False))
    namespace_spread = len(snapshot.metadata.get("observed_namespaces", [])) > 1
    expected_control_plane_context = str(labels.get("thesis.expected_control_plane_access", "")).lower() == "true" or workload_role in {
        "maintenance",
        "ops",
        "control-plane",
    }
    expected_k8s_credentials_context = str(labels.get("thesis.expected_k8s_credentials_access", "")).lower() == "true" or workload_role in {
        "maintenance",
        "init",
    }
    startup_context = lifecycle_phase in {"startup", "init", "rollout"}
    workload_drift_candidate = (
        (
            snapshot.metadata.get("owner_kind") in {"ReplicaSet", "StatefulSet", "Deployment"}
            or startup_context
        )
        and not external
        and not lateral
    )
    return {
        "external_endpoint": external,
        "suspicious_binary": suspicious_binary,
        "privileged_binary": privileged_binary,
        "privileged_action": privileged_action,
        "lateral_neighbor": lateral,
        "service_exposure": service_exposure,
        "host_network": host_network,
        "namespace_spread": namespace_spread,
        "expected_control_plane_context": expected_control_plane_context,
        "expected_k8s_credentials_context": expected_k8s_credentials_context,
        "startup_context": startup_context,
        "workload_drift_candidate": workload_drift_candidate,
    }


def graph_rule_breakdown(snapshot: GraphSnapshot) -> dict[str, float]:
    indicators = graph_risk_indicators(snapshot)
    breakdown = {
        "external_endpoint": 0.25 if indicators["external_endpoint"] else 0.0,
        "suspicious_binary": 0.2 if indicators["suspicious_binary"] else 0.0,
        "privileged_binary": 0.15 if indicators["privileged_binary"] else 0.0,
        "privileged_action": 0.15 if indicators["privileged_action"] else 0.0,
        "lateral_neighbor": 0.2 if indicators["lateral_neighbor"] else 0.0,
        "service_exposure": 0.15 if indicators["service_exposure"] else 0.0,
        "host_network": 0.1 if indicators["host_network"] else 0.0,
        "namespace_spread": 0.15 if indicators["namespace_spread"] else 0.0,
        "expected_control_plane_context": -0.2 if indicators["expected_control_plane_context"] else 0.0,
        "expected_k8s_credentials_context": -0.2 if indicators["expected_k8s_credentials_context"] else 0.0,
        "startup_context": -0.15 if indicators["startup_context"] else 0.0,
    }
    breakdown["total"] = max(0.0, min(1.0, sum(value for value in breakdown.values())))
    return breakdown
