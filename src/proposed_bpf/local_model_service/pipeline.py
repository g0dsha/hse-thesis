from __future__ import annotations

import os
from typing import Iterable

SUSPICIOUS_BINARIES = {
    "curl",
    "dig",
    "find",
    "nc",
    "netcat",
    "nmap",
    "nslookup",
    "perl",
    "python",
    "python3",
    "ruby",
    "socat",
    "wget",
}

NETWORK_TARGET_MARKERS = {
    "kubernetes.default.svc",
    "10.96.0.1",
    "kubernetes.default.svc.cluster.local",
}

REMOTE_EXEC_MARKERS = {
    " -e ",
    " --exec",
    " --sh-exec",
}

PERSISTENCE_MARKERS = {
    "crontab",
    "/etc/cron",
    "/var/spool/cron",
    ".bashrc",
    ".bash_profile",
    ".profile",
    "/etc/profile",
    "/etc/profile.d/",
}

PRIV_ESC_MARKERS = {
    "chmod u+s",
    "chmod g+s",
    "chmod 47",
    "chmod 27",
    "setcap ",
    "cap_setuid",
    "cap_setgid",
    "sudo ",
    " su ",
}

BENIGN_TOKEN_PRESENCE_MARKERS = {
    "token=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token",
    'test -n "$token"',
}

BENIGN_CONTROL_PLANE_PROBE_MARKERS = {
    "/version",
    "/healthz",
    "/livez",
    "/readyz",
}

SUSPICIOUS_CONTROL_PLANE_MARKERS = {
    "/api",
    "/apis",
}

HOST_CREDENTIAL_MARKERS = {
    "/etc/shadow",
    "id_rsa",
}

K8S_CREDENTIAL_MARKERS = {
    "/var/run/secrets/kubernetes.io/serviceaccount/token",
}

SSH_MATERIAL_MARKERS = {
    "/root/.ssh",
    ".ssh",
}


def _binary_name(value: str) -> str:
    return os.path.basename(value.strip().lower()) if value else ""


def _command_text(value: str) -> str:
    return value.strip().lower() if value else ""


def _ratio_with_markers(commands: list[str], markers: set[str]) -> float:
    if not commands:
        return 0.0
    return float(sum(1 for value in commands if any(marker in value for marker in markers)) / len(commands))


def _has_any_marker(command: str, markers: set[str]) -> bool:
    return any(marker in command for marker in markers)


def _control_plane_probe_ratios(commands: list[str]) -> tuple[float, float]:
    if not commands:
        return 0.0, 0.0
    network_commands = [value for value in commands if _has_any_marker(value, NETWORK_TARGET_MARKERS)]
    if not network_commands:
        return 0.0, 0.0
    benign_count = sum(1 for value in network_commands if _has_any_marker(value, BENIGN_CONTROL_PLANE_PROBE_MARKERS))
    suspicious_count = sum(
        1
        for value in network_commands
        if _has_any_marker(value, SUSPICIOUS_CONTROL_PLANE_MARKERS) and not _has_any_marker(value, BENIGN_CONTROL_PLANE_PROBE_MARKERS)
    )
    total = float(len(network_commands))
    return benign_count / total, suspicious_count / total


def behavioral_reason_tags(
    syscall_ids: Iterable[int],
    binaries: Iterable[str] | None = None,
    commands: Iterable[str] | None = None,
) -> list[str]:
    seq = [int(v) for v in syscall_ids]
    bins = [_binary_name(value) for value in (binaries or [])]
    cmds = [_command_text(value) for value in (commands or [])]
    tags: list[str] = []

    if any(any(marker in value for marker in REMOTE_EXEC_MARKERS) for value in cmds):
        tags.append("remote_exec")
    if any(any(marker in value for marker in PERSISTENCE_MARKERS) for value in cmds):
        tags.append("persistence_activity")
    if any(any(marker in value for marker in PRIV_ESC_MARKERS) for value in cmds):
        tags.append("privilege_escalation")
    if any(
        any(marker in value for marker in HOST_CREDENTIAL_MARKERS.union(SSH_MATERIAL_MARKERS)) or (
            any(marker in value for marker in K8S_CREDENTIAL_MARKERS)
            and not _has_any_marker(value, BENIGN_TOKEN_PRESENCE_MARKERS)
        )
        for value in cmds
    ):
        tags.append("credential_access")
    if any(
        any(marker in value for marker in K8S_CREDENTIAL_MARKERS) and not _has_any_marker(value, BENIGN_TOKEN_PRESENCE_MARKERS)
        for value in cmds
    ):
        tags.append("k8s_credentials_access")
    if any(any(marker in value for marker in SSH_MATERIAL_MARKERS) for value in cmds):
        tags.append("ssh_material_access")
    benign_control_plane_probe_ratio, suspicious_control_plane_ratio = _control_plane_probe_ratios(cmds)
    suspicious_binary_present = any(value in SUSPICIOUS_BINARIES for value in bins)
    serviceaccount_inventory_present = any(
        marker in value
        for value in cmds
        for marker in (
            "/var/run/secrets/kubernetes.io/serviceaccount/",
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/var/run/secrets/kubernetes.io/serviceaccount/namespace",
            "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
        )
    )
    if suspicious_control_plane_ratio > 0.0 and suspicious_binary_present:
        tags.append("k8s_api_contact")
    elif (
        any(any(marker in value for marker in NETWORK_TARGET_MARKERS) for value in cmds)
        and suspicious_binary_present
        and benign_control_plane_probe_ratio == 0.0
        and serviceaccount_inventory_present
    ):
        tags.append("k8s_api_contact")

    unique_tags: list[str] = []
    for tag in tags:
        if tag not in unique_tags:
            unique_tags.append(tag)
    return unique_tags
