from __future__ import annotations

import json
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any

try:
    from kubernetes import client, config
    from kubernetes.config.config_exception import ConfigException

    HAS_KUBERNETES_CLIENT = True
except Exception:  # pragma: no cover
    client = None
    config = None
    ConfigException = Exception
    HAS_KUBERNETES_CLIENT = False


@dataclass
class CacheEntry:
    value: Any
    expires_at: float


class _TTLCache:
    def __init__(self, ttl_seconds: int) -> None:
        self._ttl_seconds = max(1, int(ttl_seconds))
        self._values: dict[str, CacheEntry] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Any | None:
        now = time.time()
        with self._lock:
            entry = self._values.get(key)
            if entry is None:
                return None
            if entry.expires_at <= now:
                self._values.pop(key, None)
                return None
            return entry.value

    def set(self, key: str, value: Any) -> Any:
        with self._lock:
            self._values[key] = CacheEntry(value=value, expires_at=time.time() + self._ttl_seconds)
        return value


class KubernetesMetadataProvider:
    def get_pod(self, namespace: str, pod_name: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def list_pods(self, namespace: str) -> dict[str, Any] | None:
        raise NotImplementedError

    def list_services(self, namespace: str) -> dict[str, Any] | None:
        raise NotImplementedError


class KubectlMetadataProvider(KubernetesMetadataProvider):
    def __init__(self, timeout_seconds: int = 15) -> None:
        self.timeout_seconds = max(1, int(timeout_seconds))

    def _kubectl_json(self, args: list[str]) -> dict[str, Any] | None:
        try:
            result = subprocess.run(
                ["kubectl", *args, "-o", "json"],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=True,
            )
            return json.loads(result.stdout or "{}")
        except Exception:
            return None

    def get_pod(self, namespace: str, pod_name: str) -> dict[str, Any] | None:
        return self._kubectl_json(["get", "pod", pod_name, "-n", namespace])

    def list_pods(self, namespace: str) -> dict[str, Any] | None:
        return self._kubectl_json(["get", "pods", "-n", namespace])

    def list_services(self, namespace: str) -> dict[str, Any] | None:
        return self._kubectl_json(["get", "svc", "-n", namespace])


class CachedApiMetadataProvider(KubernetesMetadataProvider):
    def __init__(self, ttl_seconds: int = 30) -> None:
        self._cache = _TTLCache(ttl_seconds)
        self._core_v1 = self._build_client()

    def _build_client(self):
        if not HAS_KUBERNETES_CLIENT:
            raise RuntimeError("kubernetes client not available")
        try:
            config.load_incluster_config()
        except ConfigException:
            config.load_kube_config()
        return client.CoreV1Api()

    @staticmethod
    def _serialize(obj: Any) -> dict[str, Any]:
        if hasattr(obj, "to_dict"):
            return obj.to_dict()
        if isinstance(obj, dict):
            return obj
        return {}

    def get_pod(self, namespace: str, pod_name: str) -> dict[str, Any] | None:
        cache_key = f"pod:{namespace}:{pod_name}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            pod = self._core_v1.read_namespaced_pod(name=pod_name, namespace=namespace)
            return self._cache.set(cache_key, self._serialize(pod))
        except Exception:
            return None

    def list_pods(self, namespace: str) -> dict[str, Any] | None:
        cache_key = f"pods:{namespace}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            pods = self._core_v1.list_namespaced_pod(namespace=namespace)
            return self._cache.set(cache_key, self._serialize(pods))
        except Exception:
            return None

    def list_services(self, namespace: str) -> dict[str, Any] | None:
        cache_key = f"svc:{namespace}"
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached
        try:
            services = self._core_v1.list_namespaced_service(namespace=namespace)
            return self._cache.set(cache_key, self._serialize(services))
        except Exception:
            return None


_PROVIDER: KubernetesMetadataProvider | None = None
_PROVIDER_LOCK = threading.Lock()


def get_metadata_provider(graph_cfg: dict[str, Any] | None = None) -> KubernetesMetadataProvider:
    global _PROVIDER
    if _PROVIDER is not None:
        return _PROVIDER

    graph_cfg = graph_cfg or {}
    ttl_seconds = int(graph_cfg.get("metadata_cache_ttl_seconds", 30))
    prefer_api_client = bool(graph_cfg.get("prefer_k8s_api_client", True))
    kubectl_timeout_seconds = int(graph_cfg.get("kubectl_timeout_seconds", 15))

    with _PROVIDER_LOCK:
        if _PROVIDER is not None:
            return _PROVIDER
        if prefer_api_client:
            try:
                _PROVIDER = CachedApiMetadataProvider(ttl_seconds=ttl_seconds)
                return _PROVIDER
            except Exception:
                pass
        _PROVIDER = KubectlMetadataProvider(timeout_seconds=kubectl_timeout_seconds)
        return _PROVIDER
